"""Host health, scoped response actions, investigations, and retention."""
import json
import uuid

from .db import Problem, audit, check, decode, now, rows
from .rules import CATALOG, CHANNELS

KINDS = {"defender_status", "defender_quick_scan"}
STATES = {"open", "investigating", "closed"}


def bounded_text(value, low, high, label):
    check(isinstance(value, str) and low <= len(value.strip()) <= high, f"Invalid {label}")
    return value.strip()


def heartbeat(db, host, body):
    sources, depth, scan = body.get("sources"), body.get("pending"), body.get("allow_scan")
    check(isinstance(sources, dict) and sources.keys() <= CHANNELS.keys()
          and all(isinstance(v, str) and len(v) <= 120 for v in sources.values()), "Invalid source status")
    check(type(depth) is int and 0 <= depth <= 1000000 and type(scan) is bool, "Invalid health report")
    health = {"sources": sources, "pending":depth, "allow_scan":scan,
              "agent_version":bounded_text(body.get("agent_version"), 1, 32, "agent version")}
    db.execute("UPDATE hosts SET last_seen=?,health=? WHERE host=?", (now(), json.dumps(health), host))
    return {"ok":True}


def expire_actions(db):
    for state, age, end in (("queued", 900, "expired"), ("dispatched", 7200, "unknown")):
        expired = rows(db, "SELECT id FROM actions WHERE state=? AND updated<=?", (state, now()-age))
        for row in expired:
            db.execute("UPDATE actions SET state=?,updated=? WHERE id=?", (end, now(), row["id"]))
            audit(db, "server", "action."+end, row["id"])


def action_list(db, alert_id):
    # Display deadlines immediately, even between maintenance passes.
    return rows(db, """SELECT id,kind,reason,actor,created,updated,result,
        CASE WHEN state='queued' AND updated<=? THEN 'expired'
             WHEN state='dispatched' AND updated<=? THEN 'unknown' ELSE state END AS state
        FROM actions WHERE alert=? ORDER BY created DESC,id""", (now()-900, now()-7200, alert_id))


def request_action(db, actor, aid, body):
    row = get_alert(db, aid)
    kind = body.get("kind")
    check(isinstance(kind, str) and kind in KINDS, "Unknown action")
    reason = bounded_text(body.get("reason"), 5, 500, "reason (5–500 characters)")
    check(row["status"] != "closed", "Reopen the alert before requesting a response", 409)
    if kind == "defender_quick_scan":
        health = db.execute("SELECT health FROM hosts WHERE host=?", (row["host"],)).fetchone()[0]
        check(json.loads(health).get("allow_scan") is True, "Endpoint has not enabled quick scans", 409)
    expire_actions(db)
    active = db.execute("SELECT 1 FROM actions WHERE host=? AND kind=? AND state IN ('queued','dispatched')",
                        (row["host"], kind)).fetchone()
    check(not active, "An action of this type is already active for this endpoint", 409)
    aid2 = uuid.uuid4().hex
    db.execute("INSERT INTO actions VALUES(?,?,?,?,?,?,?,?,?,NULL)",
               (aid2, aid, row["host"], kind, reason, actor, now(), now(), "queued"))
    audit(db, actor, "action.requested", aid2, kind+" on "+row["host"])
    return {"id":aid2, "state":"queued"}


def claim(db, host):
    expire_actions(db)
    row = db.execute("SELECT id,kind FROM actions WHERE host=? AND state='queued' ORDER BY created,id LIMIT 1",
                     (host,)).fetchone()
    if not row:
        return {"action":None}
    db.execute("UPDATE actions SET state='dispatched',updated=? WHERE id=?", (now(), row["id"]))
    audit(db, host, "action.dispatched", row["id"])
    return {"action":dict(row)}


def finish(db, host, body):
    ident = bounded_text(body.get("id"), 32, 32, "action ID")
    state = body.get("state")
    check(state in ("succeeded", "failed", "unknown"), "Invalid action outcome")
    result = bounded_text(body.get("result"), 1, 2000, "result")
    row = db.execute("SELECT state,result FROM actions WHERE id=? AND host=?", (ident, host)).fetchone()
    check(row is not None, "Action missing", 404)
    if row["state"] == state and row["result"] == result:
        return {"ok":True}
    check(row["state"] in ("dispatched", "unknown") and row["result"] is None, "Action already finalized", 409)
    db.execute("UPDATE actions SET state=?,result=?,updated=? WHERE id=?", (state, result, now(), ident))
    audit(db, host, "action."+state, ident)
    return {"ok":True}


def get_alert(db, aid):
    row = db.execute("SELECT * FROM alerts WHERE id=?", (aid,)).fetchone()
    check(row is not None, "Alert missing", 404)
    return dict(row)


def detail(db, aid):
    data = get_alert(db, aid)
    data["guidance"] = CATALOG[data["rule"]][2]
    if data["rule"] == "IOC-001":
        _, kind, value = data["group_key"].split("/", 2)
        data["indicator"] = {"type":kind, "value":value}
    data["evidence"] = [decode(r, "fields") for r in rows(db, """SELECT e.id,e.ts,e.channel,e.code,e.record,e.fields
        FROM events e JOIN evidence v ON e.id=v.event WHERE v.alert=? ORDER BY ts DESC,e.id DESC LIMIT 100""", (aid,))]
    data["evidence_count"] = db.execute("SELECT count(*) FROM evidence WHERE alert=?", (aid,)).fetchone()[0]
    data["notes"] = rows(db, "SELECT actor,at,body FROM notes WHERE alert=? ORDER BY id DESC LIMIT 100", (aid,))
    data["actions"] = action_list(db, aid)
    return data


def triage(db, actor, aid, body):
    row = get_alert(db, aid)
    state = body.get("status")
    check(isinstance(state, str) and state in STATES, "Unknown status")
    check(body.get("expected_status") == row["status"], "Alert changed. Refresh and retry.", 409)
    note = bounded_text(body.get("note"), 1, 1000, "investigation note")
    db.execute("UPDATE alerts SET status=?,updated=? WHERE id=?", (state, now(), aid))
    db.execute("INSERT INTO notes(alert,actor,at,body) VALUES(?,?,?,?)", (aid, actor, now(), note))
    audit(db, actor, "alert.triaged", aid, row["status"]+" → "+state)
    return {"id":aid, "status":state}


def fleet(db):
    data = rows(db, "SELECT host,last_seen,health FROM hosts ORDER BY host")
    for r in data:
        decode(r, "health")
        r["online"] = bool(r["last_seen"] and r["last_seen"] > now()-180)
    return data


def summary(db):
    def count(sql, args=()):
        return db.execute(sql, args).fetchone()[0]
    hour = now()//3600
    since = (hour-23)*3600
    bins = dict(db.execute("SELECT ts/3600,count(*) FROM events WHERE ts>=? GROUP BY ts/3600", (since,)))
    return {"as_of":now(), "open":count("SELECT count(*) FROM alerts WHERE status!='closed'"),
            "high":count("SELECT count(*) FROM alerts WHERE severity='high' AND status!='closed'"),
            "online":count("SELECT count(*) FROM hosts WHERE last_seen>?", (now()-180,)),
            "hosts":count("SELECT count(*) FROM hosts"),
            "events":sum(bins.get(i, 0) for i in range(hour-23, hour+1)),
            "hours":[{"ts":i*3600, "count":bins.get(i, 0)} for i in range(hour-23, hour+1)]}


def listing(db, table, q):
    allowed = {"alerts":{"host", "rule", "status", "severity"}, "events":{"host", "channel", "code"},
             "audit":{"actor", "operation"}}[table]
    check(set(q) <= allowed | {"before", "limit"} | ({"search", "process", "from", "to"} if table == "events" else set()),
          "Unknown query parameter")
    parts, args = [], []
    for key in sorted(allowed & q.keys()):
        parts.append(key+"=?")
        args.append(q[key])
    def integer(key, default):
        try:
            n = int(q.get(key, default))
        except ValueError:
            raise Problem(400, "Invalid integer filter") from None
        check(0 <= n < 2**63, "Invalid integer filter")
        return n
    if "before" in q:
        n = integer("before", 0)
        if table == "events":
            parts.append("(ts,id)<(SELECT ts,id FROM events WHERE id=?)")
        else:
            parts.append("id<?")
        args.append(n)
    if "search" in q:
        check(1 <= len(q["search"]) <= 128, "Search requires 1–128 characters")
        parts.append("instr(lower(fields), lower(?))>0")
        args.append(q["search"])
    if "process" in q:
        check(bool(q.get("host")) and bool(q["process"]), "Process pivot requires a host and GUID")
        parts.append("(process=? OR parent=?)")
        args.extend([q["process"].lower()]*2)
    for key, op in (("from", ">="), ("to", "<=")):
        if key in q:
            parts.append("ts"+op+"?")
            args.append(integer(key, 0))
    limit = integer("limit", 50)
    check(1 <= limit <= 200, "Limit must be 1–200")
    where = (" WHERE "+" AND ".join(parts)) if parts else ""
    columns = {"alerts":"id,host,rule,title,severity,status,created,updated",
               "events":"id,host,ts,channel,code,record,fields", "audit":"*"}[table]
    order = "ts DESC,id DESC" if table == "events" else "id DESC"
    data = rows(db, f"SELECT {columns} FROM {table}{where} ORDER BY {order} LIMIT ?", [*args, limit+1])
    page = data[:limit]
    if table == "events":
        for row in page:
            decode(row, "fields")
    return {"items":page, "next":page[-1]["id"] if len(data)>limit else None}


def prune(db, days):
    check(1 <= days <= 3650, "Retention must be 1–3650 days")
    cutoff = now()-days*86400
    expire_actions(db)
    actions = db.execute("DELETE FROM actions WHERE updated<? AND state NOT IN ('queued','dispatched')", (cutoff,)).rowcount
    alerts = db.execute("""DELETE FROM alerts WHERE updated<? AND status='closed'
                            AND NOT EXISTS(SELECT 1 FROM actions WHERE alert=alerts.id)""", (cutoff,)).rowcount
    events = db.execute("""DELETE FROM events WHERE received<? AND NOT EXISTS(
                        SELECT 1 FROM evidence WHERE event=events.id)""", (cutoff,)).rowcount
    audit(db, "local-admin", "retention.pruned", days, f"{events} events, {alerts} alerts, {actions} actions")
    return {"events":events, "alerts":alerts, "actions":actions}
