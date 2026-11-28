"""Event normalization, static rules, indicator matching and correlation."""
import hashlib
import ipaddress
import json
import ntpath
import re
from datetime import datetime, timezone

from .db import check, now

CHANNELS = {
    "security": [1102, 4625, 4688, 4697, 4720, 4732],
    "defender": [1000, 1001, 1116, 1117, 5001],
    "sysmon": [1, 3, 11, 13, 22, 25],
}
FIELDS = set("""TargetUserName SubjectUserName IpAddress LogonType NewProcessName ParentProcessName
ServiceName ServiceFileName MemberSid TargetSid Image ParentImage ProcessGuid ParentProcessGuid
DestinationIp DestinationPort QueryName TargetObject TargetFilename Hashes ThreatName Path ActionName
CommandLine User""".split())

# Each rule carries a first investigation step that is visible in the console.
CATALOG = {
    "DEF-001": ("high", "Defender detected a threat", "Check the detection path and look for a subsequent Defender action (1117)."),
    "DEF-002": ("high", "Real-time protection disabled", "Compare the event with endpoint policy and approved maintenance."),
    "AUD-001": ("high", "Windows Security log cleared", "Identify the account and inspect adjacent host events and change records."),
    "IAM-001": ("high", "Member added to local Administrators", "Resolve the member SID and verify the approval for this membership change."),
    "SVC-001": ("medium", "Windows service installed", "Check the service image location and deployment record."),
    "PRC-001": ("medium", "Office application launched a shell", "Review the parent image, user, and related process events."),
    "PRC-002": ("high", "Sysmon reported process tampering", "Inspect related process creation and network telemetry."),
    "REG-001": ("medium", "Run key value changed", "Check the target value against authorized startup software."),
    "AUTH-001": ("medium", "Repeated failed sign-ins", "Review the source address and account. Check for an expired service credential."),
    "IOC-001": ("high", "Local indicator matched", "Review matched fields against the locally maintained indicator set."),
}
OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
SHELL = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe"}


def normalize(raw):
    check(isinstance(raw, dict) and set(raw) == {"channel", "code", "record", "time", "fields"},
          "Event requires channel, code, record, time and fields")
    channel, code, record = raw["channel"], raw["code"], raw["record"]
    check(isinstance(channel, str) and channel in CHANNELS and type(code) is int and code in CHANNELS[channel],
          "Unsupported channel or event code")
    check(type(record) is int and 0 < record < 2**63, "Invalid Windows record ID")
    stamp = raw["time"]
    check(isinstance(stamp, str) and 10 <= len(stamp) <= 40, "Invalid event timestamp")
    try:
        dt = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        check(dt.tzinfo is not None, "Timestamp needs timezone")
        stamp = dt.astimezone(timezone.utc).isoformat(timespec="microseconds")
        ts = int(dt.timestamp())
    except (ValueError, OverflowError, OSError):
        check(False, "Invalid event timestamp")
    check(0 <= ts <= now()+300, "Event clock outside accepted range")
    fields = raw["fields"]
    check(isinstance(fields, dict) and fields.keys() <= FIELDS, "Unsupported event field")
    check(all(isinstance(v, str) and len(v) <= 512 for v in fields.values()), "Invalid event field")
    return channel, code, record, ts, stamp, fields


def canonical(kind, value):
    value = value.strip().lower()
    if kind == "ip":
        return str(ipaddress.ip_address(value))
    if kind == "sha256" and re.fullmatch(r"[0-9a-f]{64}", value):
        return value
    if kind == "domain":
        value = value.rstrip(".")
        if len(value) <= 253 and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s)
                                     for s in value.split(".")):
            return value
    raise ValueError("Invalid indicator type or value")


def indicators(f):
    for kind, key in (("ip", "DestinationIp"), ("domain", "QueryName")):
        if f.get(key):
            try:
                yield kind, canonical(kind, f[key])
            except ValueError:
                pass
    for match in re.finditer(r"(?:^|[,;])\s*SHA256=([A-Fa-f0-9]{64})(?=[,;]|$)", f.get("Hashes", ""), re.I):
        yield "sha256", match[1].lower()


def matches(channel, code, f):
    direct = {("defender", 1116):"DEF-001", ("defender", 5001):"DEF-002", ("security", 1102):"AUD-001",
              ("security", 4697):"SVC-001", ("sysmon", 25):"PRC-002"}
    if (channel, code) in direct:
        yield direct[channel, code]
    if channel == "security" and code == 4732 and f.get("TargetSid") == "S-1-5-32-544":
        yield "IAM-001"
    if (channel, code) in (("security", 4688), ("sysmon", 1)):
        parent = ntpath.basename(f.get("ParentImage") or f.get("ParentProcessName", "")).lower()
        child = ntpath.basename(f.get("Image") or f.get("NewProcessName", "")).lower()
        if parent in OFFICE and child in SHELL:
            yield "PRC-001"
    if channel == "sysmon" and code == 13 and re.search(
            r"\\software\\(?:wow6432node\\)?microsoft\\windows\\currentversion\\run(?:once)?\\",
            f.get("TargetObject", ""), re.I):
        yield "REG-001"


def alert(db, host, rule, group, events, suffix=""):
    if db.execute("SELECT 1 FROM suppressions WHERE host=? AND rule=? AND until>?",
                  (host, rule, now())).fetchone():
        return
    severity, title, _ = CATALOG[rule]
    db.execute("""INSERT INTO alerts(host,rule,group_key,created,severity,title,updated)
                  VALUES(?,?,?,?,?,?,?) ON CONFLICT(host,rule,group_key) DO NOTHING""",
               (host, rule, group, now(), severity, title+suffix, now()))
    aid = db.execute("SELECT id FROM alerts WHERE host=? AND rule=? AND group_key=?",
                     (host, rule, group)).fetchone()[0]
    db.executemany("INSERT OR IGNORE INTO evidence VALUES(?,?)", ((aid, eid) for eid in events))


def ingest(db, host, batch):
    check(isinstance(batch, list) and 1 <= len(batch) <= 100, "Expected 1 to 100 events")
    accepted = 0
    for raw in batch:
        channel, code, record, ts, stamp, f = normalize(raw)
        account = f.get("TargetUserName", "").casefold()
        source = f.get("IpAddress", "").casefold()
        cursor = db.execute("""INSERT INTO events(host,channel,code,record,ts,stamp,received,fields,account,
            source,process,parent) VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(host,channel,record,stamp)
            DO NOTHING""", (host, channel, code, record, ts, stamp, now(), json.dumps(f), account, source,
                             f.get("ProcessGuid", "").lower(), f.get("ParentProcessGuid", "").lower()))
        if not cursor.rowcount:
            continue
        accepted += 1
        eid = cursor.lastrowid
        for rule in matches(channel, code, f):
            alert(db, host, rule, str(eid), [eid])
        for kind, value in set(indicators(f)):
            hit = db.execute("SELECT label FROM indicators WHERE kind=? AND value=?", (kind, value)).fetchone()
            if hit:
                alert(db, host, "IOC-001", f"{eid}/{kind}/{value}", [eid], f" · {hit[0]}")
        if channel == "security" and code == 4625 and account and source not in ("", "-"):
            start = ts - ts%300
            key = hashlib.sha256(json.dumps([account, source, start]).encode()).hexdigest()
            where = "host=? AND account=? AND source=? AND ts>=? AND ts<? AND channel='security' AND code=4625"
            args = (host, account, source, start, start+300)
            prior = db.execute("SELECT id FROM alerts WHERE host=? AND rule='AUTH-001' AND group_key=?",
                               (host, key)).fetchone()
            if prior:
                db.execute("INSERT OR IGNORE INTO evidence VALUES(?,?)", (prior[0], eid))
            else:
                fifth = db.execute("SELECT 1 FROM events WHERE "+where+" LIMIT 1 OFFSET 4", args).fetchone()
                if fifth:
                    # A suppression may have expired mid-window. Include all supporting records.
                    ids = (r[0] for r in db.execute("SELECT id FROM events WHERE "+where, args))
                    alert(db, host, "AUTH-001", key, ids)
    db.execute("UPDATE hosts SET last_seen=? WHERE host=?", (now(), host))
    return {"accepted":accepted, "duplicates":len(batch)-accepted}
