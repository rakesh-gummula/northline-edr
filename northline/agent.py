"""Windows event collector, durable outbox and locally constrained Defender actions."""
import ipaddress
import json
import logging
import os
import random
import sqlite3
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from . import __version__
from .rules import CHANNELS

MAX_PENDING = 50000
WINDOWS = Path(__file__).with_name("windows")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("Server redirects are disabled")


def config(path):
    data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict) or set(data)-{"url", "token_file", "state_dir", "allow_scan", "command_lines"}:
        raise ValueError("Unexpected agent configuration")
    for key in ("url", "token_file", "state_dir"):
        if not isinstance(data.get(key), str) or not data[key]:
            raise ValueError(f"Missing {key}")
    u = urlsplit(data["url"])
    try:
        local = ipaddress.ip_address(u.hostname or "").is_loopback
    except ValueError:
        local = False
    if not u.hostname or u.username is not None or u.password is not None or u.path not in ("", "/") or u.query or u.fragment:
        raise ValueError("Use a server origin without userinfo, paths, query or fragment")
    if u.scheme != "https" and not (u.scheme == "http" and local):
        raise ValueError("Agent connections require HTTPS or a loopback IP")
    for key in ("allow_scan", "command_lines"):
        if type(data.setdefault(key, False)) is not bool:
            raise ValueError(f"{key} must be a boolean")
    base = Path(path).resolve().parent
    for key in ("token_file", "state_dir"):
        data[key] = base / data[key]
    return data


def post(cfg, route, data):
    token = cfg["token_file"].read_text(encoding="utf-8-sig").strip()
    if len(token) != 43 or not token.isascii():
        raise ValueError("Invalid endpoint credential file")
    body = json.dumps(data, ensure_ascii=True, separators=(",", ":")).encode()
    req = Request(cfg["url"].rstrip("/")+"/api/agent/"+route, data=body,
                  headers={"Content-Type":"application/json", "Authorization":"Bearer "+token})
    with build_opener(NoRedirect()).open(req, timeout=12) as res:
        return json.loads(res.read(16384))


def shell(script, args=(), data=None, timeout=90):
    exe = Path(os.environ["SystemRoot"])/"System32/WindowsPowerShell/v1.0/powershell.exe"
    return subprocess.run([str(exe), "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(WINDOWS/script), *args],
                          input=data, encoding="utf-8", capture_output=True, timeout=timeout, check=True,
                          cwd=WINDOWS)


def open_spool(path):
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.executescript("""
        CREATE TABLE IF NOT EXISTS cursors(channel TEXT PRIMARY KEY,cursor TEXT,gaps INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS pending(id INTEGER PRIMARY KEY,body TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS outcomes(id TEXT PRIMARY KEY,state TEXT NOT NULL,result TEXT NOT NULL);
    """)
    return db


def depth(db):
    return db.execute("SELECT count(*) FROM pending").fetchone()[0]


def save_page(db, key, page):
    if page["status"] != "ok":
        return page["status"]
    with db:
        db.executemany("INSERT INTO pending(body) VALUES(?)", ((json.dumps(e),) for e in page["events"]))
        db.execute("""INSERT INTO cursors VALUES(?,?,?) ON CONFLICT(channel) DO UPDATE SET
                      cursor=excluded.cursor,gaps=cursors.gaps+excluded.gaps""",
                   (key, json.dumps(page["cursor"]), int(bool(page["gap"]))))
    gaps = db.execute("SELECT gaps FROM cursors WHERE channel=?", (key,)).fetchone()[0]
    return f"ok; {gaps} log discontinuities" if gaps else "ok"


def collect(db, cfg):
    room = (MAX_PENDING-depth(db))//len(CHANNELS)
    if room < 1:
        return dict.fromkeys(CHANNELS, "paused: local outbox full"), False
    cursors = {r["channel"]:json.loads(r["cursor"]) for r in db.execute("SELECT * FROM cursors")}
    limit = min(room, 50)
    request = {"cursors":cursors, "limit":limit, "command_lines":cfg["command_lines"]}
    result = json.loads(shell("collect.ps1", data=json.dumps(request)).stdout)
    statuses = {key:save_page(db, key, result[key]) for key in CHANNELS}
    return statuses, any(len(p["events"]) >= limit for p in result.values())


def flush(db, send):
    # Bound serialized bytes as well as item count for large non-ASCII fields.
    records, size = [], 256
    for row in db.execute("SELECT id,body FROM pending ORDER BY id LIMIT 100"):
        size += len(row["body"])+2
        if size > 900000:
            break
        records.append(row)
    if not records:
        return False
    ack = send("events", {"events":[json.loads(r["body"]) for r in records]})
    if ack.get("accepted", -1)+ack.get("duplicates", -1) != len(records):
        raise ValueError("Incomplete server acknowledgement")
    with db:
        db.execute("DELETE FROM pending WHERE id<=?", (records[-1]["id"],))
    return True


def execute_action(kind, allow_scan):
    if kind not in ("defender_status", "defender_quick_scan"):
        return "failed", "Unsupported response action"
    if kind == "defender_quick_scan" and not allow_scan:
        return "failed", "Quick scans are disabled by local policy"
    try:
        output = shell("respond.ps1", [kind], timeout=1800).stdout.strip()
        return "succeeded", output[:2000] or "Command completed"
    except subprocess.TimeoutExpired:
        return "unknown", "Command timed out. Check Defender logs before retrying."
    except (OSError, subprocess.CalledProcessError) as exc:
        return "failed", f"Defender command failed ({type(exc).__name__}). Check local privileges and Defender availability."


def sync_actions(db, send, pool, active, allow_scan):
    if active and active[1].done():
        ident, future = active
        state, result = future.result()
        with db:
            db.execute("UPDATE outcomes SET state=?,result=? WHERE id=?", (state, result, ident))
        active = None
    for row in db.execute("SELECT * FROM outcomes WHERE state!='running'").fetchall():
        # If delivery fails after recording a result, the next pass retries only the report.
        send("result", dict(row))
        with db:
            db.execute("DELETE FROM outcomes WHERE id=?", (row["id"],))
    if active is None:
        action = send("claim", {})["action"]
        if action:
            with db:
                db.execute("INSERT INTO outcomes VALUES(?,'running','')", (action["id"],))
            active = action["id"], pool.submit(execute_action, action["kind"], allow_scan)
    return active


def run(path):
    if os.name != "nt":
        raise ValueError("Live collection requires Windows. Use the demo on other systems.")
    import msvcrt
    cfg = config(path)
    cfg["state_dir"].mkdir(parents=True, exist_ok=True)
    # Windows releases this byte-range lock when the process exits.
    with (cfg["state_dir"]/"agent.lock").open("a+b") as lock:
        lock.seek(0)
        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        with closing(open_spool(cfg["state_dir"]/"spool.db")) as db, ThreadPoolExecutor(max_workers=1) as pool:
            loop(db, cfg, pool)


def loop(db, cfg, pool):
    with db:
        db.execute("""UPDATE outcomes SET state='unknown',result='Agent restarted before recording the outcome.'
                      WHERE state='running'""")
    def send(route, data):
        return post(cfg, route, data)
    active = None
    retry, delay, next_health = 0, 3, 0
    previous = None
    while True:
        fast = False
        try:
            sources, fast = collect(db, cfg)
        except (ValueError, OSError, subprocess.SubprocessError) as exc:
            logging.warning("Collection unavailable (%s)", type(exc).__name__)
            sources = dict.fromkeys(CHANNELS, "unavailable: collector error")
        if time.monotonic() >= retry:
            try:
                if time.monotonic() >= next_health or previous != sources:
                    send("heartbeat", {"sources":sources, "pending":depth(db), "allow_scan":cfg["allow_scan"],
                                      "agent_version":__version__})
                    previous, next_health = sources, time.monotonic()+45
                for _ in range(4):
                    if not flush(db, send):
                        break
                active = sync_actions(db, send, pool, active, cfg["allow_scan"])
                delay = 3
            except (OSError, ValueError) as exc:
                logging.warning("Server sync failed (%s); local collection continues", type(exc).__name__)
                retry = time.monotonic()+delay+random.random()
                delay = min(120, delay*2)
        time.sleep(1 if fast else 10)
