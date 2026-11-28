"""Administrative CLI and loopback development server."""
import argparse
import json
import logging
import os
import sqlite3
import sys
import tempfile
import threading
from contextlib import closing
from pathlib import Path
from wsgiref.simple_server import WSGIRequestHandler, make_server

from . import agent, demo, service
from .db import Problem, ROLES, audit, check, database, init, issue, now
from .rules import CATALOG, canonical
from .web import App


class LocalLog(WSGIRequestHandler):
    # Avoid placing hunting queries, including sensitive event fields, in access logs.
    def log_message(self, fmt, *args):
        pass


def factory():
    path = os.environ["NORTHLINE_DB"]
    check(Path(path).is_file(), "Initialize NORTHLINE_DB first")
    return App(path)


def listener(path, port, token=None):
    with make_server("127.0.0.1", port, App(path), handler_class=LocalLog) as server:
        print(f"Northline console   http://127.0.0.1:{server.server_port}/", flush=True)
        if token:
            print(f"Demo responder key  {token}\nPaste this key into the console. Ctrl+C ends the demo.", flush=True)
        server.serve_forever()


def parser():
    p = argparse.ArgumentParser(prog="python -m northline")
    p.add_argument("--db", default=os.environ.get("NORTHLINE_DB", "var/northline.db"), help="central SQLite path")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init", help="initialize the central database")
    for name in ("demo", "serve"):
        cmd = sub.add_parser(name)
        cmd.add_argument("--port", type=int, default=8765)
    cmd = sub.add_parser("issue", help="issue or rotate one credential")
    cmd.add_argument("name")
    cmd.add_argument("role", choices=ROLES)
    cmd = sub.add_parser("revoke")
    cmd.add_argument("name")
    for name in ("indicator-add", "indicator-remove"):
        cmd = sub.add_parser(name)
        cmd.add_argument("kind", choices=("ip", "domain", "sha256"))
        cmd.add_argument("value")
        if name.endswith("add"):
            cmd.add_argument("label")
    cmd = sub.add_parser("prune")
    cmd.add_argument("--days", type=int, required=True)
    cmd = sub.add_parser("suppress", help="temporarily mute new alerts for one host and rule")
    cmd.add_argument("host")
    cmd.add_argument("rule", choices=sorted(CATALOG))
    cmd.add_argument("--hours", type=int, required=True)
    cmd.add_argument("--reason", required=True)
    cmd = sub.add_parser("unsuppress")
    cmd.add_argument("host")
    cmd.add_argument("rule", choices=sorted(CATALOG))
    cmd = sub.add_parser("backup")
    cmd.add_argument("destination", type=Path)
    cmd = sub.add_parser("agent")
    cmd.add_argument("--config", required=True)
    sub.add_parser("check-windows")
    return p


def main(argv=None):
    a = parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    if os.name == "posix":
        os.umask(0o077)
    if a.cmd == "demo":
        stop = threading.Event()
        with tempfile.TemporaryDirectory(prefix="northline-demo-") as d:
            path = Path(d)/"demo.db"
            init(path)
            with database(path, write=True) as db:
                token = demo.seed(db)
            thread = threading.Thread(target=demo.simulator, args=(path, stop), daemon=True)
            thread.start()
            try:
                listener(path, a.port, token)
            finally:
                stop.set()
                thread.join()
        return
    if a.cmd == "agent":
        return agent.run(a.config)
    if a.cmd == "check-windows":
        check(os.name == "nt", "Requires a Windows endpoint")
        result = json.loads(agent.shell("collect.ps1", data='{"cursors":{},"limit":1,"command_lines":false}').stdout)
        print(json.dumps({k:v["status"] for k, v in result.items()}, indent=2))
        check(any(v["status"] == "ok" for v in result.values()), "No readable channels")
        return
    if a.cmd == "init":
        init(a.db)
        print("Initialized", a.db)
        return
    check(Path(a.db).is_file(), "Initialize the database first")
    if a.cmd == "serve":
        return listener(a.db, a.port)
    if a.cmd == "backup":
        # Reserve a new file before opening SQLite so existing backups are never overwritten.
        with a.destination.open("xb"):
            pass
        try:
            with closing(sqlite3.connect(a.db)) as source, closing(sqlite3.connect(a.destination)) as target:
                source.backup(target)
        except BaseException:
            a.destination.unlink(missing_ok=True)
            raise
        print("Backup written", a.destination)
        return
    with database(a.db, write=True) as db:
        if a.cmd == "issue":
            print(issue(db, a.name, a.role))
        elif a.cmd == "revoke":
            check(db.execute("UPDATE principals SET digest=NULL WHERE name=?", (a.name,)).rowcount,
                  "Principal missing")
            audit(db, "local-admin", "credential.revoked", a.name)
        elif a.cmd.startswith("indicator-"):
            value = canonical(a.kind, a.value)
            if a.cmd == "indicator-add":
                label = service.bounded_text(a.label, 1, 100, "label")
                db.execute("""INSERT INTO indicators VALUES(?,?,?) ON CONFLICT(kind,value)
                              DO UPDATE SET label=excluded.label""", (a.kind, value, label))
            else:
                db.execute("DELETE FROM indicators WHERE kind=? AND value=?", (a.kind, value))
            audit(db, "local-admin", a.cmd, a.kind+"/"+value)
        elif a.cmd == "suppress":
            check(1 <= a.hours <= 168, "Suppression duration must be 1–168 hours")
            reason = service.bounded_text(a.reason, 5, 500, "reason")
            check(db.execute("SELECT 1 FROM hosts WHERE host=?", (a.host,)).fetchone(), "Unknown host")
            until = now()+a.hours*3600
            db.execute("INSERT OR REPLACE INTO suppressions VALUES(?,?,?,?)", (a.host, a.rule, until, reason))
            audit(db, "local-admin", "rule.suppressed", a.host+"/"+a.rule, f"Until {until}: {reason}")
        elif a.cmd == "unsuppress":
            db.execute("DELETE FROM suppressions WHERE host=? AND rule=?", (a.host, a.rule))
            audit(db, "local-admin", "rule.unsuppressed", a.host+"/"+a.rule)
        elif a.cmd == "prune":
            print(json.dumps(service.prune(db, a.days)))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
    except (Problem, ValueError, OSError, sqlite3.Error) as exc:
        sys.exit(str(exc))
