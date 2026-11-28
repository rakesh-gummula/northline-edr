"""Transactional SQLite store. Each request or CLI operation owns a connection."""
import hashlib
import json
import re
import secrets
import sqlite3
import time
from contextlib import closing, contextmanager
from pathlib import Path

ROLES = ("agent", "viewer", "analyst", "responder")
NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}\Z")


class Problem(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def check(ok, message, status=400):
    if not ok:
        raise Problem(status, message)


SCHEMA = """
CREATE TABLE IF NOT EXISTS principals(
    name TEXT PRIMARY KEY, role TEXT NOT NULL, digest BLOB UNIQUE, issued INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS hosts(
    host TEXT PRIMARY KEY REFERENCES principals(name), last_seen INTEGER, health TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS events(
    id INTEGER PRIMARY KEY, host TEXT NOT NULL REFERENCES hosts(host), channel TEXT NOT NULL,
    code INTEGER NOT NULL, record INTEGER NOT NULL, ts INTEGER NOT NULL, stamp TEXT NOT NULL,
    received INTEGER NOT NULL, fields TEXT NOT NULL, account TEXT, source TEXT, process TEXT, parent TEXT,
    UNIQUE(host,channel,record,stamp));
CREATE INDEX IF NOT EXISTS event_time ON events(ts DESC,id DESC);
CREATE INDEX IF NOT EXISTS event_host_time ON events(host,ts DESC);
CREATE INDEX IF NOT EXISTS event_fail ON events(host, account, source, ts) WHERE channel='security' AND code=4625;
CREATE INDEX IF NOT EXISTS event_proc ON events(host,process);
CREATE INDEX IF NOT EXISTS event_parent ON events(host,parent);
CREATE TABLE IF NOT EXISTS alerts(
    id INTEGER PRIMARY KEY, host TEXT NOT NULL, rule TEXT NOT NULL, group_key TEXT NOT NULL,
    created INTEGER NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open',
    updated INTEGER NOT NULL, UNIQUE(host,rule,group_key));
CREATE INDEX IF NOT EXISTS alert_state ON alerts(status,id DESC);
CREATE TABLE IF NOT EXISTS evidence(
    alert INTEGER REFERENCES alerts(id) ON DELETE CASCADE,
    event INTEGER REFERENCES events(id), PRIMARY KEY(alert,event));
CREATE INDEX IF NOT EXISTS evidence_event ON evidence(event);
CREATE TABLE IF NOT EXISTS notes(
    id INTEGER PRIMARY KEY, alert INTEGER REFERENCES alerts(id) ON DELETE CASCADE,
    actor TEXT NOT NULL, at INTEGER NOT NULL, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS actions(
    id TEXT PRIMARY KEY, alert INTEGER REFERENCES alerts(id) ON DELETE SET NULL, host TEXT NOT NULL,
    kind TEXT NOT NULL, reason TEXT NOT NULL, actor TEXT NOT NULL, created INTEGER NOT NULL,
    updated INTEGER NOT NULL, state TEXT NOT NULL, result TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS active_action ON actions(host,kind) WHERE state IN ('queued','dispatched');
CREATE TABLE IF NOT EXISTS indicators(kind TEXT, value TEXT, label TEXT NOT NULL, PRIMARY KEY(kind,value));
CREATE TABLE IF NOT EXISTS suppressions(
    host TEXT REFERENCES hosts(host), rule TEXT, until INTEGER NOT NULL, reason TEXT NOT NULL,
    PRIMARY KEY(host,rule));
CREATE TABLE IF NOT EXISTS audit(
    id INTEGER PRIMARY KEY, at INTEGER NOT NULL, actor TEXT NOT NULL, operation TEXT NOT NULL,
    target TEXT NOT NULL, detail TEXT NOT NULL);
"""


@contextmanager
def database(path, write=False):
    with closing(sqlite3.connect(path, timeout=10)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        with db:
            yield db


def init(path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as db:
        db.execute("PRAGMA journal_mode=WAL")
        version = db.execute("PRAGMA user_version").fetchone()[0]
        check(version in (0, 1), "Unsupported database schema")
        db.executescript("BEGIN IMMEDIATE;\n" + SCHEMA + "\nPRAGMA user_version=1;\nCOMMIT;")


def now():
    return int(time.time())


def audit(db, actor, operation, target, detail=""):
    db.execute("INSERT INTO audit(at,actor,operation,target,detail) VALUES(?,?,?,?,?)",
               (now(), actor, operation, str(target), detail))


def issue(db, name, role):
    check(bool(NAME.fullmatch(name)) and role in ROLES, "Invalid principal name or role")
    prior = db.execute("SELECT role FROM principals WHERE name=?", (name,)).fetchone()
    check(not prior or prior[0] == role, "Principal exists with another role", 409)
    token = secrets.token_urlsafe(32)
    db.execute("""INSERT INTO principals VALUES(?,?,?,?) ON CONFLICT(name)
                  DO UPDATE SET digest=excluded.digest, issued=excluded.issued""",
               (name, role, hashlib.sha256(token.encode()).digest(), now()))
    if role == "agent":
        db.execute("INSERT OR IGNORE INTO hosts(host) VALUES(?)", (name,))
    audit(db, "local-admin", "credential.issued", name, role)
    return token


def identify(db, header):
    token = header.removeprefix("Bearer ")
    check(header.startswith("Bearer ") and 1 <= len(token) <= 128, "Credential required", 401)
    row = db.execute("SELECT name, role FROM principals WHERE digest=?",
                     (hashlib.sha256(token.encode()).digest(),)).fetchone()
    check(row is not None, "Invalid credential", 401)
    return row["name"], row["role"]


def rows(db, sql, args=()):
    return [dict(row) for row in db.execute(sql, args)]


def decode(row, key):
    row[key] = json.loads(row[key])
    return row
