"""Small WSGI application. The development listener is restricted to loopback."""
import json
import logging
import re
from http import HTTPStatus
from pathlib import Path
from urllib.parse import parse_qsl

from . import db as store
from . import service
from .db import Problem, check
from .rules import CATALOG, ingest

STATIC = Path(__file__).with_name("static")
ASSETS = {"/":("index.html", "text/html"), "/app.css":("app.css", "text/css"),
          "/app.js":("app.js", "text/javascript")}
MAX_BODY = 1024*1024


def payload(env):
    check(env.get("CONTENT_TYPE", "").split(";")[0].strip() == "application/json",
          "Expected application/json", 415)
    length = env.get("CONTENT_LENGTH", "")
    check(length.isascii() and length.isdigit() and len(length) <= 12, "Content-Length required", 411)
    check(int(length) <= MAX_BODY, "Request exceeds 1 MiB", 413)
    try:
        data = json.loads(env["wsgi.input"].read(int(length)).decode("utf-8"))
        # Reject non-finite numbers and unpaired surrogate escapes before database writes.
        json.dumps(data, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (ValueError, UnicodeError, RecursionError):
        raise Problem(400, "Invalid JSON") from None
    check(isinstance(data, dict), "Expected a JSON object")
    return data


class App:
    def __init__(self, path):
        self.path = path

    def __call__(self, env, respond):
        path, method = env.get("PATH_INFO", ""), env["REQUEST_METHOD"]
        status, mime = 200, "application/json"
        try:
            if method == "GET" and path in ASSETS:
                filename, mime = ASSETS[path]
                data = (STATIC/filename).read_bytes()
            elif method == "GET" and path == "/healthz":
                data = {"status":"up"}
            else:
                check(method in ("GET", "POST"), "Method unsupported", 405)
                check(path.startswith("/api/"), "Resource missing", 404)
                with store.database(self.path, write=method == "POST") as db:
                    actor, role = store.identify(db, env.get("HTTP_AUTHORIZATION", ""))
                    data = self.route(db, actor, role, path, method, env)
        except Problem as exc:
            status, data = exc.status, {"error":str(exc)}
        except Exception:
            logging.exception("Request processing failed")
            status, data = 500, {"error":"Internal server error"}
        if not isinstance(data, bytes):
            data = json.dumps(data, allow_nan=False).encode()
        headers = [("Content-Type", mime+"; charset=utf-8"), ("Content-Length", str(len(data))),
                   ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
                   ("Referrer-Policy", "no-referrer"), ("X-Frame-Options", "DENY"),
                   ("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")]
        if status == 401:
            headers.append(("WWW-Authenticate", 'Bearer realm="Northline"'))
        respond(f"{status} {HTTPStatus(status).phrase}", headers)
        return [data]

    def route(self, db, actor, role, path, method, env):
        if path.startswith("/api/agent/"):
            check(role == "agent", "Endpoint credential required", 403)
            check(method == "POST", "Expected POST", 405)
            body = payload(env)
            if path == "/api/agent/events":
                return ingest(db, actor, body.get("events"))
            if path == "/api/agent/heartbeat":
                return service.heartbeat(db, actor, body)
            if path == "/api/agent/claim":
                return service.claim(db, actor)
            if path == "/api/agent/result":
                return service.finish(db, actor, body)
            raise Problem(404, "Resource missing")
        check(role != "agent", "Operator credential required", 403)
        if method == "GET":
            query = env.get("QUERY_STRING", "")
            check(len(query) <= 2000, "Query too long")
            try:
                q = dict(parse_qsl(query, max_num_fields=12, keep_blank_values=True))
            except ValueError:
                raise Problem(400, "Invalid query") from None
            if path == "/api/me":
                return {"name":actor, "role":role}
            if path == "/api/summary":
                return service.summary(db)
            if path == "/api/hosts":
                return {"items":service.fleet(db)}
            if path == "/api/rules":
                return {"items":[{"id":k, "severity":v[0], "title":v[1], "guidance":v[2]} for k, v in CATALOG.items()]}
            if path in ("/api/events", "/api/alerts", "/api/audit"):
                return service.listing(db, path.split("/")[-1], q)
            m = re.fullmatch(r"/api/alerts/([0-9]{1,18})", path)
            if m:
                return service.detail(db, int(m[1]))
        if method == "POST":
            m = re.fullmatch(r"/api/alerts/([0-9]{1,18})/(triage|actions)", path)
            if m:
                check(role in ("analyst", "responder"), "Analyst role required", 403)
                if m[2] == "actions":
                    check(role == "responder", "Responder role required", 403)
                    return service.request_action(db, actor, int(m[1]), payload(env))
                return service.triage(db, actor, int(m[1]), payload(env))
        raise Problem(404, "Resource missing")
