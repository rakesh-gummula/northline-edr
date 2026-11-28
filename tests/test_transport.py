"""Exercise the actual HTTP client, loopback listener and SQLite installation."""
import json
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from wsgiref.simple_server import make_server

from northline import agent, demo
from northline.__main__ import LocalLog
from northline.db import database, init, issue, now
from northline.web import App


class HTTPIntegration(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.path = base/"hub.db"
        init(self.path)
        with database(self.path, True) as db:
            (base/"key").write_text(issue(db, "WKS-test", "agent"))
            self.reader = issue(db, "reader", "viewer")
        server = make_server("127.0.0.1", 0, App(self.path), handler_class=LocalLog)
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval":0.02})
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        self.url = f"http://127.0.0.1:{server.server_port}"
        self.cfg = {"url":self.url, "token_file":base/"key"}

    def test_http_demo_assets_and_agent_to_analyst(self):
        for path, mime in (("/", "text/html"), ("/app.js", "text/javascript"), ("/app.css", "text/css")):
            with urlopen(self.url+path) as res:
                self.assertTrue(res.headers["Content-Type"].startswith(mime))
                self.assertGreater(len(res.read()), 100)
                self.assertIn("frame-ancestors 'none'", res.headers["Content-Security-Policy"])
        event = demo.sample("defender", 1116, 55, now(), {"ThreatName":"Training.Sample"})
        send = lambda route, body:agent.post(self.cfg, route, body)
        send("heartbeat", {"sources":{"defender":"ok"}, "pending":1, "allow_scan":False, "agent_version":"test"})
        self.assertEqual(send("events", {"events":[event]})["accepted"], 1)
        self.assertEqual(send("events", {"events":[event]})["duplicates"], 1)
        req = Request(self.url+"/api/alerts", headers={"Authorization":"Bearer "+self.reader})
        with urlopen(req) as res:
            item = json.load(res)["items"][0]
        self.assertEqual((item["rule"], item["host"]), ("DEF-001", "WKS-test"))

    def test_http_rejects_media_type_oversize_and_unauthenticated_requests(self):
        for header, body, expected in (({}, "{}", 401), ({"Content-Type":"text/plain"}, "{}", 415),
                ({"Content-Type":"application/json", "Content-Length":"1048577"}, "", 413)):
            h = dict(header)
            if header:
                h["Authorization"] = "Bearer "+self.cfg["token_file"].read_text()
            req = Request(self.url+"/api/agent/events", data=body.encode(), headers=h)
            with self.assertRaises(HTTPError) as err:
                urlopen(req)
            self.assertEqual(err.exception.code, expected)
            err.exception.close()
