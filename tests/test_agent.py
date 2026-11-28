import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from northline import agent
from northline.demo import sample
from northline.db import now


class AgentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = agent.open_spool(Path(self.temp.name)/"spool.db")
        self.addCleanup(self.db.close)
        self.event = sample("defender", 1116, 1, now(), {"ThreatName":"Training"})
        self.page = {"status":"ok", "events":[self.event], "cursor":{"id":1, "stamp":"t"}, "gap":False}

    def test_outbox_retries_before_removal(self):
        agent.save_page(self.db, "defender", self.page)
        def fail(*_):
            raise OSError("offline")
        with self.assertRaises(OSError):
            agent.flush(self.db, fail)
        self.assertEqual(agent.depth(self.db), 1)
        with self.assertRaises(ValueError):
            agent.flush(self.db, lambda *_:{"accepted":0, "duplicates":0})
        self.assertTrue(agent.flush(self.db, lambda *_:{"accepted":0, "duplicates":1}))
        self.assertEqual(agent.depth(self.db), 0)

    def test_atomic_checkpoint_and_outbox(self):
        self.db.execute("""CREATE TRIGGER fail_cursor BEFORE INSERT ON cursors BEGIN
                           SELECT RAISE(ABORT,'full'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            agent.save_page(self.db, "defender", self.page)
        self.assertEqual(agent.depth(self.db), 0)

    def test_channel_gaps_are_visible(self):
        status = agent.save_page(self.db, "defender", dict(self.page, gap=True))
        self.assertIn("1 log discontinuities", status)
        self.assertIn("1 log discontinuities", agent.save_page(self.db, "defender", self.page))
        self.assertEqual(agent.save_page(self.db, "security", {"status":"unavailable"}), "unavailable")

    def test_response_allowlist_and_scan_opt_in(self):
        with patch.object(agent, "shell") as shell:
            for kind in ("other", "defender_quick_scan"):
                self.assertEqual(agent.execute_action(kind, False)[0], "failed")
            shell.assert_not_called()
            shell.return_value.stdout = "Defender status"
            self.assertEqual(agent.execute_action("defender_status", False), ("succeeded", "Defender status"))

    def test_unknown_results_are_retried_without_reexecution(self):
        self.db.execute("INSERT INTO outcomes VALUES('fixture','unknown','Agent restarted')")
        self.db.commit()
        calls = []
        def send(route, data):
            calls.append(route)
            if route == "result":
                raise OSError("offline")
        with self.assertRaises(OSError):
            agent.sync_actions(self.db, send, None, None, False)
        self.assertEqual(calls, ["result"])
        self.assertEqual(self.db.execute("SELECT state FROM outcomes").fetchone()[0], "unknown")

    def test_transport_and_config(self):
        path = Path(self.temp.name)/"agent.json"
        def load(url, **kw):
            path.write_text(json.dumps(dict(url=url, state_dir="state", token_file="key", **kw)))
            return agent.config(path)
        self.assertFalse(load("https://edr.example.test")["allow_scan"])
        self.assertEqual(load("http://127.0.0.1:8000")["token_file"].parent, path.parent)
        for url in ("http://edr.test", "https://user@server", "https://server/path", "file:///tmp"):
            with self.assertRaises(ValueError):
                load(url)
        with self.assertRaises(ValueError):
            load("https://server", allow_scan="no")
