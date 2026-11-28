import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from northline.__main__ import main
from northline.db import database, init, issue, now
from northline.demo import sample
from northline.rules import ingest


class Maintenance(unittest.TestCase):
    def test_suppression_scope_expiry_and_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"hub.db"
            init(path)
            with database(path, True) as db:
                for host in ("one", "two"):
                    issue(db, host, "agent")
            main(["--db", str(path), "suppress", "one", "DEF-001", "--hours", "1", "--reason", "Scheduled pilot"])
            e = sample("defender", 1116, 1, now(), {})
            with database(path, True) as db:
                ingest(db, "one", [e])
                ingest(db, "two", [e])
                db.execute("UPDATE suppressions SET until=0")
                ingest(db, "one", [dict(e, record=2)])
                self.assertEqual(db.execute("SELECT count(*) FROM alerts").fetchone()[0], 2)
                self.assertEqual(db.execute("SELECT count(*) FROM events").fetchone()[0], 3)
            dest = Path(tmp)/"backup.db"
            with contextlib.redirect_stdout(io.StringIO()):
                main(["--db", str(path), "backup", str(dest)])
            with database(dest) as db:
                self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0], "ok")
                self.assertEqual(db.execute("SELECT count(*) FROM alerts").fetchone()[0], 2)
            with self.assertRaises(FileExistsError):
                main(["--db", str(path), "backup", str(dest)])
