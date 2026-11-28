import io
import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from northline import demo
from northline.db import database, init, issue, now
from northline.rules import CATALOG, canonical, indicators, matches
from northline.service import prune
from northline.web import App


class Pipeline(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)/"db"
        init(self.path)
        with database(self.path, True) as db:
            self.keys = {n:issue(db, n, r) for n, r in (("host1", "agent"), ("host2", "agent"), ("read", "viewer"),
                        ("soc", "analyst"), ("ir", "responder"))}
        self.app = App(self.path)

    def req(self, path, user="ir", data=None, expected=200):
        url, _, query = path.partition("?")
        body = json.dumps(data).encode() if data is not None else b""
        env = {"REQUEST_METHOD":"POST" if data is not None else "GET", "PATH_INFO":"/api/"+url,
             "QUERY_STRING":query, "HTTP_AUTHORIZATION":"Bearer "+self.keys.get(user, "bad"),
             "CONTENT_TYPE":"application/json", "CONTENT_LENGTH":str(len(body)), "wsgi.input":io.BytesIO(body)}
        result = []
        raw = b"".join(self.app(env, lambda s, h:result.append(s)))
        self.assertEqual(int(result[0].split()[0]), expected, raw)
        return json.loads(raw)

    def event(self, n=1, channel="defender", code=1116, fields=None, at=None):
        return demo.sample(channel, code, n, at or now()-60, fields or {})

    def send(self, *batch, expected=200, host="host1"):
        return self.req("agent/events", host, {"events":list(batch)}, expected)

    def open_alert(self):
        self.send(self.event())
        return self.req("alerts")["items"][0]["id"]

    def test_atomic_ingest_replay_and_host_isolation(self):
        e = self.event()
        self.send(e, dict(e, record="bad"), expected=400)
        self.assertEqual(self.req("events")["items"], [])
        self.assertEqual(self.send(e), {"accepted":1, "duplicates":0})
        self.assertEqual(self.send(e), {"accepted":0, "duplicates":1})
        self.send(e, host="host2")
        self.assertEqual(len(self.req("alerts")["items"]), 2)
        self.assertEqual(len(self.req("events?host=host1")["items"]), 1)
        self.send(dict(e, host="forged"), expected=400)

    def test_detection_catalog(self):
        cases = [("defender", 1116, {}, "DEF-001"), ("defender", 5001, {}, "DEF-002"),
               ("security", 1102, {}, "AUD-001"), ("security", 4697, {}, "SVC-001"),
               ("security", 4732, {"TargetSid":"S-1-5-32-544"}, "IAM-001"), ("sysmon", 25, {}, "PRC-002"),
               ("sysmon", 1, {"ParentImage":r"C:\Office\EXCEL.EXE", "Image":r"C:\os\pwsh.exe"}, "PRC-001"),
               ("security", 4688, {"ParentProcessName":"WINWORD.exe", "NewProcessName":"cmd.Exe"}, "PRC-001"),
               ("sysmon", 13, {"TargetObject":r"HKU\id\Software\Microsoft\Windows\CurrentVersion\RunOnce\update"}, "REG-001")]
        for channel, code, f, rule in cases:
            with self.subTest(rule=rule):
                self.assertEqual(list(matches(channel, code, f)), [rule])
        self.assertEqual({c[-1] for c in cases}|{"IOC-001", "AUTH-001"}, set(CATALOG))
        self.assertFalse(list(matches("security", 4732, {"TargetSid":"S-1-5-32-545"})))
        self.assertFalse(list(matches("sysmon", 1, {"Image":"pwsh.exe", "ParentImage":"explorer.exe"})))

    def test_threshold_evidence_fixed_windows_and_late_events(self):
        start = now()//300*300-600
        f = {"TargetUserName":"alice", "IpAddress":"192.0.2.2"}
        events = [self.event(n+1, "security", 4625, f, start+n) for n in range(6)]
        self.send(*events[:4], self.event(70, "security", 4625, f, start+305))
        self.assertFalse(self.req("alerts")["items"])
        self.send(events[5], events[4], events[0])
        a = self.req("alerts")["items"]
        self.assertEqual([x["rule"] for x in a], ["AUTH-001"])
        self.assertEqual(self.req("alerts/"+str(a[0]["id"]))["evidence_count"], 6)

    def test_indicator_normalization_and_matching(self):
        digest = "a1"*32
        with database(self.path, True) as db:
            db.executemany("INSERT INTO indicators VALUES(?,?,'Test')",
                           [("sha256", digest), ("domain", "example.test"), ("ip", "2001:db8::1")])
        self.send(self.event(1, "sysmon", 1, {"Hashes":"MD5=abc,SHA256="+digest.upper()}),
                  self.event(2, "sysmon", 22, {"QueryName":"EXAMPLE.TEST."}),
                  self.event(3, "sysmon", 3, {"DestinationIp":"2001:0db8::1"}))
        self.assertEqual(len(self.req("alerts?rule=IOC-001")["items"]), 3)
        self.assertEqual(list(indicators({"DestinationIp":"bad", "Hashes":"SHA256=no"})), [])
        with self.assertRaises(ValueError):
            canonical("domain", "-oops.example")

    def test_permissions_and_rotation(self):
        aid = self.open_alert()
        self.req("alerts", "unknown", expected=401)
        self.req("alerts", "host1", expected=403)
        self.req("agent/claim", "read", {}, 403)
        self.req(f"alerts/{aid}/triage", "read", {}, 403)
        self.req(f"alerts/{aid}/actions", "soc", {}, 403)
        with database(self.path, True) as db:
            replacement = issue(db, "soc", "analyst")
        self.req("me", "soc", expected=401)
        self.keys["soc"] = replacement
        self.assertEqual(self.req("me", "soc")["role"], "analyst")
        with database(self.path, True) as db:
            db.execute("UPDATE principals SET digest=NULL WHERE name='soc'")
        self.req("me", "soc", expected=401)

    def test_triage_and_optimistic_state(self):
        aid = self.open_alert()
        data = {"status":"investigating", "expected_status":"open", "note":"Reviewing case."}
        self.req(f"alerts/{aid}/triage", "soc", data)
        self.req(f"alerts/{aid}/triage", "ir", data, 409)
        a = self.req(f"alerts/{aid}")
        self.assertEqual(a["notes"][0]["actor"], "soc")
        self.assertEqual(a["status"], "investigating")
        self.assertEqual(self.req("audit?operation=alert.triaged")["items"][0]["target"], str(aid))

    def test_scoped_response_lifecycle_and_idempotent_receipt(self):
        aid = self.open_alert()
        p = f"alerts/{aid}/actions"
        data = {"kind":"defender_quick_scan", "reason":"Review this detection."}
        self.req(p, "ir", data, 409)
        hb = {"sources":{"defender":"ok"}, "agent_version":"test", "allow_scan":True, "pending":0}
        self.req("agent/heartbeat", "host1", hb)
        action = self.req(p, "ir", data)
        self.req(p, "ir", data, 409)
        self.assertIsNone(self.req("agent/claim", "host2", {})["action"])
        self.assertEqual(self.req("agent/claim", "host1", {})["action"]["id"], action["id"])
        self.assertIsNone(self.req("agent/claim", "host1", {})["action"])
        receipt = {"id":action["id"], "state":"succeeded", "result":"Fixture completed"}
        self.req("agent/result", "host2", receipt, 404)
        self.req("agent/result", "host1", receipt)
        self.req("agent/result", "host1", receipt)
        self.req("agent/result", "host1", dict(receipt, state="failed"), 409)
        self.assertEqual(self.req(f"alerts/{aid}")["actions"][0]["state"], "succeeded")

    def test_concurrent_claim_and_replay(self):
        e = self.event()
        with ThreadPoolExecutor(3) as pool:
            counts = [f.result()["accepted"] for f in [pool.submit(self.send, e) for _ in range(3)]]
        self.assertEqual(sum(counts), 1)
        aid = self.req("alerts")["items"][0]["id"]
        self.req(f"alerts/{aid}/actions", "ir", {"kind":"defender_status", "reason":"Triage host posture"})
        with ThreadPoolExecutor(2) as pool:
            claims = [f.result()["action"] for f in [pool.submit(self.req, "agent/claim", "host1", {}) for _ in range(2)]]
        self.assertEqual(sum(bool(c) for c in claims), 1)

    def test_expiry_and_late_receipt(self):
        aid = self.open_alert()
        action = lambda:self.req(f"alerts/{aid}/actions", "ir", {"kind":"defender_status", "reason":"Check status"})["id"]
        first = action()
        with database(self.path, True) as db:
            db.execute("UPDATE actions SET updated=updated-901 WHERE id=?", (first,))
        self.assertIsNone(self.req("agent/claim", "host1", {})["action"])
        second = action()
        self.req("agent/claim", "host1", {})
        with database(self.path, True) as db:
            db.execute("UPDATE actions SET updated=updated-7201 WHERE id=?", (second,))
        self.req("agent/claim", "host1", {})
        self.req("agent/result", "host1", {"id":second, "state":"succeeded", "result":"Late receipt"})
        self.assertEqual({x["state"] for x in self.req(f"alerts/{aid}")["actions"]}, {"expired", "succeeded"})

    def test_validation_query_and_process_pivot(self):
        f = {"Image":"alpha.exe", "ProcessGuid":"{ABC}"}
        self.send(self.event(1, "sysmon", 1, f, now()-20), self.event(2, "sysmon", 1, {"ParentProcessGuid":"{ABC}"}, now()-100))
        a = self.req("events?limit=1")
        self.assertEqual(a["items"][0]["record"], 1)
        self.assertEqual(self.req("events?before="+str(a["next"]))["items"][0]["record"], 2)
        self.assertEqual(len(self.req("events?host=host1&process=%7Babc%7D")["items"]), 2)
        self.assertEqual(len(self.req("events?search=ALPHA")["items"]), 1)
        self.req("events?limit=600", "ir", expected=400)
        self.req("events?odd=1", "ir", expected=400)
        self.send(self.event(at=now()+3600), expected=400)
        self.send(self.event(fields={"Unknown":"x"}), expected=400)
        self.send(self.event(fields={"User":"x"*513}), expected=400)
        self.send(dict(self.event(), time="2024-01-01"), expected=400)

    def test_retention_preserves_open_evidence(self):
        aid = self.open_alert()
        self.send(self.event(2, "sysmon", 3))
        with database(self.path, True) as db:
            db.execute("UPDATE events SET received=0")
            self.assertEqual(prune(db, 30)["events"], 1)
        self.assertEqual(self.req(f"alerts/{aid}")["evidence_count"], 1)
        self.req(f"alerts/{aid}/triage", "ir", {"status":"closed", "expected_status":"open", "note":"Done"})
        with database(self.path, True) as db:
            db.execute("UPDATE alerts SET updated=0")
            self.assertEqual(prune(db, 30), {"events":1, "alerts":1, "actions":0})
