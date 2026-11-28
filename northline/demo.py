"""Synthetic, disposable demo. No commands are executed on the host."""
import threading
from datetime import datetime, timezone

from . import __version__, service
from .db import database, issue, now
from .rules import ingest

DEMO_HOSTS = ("WKS-FIN-014", "WKS-ENG-032", "SRV-OPS-002")


def sample(channel, code, record, at, fields):
    return {"channel":channel, "code":code, "record":record,
            "time":datetime.fromtimestamp(at, timezone.utc).isoformat(), "fields":fields}


def seed(db):
    operator = issue(db, "demo.responder", "responder")
    current = now()
    for ix, host in enumerate(DEMO_HOSTS):
        issue(db, host, "agent")
        heartbeat(db, host)
        # Normal process starts give the hunt view a baseline across the day.
        batch = []
        for h in range(24):
            for n in range(2+((h*7+ix*2)%11)):
                at = min(current-100, current-(23-h)*3600-80-n*17)
                batch.append(sample("sysmon", 1, 10+h*20+n, at, {
                    "Image":r"C:\Windows\System32\RuntimeBroker.exe",
                    "ParentImage":r"C:\Windows\System32\svchost.exe",
                    "ProcessGuid":f"{{00000000-0000-0000-{ix:04d}-{h*20+n:012d}}}"}))
        for offset in range(0, len(batch), 100):
            ingest(db, host, batch[offset:offset+100])
    # Reserved documentation addresses and a synthetic DNS indicator.
    db.execute("INSERT INTO indicators VALUES('domain','beacon.example.test','Training feed')")
    guid = "{10000000-0000-4000-8000-000000000014}"
    sequence = [
        (2, "security", 4697, {"ServiceName":"InventorySync", "ServiceFileName":r"C:\Program Files\Inventory\sync.exe"}),
        (0, "sysmon", 1, {"ParentImage":r"C:\Program Files\Microsoft Office\WINWORD.EXE",
                     "Image":r"C:\Windows\System32\cmd.exe", "User":"DEMO\\a.chen", "ProcessGuid":guid}),
        (0, "sysmon", 22, {"Image":r"C:\Windows\System32\cmd.exe", "ProcessGuid":guid, "QueryName":"beacon.example.test"}),
        (2, "security", 4732, {"TargetSid":"S-1-5-32-544", "MemberSid":"S-1-5-21-100-200-300-1004"}),
        (1, "sysmon", 13, {"TargetObject":r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\TrainingItem"}),
        (0, "defender", 1116, {"ThreatName":"Demo.Training.Sample", "Path":r"C:\Training\sample.fixture"}),
        (0, "defender", 1117, {"ThreatName":"Demo.Training.Sample", "ActionName":"Quarantine"}),
    ]
    for n, (ix, channel, code, fields) in enumerate(sequence):
        ingest(db, DEMO_HOSTS[ix], [sample(channel, code, 3000+n, current-(8-n)*70, fields)])
    start = current//300*300-300
    ingest(db, DEMO_HOSTS[1], [sample("security", 4625, 4000+n, start+n*8,
            {"TargetUserName":"build.agent", "IpAddress":"192.0.2.40", "LogonType":"3"}) for n in range(6)])
    old = db.execute("SELECT id FROM alerts WHERE rule='SVC-001'").fetchone()[0]
    service.triage(db, "demo.responder", old, {"expected_status":"open", "status":"closed",
        "note":"Synthetic exercise: matched the scheduled inventory-agent deployment."})
    return operator


def heartbeat(db, host):
    service.heartbeat(db, host, {"sources":{"security":"ok", "sysmon":"ok", "defender":"ok"},
                               "pending":0, "allow_scan":True, "agent_version":__version__+"-demo"})


def simulator(path, stop: threading.Event):
    while not stop.wait(3):
        with database(path, write=True) as db:
            for host in DEMO_HOSTS:
                heartbeat(db, host)
                action = service.claim(db, host)["action"]
                if action:
                    service.finish(db, host, {"id":action["id"], "state":"succeeded", "result":
                        "Simulated response from a demo endpoint. No Windows command was executed."})
