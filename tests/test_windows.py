import json
import os
import unittest

from northline import agent
from northline.rules import CHANNELS, normalize


@unittest.skipUnless(os.name == "nt", "live Windows event logs required")
class WindowsCollection(unittest.TestCase):
    def test_live_reader_initialization_and_checkpoint(self):
        req = {"cursors":{}, "command_lines":False, "limit":3}
        first = json.loads(agent.shell("collect.ps1", data=json.dumps(req)).stdout)
        self.assertEqual(set(first), set(CHANNELS))
        ok = {k:v for k, v in first.items() if v["status"] == "ok"}
        self.assertTrue(ok, "At least one Windows channel must be readable")
        self.assertTrue(all(not v["events"] for v in ok.values()))
        req["cursors"] = {k:v["cursor"] for k, v in ok.items()}
        second = json.loads(agent.shell("collect.ps1", data=json.dumps(req)).stdout)
        self.assertTrue(any(v["status"] == "ok" for v in second.values()))
        for part in second.values():
            for event in part["events"]:
                normalize(event)
                self.assertNotIn("CommandLine", event["fields"])
