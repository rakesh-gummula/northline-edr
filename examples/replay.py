"""Submit the bundled fixtures using a separately enrolled training endpoint."""
import argparse
import json
from pathlib import Path
from northline.agent import config, post

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    args = parser.parse_args()
    cfg = config(args.config)
    fixture = Path(__file__).with_name("events.jsonl")
    events = [json.loads(line) for line in fixture.read_text(encoding="utf-8").splitlines()]
    print(json.dumps(post(cfg, "events", {"events":events})))
