# HTTP API and replay

Paths are relative to the hub origin. Authenticated requests carry `Authorization: Bearer <credential>`. POST bodies are UTF-8 JSON with a content length and a 1 MiB limit. Status codes include 400 for validation, 401 for missing or revoked credentials, 403 for role mismatch, 404 for a missing resource, 409 for a state conflict, and 413 for an oversized body. Errors have the form `{"error":"message"}`.

## Endpoint protocol

| Method and path | Request | Response |
| --- | --- | --- |
| POST `/api/agent/events` | `{"events":[...]}`, 1–100 records | Counts for `accepted` and `duplicates` |
| POST `/api/agent/heartbeat` | `sources` map, `pending` count, `agent_version` string and `allow_scan` boolean | `{"ok":true}` |
| POST `/api/agent/claim` | `{}` | `{"action":null}` or an object containing action `id` and `kind` under `action` |
| POST `/api/agent/result` | Action `id`, terminal `state` and text `result` | `{"ok":true}` |

```json
{
  "events": [{
    "channel": "defender",
    "code": 1116,
    "record": 301,
    "time": "2025-01-01T12:02:00Z",
    "fields": {"ThreatName": "Demo.Training.Sample", "Path": "C:\\Training\\sample.fixture"}
  }]
}
```

Event fields are allowlisted strings capped at 512 characters. The credential identifies the endpoint. Record identity combines endpoint, channel, Windows record ID and normalized UTC timestamp. A malformed record rolls back the entire batch. The sender may safely repeat the original batch after an ambiguous network result.

## Analyst API

| Method and path | Purpose |
| --- | --- |
| GET `/api/me` | Authenticated principal and role |
| GET `/api/summary` | Alert counts, fleet totals and hourly event bins |
| GET `/api/hosts` | Enrolled hosts and their last reported health |
| GET `/api/rules` | Detection catalog with severity and investigation guidance |
| GET `/api/alerts` | Filter by `host`, `status`, `severity` or `rule` |
| GET `/api/alerts/{id}` | Evidence count, latest 100 evidence rows, latest 100 notes and response history |
| GET `/api/events` | Filter by `host`, `channel`, `code`, `from`/`to` (inclusive epoch seconds), `search` or `process` |
| GET `/api/audit` | Filter by `actor` or `operation` |
| POST `/api/alerts/{id}/triage` | Analyst or responder. Send `status`, `expected_status` and `note`. A stale expected status yields 409. |
| POST `/api/alerts/{id}/actions` | Responder. Send `kind` and a 5–500 character `reason`. Returns action ID and initial state. |
| GET `/healthz` | Unauthenticated process liveness |

List endpoints for events, alerts and audit return `items` and `next`. Pass the returned integer as `before` and keep the other filters to retrieve the next page. `limit` defaults to 50 with a maximum of 200. Events sort by event time then ID, newest first. Audit and alerts sort by descending insertion ID. A process pivot requires both `host` and `process`. It matches the given GUID as a process or parent. The browser export contains only the visible page.

An integration can poll alert or audit pages newest first, remember the last processed ID, and page backwards until it encounters that ID. Repeated rows can occur across overlapping polls. For updated alert dispositions, consume the audit entries and refetch alert detail. Restrict full-field substring searches by endpoint and time range on large datasets.

## Exercise ingestion without a Windows host

Initialize a pilot hub following the README. Enroll a dedicated fixture identity, provision its token and make a local config from `deploy/agent.example.json`. Set the hub origin and token path, then run from the repository root:

```console
python -m northline issue replay-lab agent
python -m examples.replay --config /protected/replay-agent.json
python -m examples.replay --config /protected/replay-agent.json
```

Create the config and token file **after** issuing the key and **before** running the two replay commands. The first run against an empty identity accepts eight records and creates three alerts with the default rules. The second returns eight duplicates. The fixture uses fixed historical event times so replay produces identical identities. Read them in **Hunt** with the `replay-lab` endpoint filter. The hourly overview uses event time.

The fixture includes process and network records, five failed sign-ins and a synthetic Defender detection. It sends JSON records only. The demo worker is exclusive to `python -m northline demo`. A fixture-only identity does not poll or perform response actions.
