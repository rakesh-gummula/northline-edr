# Northline EDR

Northline collects Windows endpoint events and turns them into alerts an analyst can investigate and act on. Follow a suspicious process from its Office parent to its network activity, review the evidence, request a Defender quick scan, and keep the decision and outcome with the alert.

**Status:** version 0.1.0, suitable for evaluation and controlled pilots. The hub uses one SQLite database. Fleet-scale throughput, high availability, and resistance to a hostile local administrator require separate validation and engineering.

## Run the demo

From the repository root, with **Python 3.11 or newer**, run:

```console
python -m northline demo
```

Open the loopback URL printed in the terminal and paste the generated responder key. The demo includes three synthetic endpoints, ten available detection rules, seven seeded alerts, and a simulated endpoint worker. Everything runs locally using the Python standard library. Ctrl+C ends the demo and removes its temporary database.

1. Open **Office application launched a shell** on the overview.
2. Expand its Sysmon evidence and select **Follow process and children**. The timeline includes a DNS query with the same process GUID.
3. Open **Local indicator matched · Training feed** from **Alerts** and inspect the matched domain.
4. Change the alert to **Investigating** and add a note. Request **Collect Defender status** with a reason.
5. After a few seconds, select **Refresh action status**. The simulated result appears on the alert. **Audit** records who requested it, which endpoint claimed it, and the outcome.

## Implemented capabilities

| Area | What ships |
| --- | --- |
| Windows sensor | Security, Defender Operational, and optional Sysmon Operational inputs. Per-channel cursors, durable offline queue, replay deduplication, and log discontinuity reporting. |
| Detection | Event-field and parent/child rules, fixed-window failed-logon correlation, local SHA-256/domain/IP indicators, and temporary host-specific rule suppression. |
| Investigation | Severity and status filters, event-field search, endpoint timelines, process GUID pivots, JSONL page export, evidence, notes, and triage history. |
| Response | Responder-only Defender status checks and locally enabled quick scans. Typed actions, per-host dispatch, deadlines, stored outcomes, and audit records. |
| Operations | Fleet health, channel readability, queue depth, per-principal credential rotation and revocation, consistent backups, retention pruning, and a read API for integrations. |

## Architecture

```mermaid
flowchart TD
    Logs["Windows event channels"] --> Sensor["Windows agent"]
    Sensor --> Queue["Local SQLite outbox"]
    Queue --> Hub["Authenticated ingestion API"]
    Hub --> Rules["Detection and correlation"]
    Rules --> Cases["Events and alerts"]
    Cases --> Console["Analyst console"]
    Console --> Actions["Audited response queue"]
    Actions -->|Endpoint polls| Sensor
    Sensor -->|Action receipt| Hub
```

The hub derives the endpoint identity from its credential. A batch and its alerts commit in one transaction. A retry after a lost acknowledgement produces duplicate counts and preserves the original evidence. Endpoint response uses a separate, single-delivery action queue.

## Connect a Windows endpoint

Use a fresh database for real endpoints. On the hub, from a protected working directory:

```console
python -m northline init
python -m northline issue analyst.alex analyst
python -m northline issue responder.sam responder
python -m northline issue WKS-PILOT-01 agent
python -m northline serve
```

Each `issue` prints a distinct key. Give the operator keys to their owners and provision the endpoint key as a protected UTF-8 file. For a same-machine pilot the URL is `http://127.0.0.1:8765`. A remote endpoint requires HTTPS. The deployment guide includes the reverse proxy setup, identity and file permissions, and startup configuration. [Deployment and operations](docs/deployment.md)

On Windows, place a copy of `deploy/agent.example.json` and the token in a protected configuration directory. Adjust the origin and paths, then run from the source checkout or installed package:

```powershell
python -m northline check-windows
python -m northline agent --config "C:\ProgramData\Northline\agent.json"
```

The first successful read starts at the end of each available log. Subsequent events appear in **Hunt**. In **Fleet**, open the endpoint and verify channel health under the same Windows identity used for ongoing collection.

## Detection coverage

| Rule | Trigger | Scope or common benign explanation |
| --- | --- | --- |
| DEF-001 | Defender 1116, threat detected | Review subsequent 1117 action events to determine what Defender did. |
| DEF-002 | Defender 5001, real-time protection disabled | Check maintenance windows and policy changes. |
| AUD-001 | Security 1102, audit log cleared | Compare the actor and time with approved administration. |
| IAM-001 | Security 4732 with the local Administrators group SID | Check the added member against access approvals. |
| SVC-001 | Security 4697, service installed | Software deployments frequently install services. |
| PRC-001 | An Office parent launches a selected shell or script host in Security 4688 or Sysmon 1 | Review user context and process lineage. Both sources can report the same process. |
| PRC-002 | Sysmon 25, process tampering | Requires a Sysmon configuration that emits this event. |
| REG-001 | Sysmon 13 writes a Windows CurrentVersion Run or RunOnce value | Compare with authorized startup software. |
| AUTH-001 | Five Security 4625 events for the same host, account and source within one UTC-aligned five-minute bucket | A stale service password can produce this pattern. Counts restart at each bucket boundary. |
| IOC-001 | A configured destination IP, queried domain, or SHA-256 matches an incoming event | Exact canonical match. Domains are case-insensitive and ignore a trailing dot. |

## Tests and repository guide

```console
python -m unittest discover -s tests -v
```

The suite exercises ingestion over HTTP, concurrent replay, role boundaries, response ownership, offline acknowledgements, rule scope, retention and backup integrity. The Windows job also reads live event-log cursors. The browser job walks through demo triage and response.

| Path | Contents |
| --- | --- |
| `northline/agent.py` and `northline/windows/` | Endpoint collector, durable spool, PowerShell event reader, and Defender actions |
| `northline/web.py`, `service.py`, `rules.py`, `db.py` | HTTP API, workflows, detections, and persistence |
| `northline/static/` | Analyst console, served directly by the hub |
| `examples/` | Synthetic JSONL records and a replay client |
| `docs/` | Deployment, operations, integration contract, and pilot acceptance steps |
| `.github/workflows/` | Windows and Linux verification |

[Deployment guide](docs/deployment.md) · [API and replay guide](docs/api.md) · [Security policy](SECURITY.md) · [Contribution guide](CONTRIBUTING.md) · [MIT license](LICENSE)

## Windows event references

Microsoft documents the event sources and audit settings that determine which records the agent can receive. [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) · [Defender event IDs](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus) · [Failed logon](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625) · [Process creation](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688) · [Service installation](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4697)
