# Deployment and operations

## Choose a pilot topology

Run one hub on a protected local disk, one TLS reverse proxy on that hub, and one enrolled agent per endpoint. The browser and agent use the same HTTPS origin. The package works from a Python 3.11+ source checkout. Installing it into a dedicated virtual environment also makes it available independent of the current directory.

```console
python -m venv .venv
```

Activate the environment for your shell. Install `python -m pip install .` on each Windows endpoint. Install `python -m pip install ".[server]"` on the hub to include Waitress. Supply your organization's pinned, reviewed dependencies through its normal deployment process.

## Hub and TLS

Create the database under a service-owned directory. Grant the hub account write access to that directory and restrict access to the database, SQLite sidecars, exports and backups. Use an encrypted volume for persistent records. The global `--db` option or `NORTHLINE_DB` environment variable selects the database for every administrative command.

The following is a Linux hub example. Create `/var/lib/northline` with the service account as owner and mode `0700` before starting.

```sh
export NORTHLINE_DB=/var/lib/northline/hub.db
umask 077
python -m northline init
waitress-serve --listen=127.0.0.1:8765 --threads=8 --max-request-body-size=1048576 --call northline.__main__:factory
```

Supervise this process with the organization's service manager. Terminate TLS at the proxy and restrict the upstream listener to loopback. A minimal Caddy site block for a domain you control is shown below. Configure the certificate issuer and DNS for your environment, enable ingress rate limits at your gateway, and avoid logging credentials, event searches or request bodies.

```caddyfile
edr.example.org {
    request_body {
        max_size 1MiB
    }
    reverse_proxy 127.0.0.1:8765
}
```

Endpoints must trust the certificate chain and the DNS name. The agent uses Python's HTTPS verification and rejects redirects. Its HTTP exception is limited to literal loopback IP addresses. Use `GET /healthz` for process liveness and authenticated fleet checks for endpoint readiness. [Waitress runner](https://docs.pylonsproject.org/projects/waitress/en/stable/runner.html) · [Caddy reverse proxy](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy)

## Enroll and operate an endpoint

1. Provision a dedicated Windows identity with read access to the event channels in scope. Security log access depends on local and domain policy. Test the exact runtime identity using `python -m northline check-windows`. Missing or unreadable channels appear individually in Fleet.
2. Issue one agent key using a stable, unique host asset name. Store it as plain UTF-8 text inside an administrator-managed configuration directory. PowerShell 5.1 output redirection can create UTF-16 files. Use your secret provisioner or save explicitly as UTF-8. Rotating a key uses the same `issue NAME agent` command. The agent rereads the token file on each request.
3. Put `agent.json` and `endpoint.token` under `C:\ProgramData\Northline`. Pre-create a `state` subdirectory. Give the agent read access to the config, token, interpreter and installed package, plus modify access to `state`. Restrict other local users' read/write permissions. Keep executables and PowerShell scripts in administrator-managed directories. Use your script-signing policy for both scripts.
4. Copy the example config. Set `url` to your hub origin. Both relative paths resolve against the configuration file. Leave `command_lines` disabled unless the extra data is approved. `allow_scan` controls whether a responder can request a Defender quick scan. Verify Defender availability and the account's permissions before enabling it.
5. Run the agent in the foreground to verify enrollment. For unattended operation, deploy the same command through a managed Windows task at startup. Configure a dedicated account, restart on failure, no execution time limit, and one running instance. Supply an absolute path to the managed Python executable. The arguments are `-I -m northline agent --config "C:\ProgramData\Northline\agent.json"`. Isolated mode requires a package installed in the selected Python environment. Capture agent warnings in your service manager or approved logging wrapper.

To retire an endpoint, stop its managed task, revoke its credential on the hub, and remove the local secrets and spool according to your retention policy. Revocation preserves its evidence and audit history.

## Event coverage and collection behaviour

| Source | Selected Windows IDs | Prerequisite |
| --- | --- | --- |
| Security | 1102, 4625, 4688, 4697, 4720, 4732 | Appropriate Windows auditing and permission to read Security |
| Microsoft-Windows-Windows Defender/Operational | 1000, 1001, 1116, 1117, 5001 | Microsoft Defender Antivirus emits the relevant event |
| Microsoft-Windows-Sysmon/Operational | 1, 3, 11, 13, 22, 25 | Sysmon installed and configured to log the selected types |

Coordinate audit settings with your Windows team. Process creation, service installation, account/group management and failed-logon auditing determine the respective Security coverage. Sysmon network connection logging requires configuration. Review local storage impact before enabling higher-volume categories. [Sysmon events](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) · [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent)

A new channel cursor starts at the current tail. Each subsequent page advances its cursor in the same local transaction that adds its events to the outbox. If a saved record has been cleared or overwritten, the reader resumes from the oldest retained data, replays overlapping events safely and increments that channel's discontinuity counter. When the outbox reaches capacity (approximately 50,000 records), collection pauses before advancing cursors. Size Windows logs for the expected outage. Offline periods longer than Windows log retention can cause permanent gaps.

The hub accepts timezone-aware event timestamps up to five minutes ahead of its clock. Keep clocks synchronized. An unavailable server leaves events queued. Authentication, certificate or validation failures appear as repeated sync warnings. Fix the reported cause before resuming delivery. Queue depth is the last reported sample. An offline host's stored depth may be stale.

## Identities, tuning and response

| Identity | Capabilities |
| --- | --- |
| Agent | Submit events and health, claim its own actions, report its own outcomes |
| Viewer | Read telemetry, alerts, fleet health, rules, and audit |
| Analyst | Viewer capabilities plus alert status changes and investigation notes |
| Responder | Analyst capabilities plus predefined endpoint response requests |
| Hub administrator | Local CLI access to credential issuance, revocation, indicators, suppressions, backups and pruning |

```console
python -m northline issue shift.viewer viewer
python -m northline revoke shift.viewer
python -m northline indicator-add domain beacon.example.test "Training feed"
python -m northline indicator-remove domain beacon.example.test
python -m northline suppress WKS-PILOT-01 SVC-001 --hours 2 --reason "Approved inventory rollout"
python -m northline unsuppress WKS-PILOT-01 SVC-001
```

Indicators apply to newly ingested events. SHA-256 matching reads the Windows `Hashes` field. IP matching uses `DestinationIp` and domain matching uses `QueryName`. A suppression prevents new alerts for one host and one rule for 1–168 hours. Events remain searchable, and existing correlation alerts can still acquire supporting evidence. Changes are recorded in Audit.

Response actions originate from an open or investigating alert and require a reason. The agent implements only `defender_status` and `defender_quick_scan`. A status check returns selected Defender posture values. A quick scan invokes `Start-MpScan -ScanType QuickScan` and uses Defender's existing remediation policy. Corroborate scan activity in events 1000 and 1001. [Start-MpScan](https://learn.microsoft.com/en-us/powershell/module/defender/start-mpscan)

Queued requests expire after 15 minutes. Dispatch is atomic and occurs at most once per action ID. If an agent disappears after dispatch, the action becomes **unknown** after two hours. A late agent receipt can resolve it. A restarted agent reports an interrupted local action as unknown. Check endpoint logs before submitting a fresh request. A server crash or lost dispatch reply can leave an action unexecuted with an unknown outcome.

## Backups, retention and recovery

```console
python -m northline backup /protected/backups/northline-001.db
python -m northline prune --days 30
```

Schedule these commands with your service manager. Backups use SQLite's online backup API and require a new destination filename. Backups contain credential digests and telemetry. Restore by stopping the service and selecting a recovered copy in a **fresh directory**, then test database integrity, sign-in, ingestion and response state before reconnecting endpoints. Rotate affected keys after restoring an older snapshot and reconcile outstanding actions against endpoint logs before enabling response.

Pruning removes aged terminal response actions, aged closed alerts without remaining action records, and aged unreferenced events. Open investigations retain their evidence. Retention uses hub receipt time for events and last update time for alerts and actions. Audit records remain until separately archived under your policy. `prune` is a destructive administrative command. Verify a backup before your first run.

## Pilot acceptance

- Check the channel statuses on a representative Windows workstation and server under the final agent identity.
- After the first heartbeat, confirm newly generated, benign process or DNS activity arrives when the relevant source is enabled.
- Temporarily stop the pilot hub, generate benign activity, then bring it back. Confirm queued records arrive once and the outbox drains.
- Use the synthetic fixture under a separate asset identity to verify alert creation and repeatable ingestion. [Replay guide](api.md)
- Verify each operator role, credential revocation and audit attribution. Request Defender status on a consenting pilot host. If enabled, verify a quick scan and its Windows events under the intended account.
- Measure ingestion rate, maximum queue depth, disk growth, hunt latency and recovery time at your expected event volume. Record the results before expanding deployment.
