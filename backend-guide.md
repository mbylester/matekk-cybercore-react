# Backend Guide

This guide describes how to configure, run, and exercise the FastAPI backend
locally. It also documents what is and is not yet connected to Supabase.

## What the backend does

- Serves the dashboard API and detection-agent API through one FastAPI app.
- Accepts batches of `log`, `fim`, and `process` events at `POST /api/events`.
- Requires the `X-API-Key` header for event ingestion. The key is configured as
  `SIEM_KEY`; it is not intended for browser-side use.
- Runs the configured pattern rules and SSH-failure correlation against
  ingested events.
- Stores detection agents, generated detection alerts, and case management
  records in PostgreSQL through SQLAlchemy.
- Stores dashboard application state in PostgreSQL, including asset status,
  integration toggles, playbook toggles/run counters, blocklist changes, and
  the initial demo/reference dataset.
- Retains normalized events and OCSF records for a configurable number of days.
- Provides health endpoints and interactive OpenAPI documentation.
- Provides dashboard endpoints. Their mutable state is persisted, while some
  metrics and reference content remain seeded sample data and external-service
  actions remain simulated.

There is currently no analyst login, OAuth2/OIDC integration, role-based
authorization, or wired audit logging. Do not expose the prototype to an
untrusted network. The API-key check is for machine ingestion, not analyst
authentication.

## Requirements and environment

Use Python 3.10 or newer and a PostgreSQL database such as Supabase. From the
repository root, install the backend dependencies:

```powershell
python -m pip install -r backend\requirements.txt
```

Create `backend\.env` (do not commit it) with your project values:

```dotenv
DATABASE_URL=postgresql+psycopg://USER:PASSWORD@HOST:PORT/postgres
SIEM_KEY=replace-with-a-long-random-secret
EVENT_READ_KEY=replace-with-a-different-long-random-secret
EVENT_RETENTION_DAYS=30
```

Keep `EVENT_READ_KEY` separate from the collector's `SIEM_KEY`. The collector
key only permits ingestion; the read key grants access to retained raw events
and should only be given to trusted investigation tooling.

Use the exact database host, port, username, and database from your Supabase
connection settings. URL-encode special characters in the password. Keep this
database URL private. The backend loads this `.env` file relative to its own
configuration module, so the working directory does not determine which file
is read.

The binary psycopg driver is included in the requirements. If installing or
updating it separately, use:

```powershell
python -m pip install "psycopg[binary]"
```

Bundled dashboard demo/reference data is copied into PostgreSQL's
`application_state` document the first time a dashboard endpoint reads it.
Subsequent updates to mutable dashboard settings are saved there and survive
backend restarts. This is persistence for the prototype UI; simulated
integrations, playbook runs, and host-isolation controls do not perform actions
in external products. Static dashboard metrics and threat-intelligence/map
examples are still sample data rather than live telemetry.

## Database migrations

Alembic is configured in `backend\alembic.ini`; `backend\migrations\env.py`
loads the database URL and the SQLAlchemy model metadata. From the repository
root:

```powershell
python -m alembic -c backend\alembic.ini current
python -m alembic -c backend\alembic.ini check
```

To create a new migration after changing ORM models:

```powershell
python -m alembic -c backend\alembic.ini revision --autogenerate -m "describe schema change"
```

Review the generated migration before applying it. Then apply pending
migrations and verify the current revision:

```powershell
python -m alembic -c backend\alembic.ini upgrade head
python -m alembic -c backend\alembic.ini current
```

The initial migration is `30e912bf5eb7_initial_schema.py`. Later migrations add
persistent alert status, the `ingested_events` table, and the
`application_state` table. Apply
`alembic upgrade head` to bring a database up to date. Migrations update the
schema; the dashboard's bundled demo data is seeded into `application_state`
on first use. Migrations do not import or recover prior in-memory changes or
data from local SQLite files.

## Run the API

From the repository root, start FastAPI:

```powershell
python -m uvicorn app.main:app --app-dir backend --reload --port 8000
```

Apply database migrations before using the updated alert schema:

```powershell
python -m alembic -c backend\alembic.ini upgrade head
```

Check health and API documentation:

- Liveness: `http://localhost:8000/health` (HTTP 200 means FastAPI is responding; inspect `database_available`, `queue.redis_available`, and `queue.worker_alive` for dependencies)
- Readiness: `http://localhost:8000/ready` (HTTP 200 means PostgreSQL and any enabled queue are ready; otherwise HTTP 503)
- Interactive Swagger UI: `http://localhost:8000/docs`
- OpenAPI schema: `http://localhost:8000/openapi.json`

The React development server proxies `/api` requests to FastAPI. Dashboard
routes are generally under `/api`; detection routes are under
`/api/detection`.

### Optional Redis Streams queue

The backend includes the Redis client in `requirements.txt`. Set
`REDIS_EVENT_QUEUE_ENABLED=true` in `backend\.env` to send accepted event
batches to Redis Streams for background processing. With the queue disabled,
the API processes events directly. Start the local Compose Redis service with
`docker compose up -d redis`, or point `REDIS_URL` at a reachable Redis server:

```dotenv
REDIS_EVENT_QUEUE_ENABLED=true
REDIS_URL=redis://localhost:6379/0
```

Restart FastAPI after changing these settings. When queueing is enabled, an
HTTP success from an ingestion route means the event batch was accepted into
the queue; check `/ready` and the retained-event endpoint to confirm that the
worker and database completed processing. The `events_queue_length` value in
health is the stream's total retained entries, not the number still waiting.
Use the consumer group's `lag` and `pending` values to assess outstanding work.

The Compose Redis service is a local development instance without
authentication or a persistent data volume. Do not expose it publicly or rely
on it for production durability. Install development/test dependencies with:

```powershell
python -m pip install -r backend\requirements-dev.txt
```

The test requirements pin `fakeredis` so Redis queue tests run without a live
Redis server. Run the backend suite from the `backend` directory with:

```powershell
..\.venv\Scripts\python.exe -m pytest -q
```

## Ingest a test event

Set the same `SIEM_KEY` value in the shell where you run the test request. Do
not put this key in frontend code or commit it:

```powershell
$env:SIEM_KEY = "test123"
$body = @{
    agent_id = "endpoint-001"
    hostname = "workstation-01"
    events = @(
        @{
            source = "log"
            platform = "linux"
            synthetic = $true
            log = "Failed password for testuser from 192.0.2.10"
        }
    )
} | ConvertTo-Json -Depth 5

Invoke-RestMethod `
    -Uri "http://localhost:8000/api/events" `
    -Method Post `
    -Headers @{ "X-API-Key" = $env:SIEM_KEY } `
    -ContentType "application/json" `
    -Body $body
```

The event `source` must be `log`, `fim`, or `process`. `platform` should be
`windows` or `linux` when known; the Linux-specific SSH, sudo, FIM, and process
rules require `platform: linux`. `ts` is optional and defaults to the current
Unix timestamp. A successful response includes the number of events received
and the number of alerts raised. The sample failed SSH login can match a
detection rule and create an alert.

Read the resulting records:

```powershell
Invoke-RestMethod "http://localhost:8000/api/detection/agents"
Invoke-RestMethod "http://localhost:8000/api/detection/alerts?synthetic=true"
```

The sample event is marked synthetic, so it is hidden from operational alert
queries by default. Synthetic test alerts can be queried explicitly with
`?synthetic=true`.

These detection read endpoints currently have no analyst authentication. Keep
them on a trusted development network until analyst authentication and
authorization are implemented.

## Install and run the Fluent Bit collector (Windows)

Fluent Bit collects records and forwards them to FastAPI; detection and alert
persistence happen in the backend. The checked-in configuration is
`collector\fluent-bit.yaml`. It uses `winlog` for the Windows `Application`,
`Setup`, and `Windows PowerShell` channels, and `winevtlog` for
`Microsoft-Windows-Sysmon/Operational`. It can also tail FIM and process
JSONL files. By default, it sends records to
`http://127.0.0.1:8000/api/events/fluent-bit` on the same computer.

### Isolated Windows lab collection profile

The default config stays conservative. For an authorized Windows lab VM, the
additional `collector\fluent-bit-windows-lab.yaml` profile collects Sysmon
Operational IDs 1, 3, 7, 8, 10, 11, 12, 13, 14, and 22; Security IDs 4624,
4625, 4648, 4672, 4688, 4698, 4720, 4722, 4732, 4768, 4769, and 1102;
PowerShell Operational ID 4104; and System ID 7045. Security and PowerShell
channels can require an elevated collector account and appropriate Windows
audit policy / PowerShell logging. Sysmon must be configured to emit the
requested event types.
The config contains environment-variable placeholders only; set the same
private `SIEM_KEY` used by the backend, plus `SIEM_HOST` and `HOSTNAME`, before
starting it:

```powershell
$env:SIEM_HOST = "127.0.0.1"
$env:HOSTNAME = $env:COMPUTERNAME
$env:FLUENT_BIT_CONFIG = (Join-Path $PWD "collector\fluent-bit-windows-lab.yaml")
powershell -ExecutionPolicy Bypass -File ".\collector\Start-FluentBit.ps1"
```

Set `SIEM_KEY` securely in the process environment or allow the launcher to
read it from the ignored `backend\.env` file. Do not place a real key in YAML,
source control, terminal screenshots, or chat. This profile filters Sysmon,
Security, PowerShell, and System events to the requested IDs.

For a beginner-friendly walkthrough, including multi-computer setup, see
[Windows Sysmon and Fluent Bit Setup](docs/WINDOWS_SYSMON_FLUENT_BIT_SETUP.md).

### Install

Download the Windows 64-bit ZIP or installer from the official
[Fluent Bit Windows installation page](https://docs.fluentbit.io/manual/installation/downloads/windows).
The checked-in launcher auto-detects the standard installer location or a
portable ZIP extracted under `%LOCALAPPDATA%\Matekk\fluent-bit-*`. For another
location, set `FLUENT_BIT_PATH` to the full path of `fluent-bit.exe`.

```text
C:\Users\<you>\AppData\Local\Matekk\fluent-bit-<version>\<package>\bin\fluent-bit.exe
```

For the portable package, verify its SHA-256 against the value published on
the official downloads page before extracting it.

### Configure the ingestion key and start the backend

Set `SIEM_KEY` in `backend\.env` to a long, private random value. Do not commit
the file, put the key in frontend code, or share it in screenshots. Keep
`DATABASE_URL` configured there as well. Restart the backend after changing
either value.

From the repository root, start the backend in one PowerShell window:

```powershell
python -m uvicorn app.main:app --app-dir backend --reload --port 8000
```

Confirm it is responding before starting the collector:

```powershell
Invoke-RestMethod http://127.0.0.1:8000/health
```

The collector must send the same `SIEM_KEY` that the backend uses. In a
separate **Administrator PowerShell** window, start the checked-in launcher
from any directory. Elevation may be required to read the Windows event-log
channels, especially Sysmon Operational:
It defaults to backend host `127.0.0.1`; set `SIEM_HOST` first if the backend is
on another computer:

```powershell
powershell -ExecutionPolicy Bypass -File "C:\path\to\matekk-cybercore-react\collector\Start-FluentBit.ps1"
```

The launcher sets the repository root, hostname, and default backend host,
prompts for a non-blank key if it is not already set, prints the number of
matching FIM JSONL files, and starts Fluent Bit. The process-scoped execution
policy bypass above does not change the machine's policy. To start Fluent Bit
manually:

```powershell
Set-Location "C:\path\to\matekk-cybercore-react"
$env:MATEKK_ROOT = (Get-Location).Path
$env:HOSTNAME = $env:COMPUTERNAME
$env:SIEM_HOST = "127.0.0.1"
$env:FLUENT_BIT_PATH = "$env:LOCALAPPDATA\Matekk\fluent-bit-<version>\<package>\bin\fluent-bit.exe"
$secureKey = Read-Host "Enter the same SIEM_KEY as the backend" -AsSecureString
$env:SIEM_KEY = [System.Net.NetworkCredential]::new("", $secureKey).Password
& $env:FLUENT_BIT_PATH -c "$PWD\collector\fluent-bit.yaml"
```

Keep Fluent Bit in the foreground while testing. It sends to
`SIEM_HOST:8000`, so the backend must be reachable on port 8000 from the
collector machine. The current configuration reads `Setup`, `Windows
PowerShell`, and `Application` through `winlog`, and Sysmon's Operational
channel through `winevtlog`.
Windows channel permissions may require an elevated Fluent Bit process; if
the Sysmon channel cannot be read, run the collector as Administrator and
check its startup output. `Security` is deliberately not enabled by default
because it needs elevated access and can produce substantial volume.

The collector now uses filesystem buffering under `collector\storage`, enables
checksums and its health-check endpoint, retries transient output errors
without a retry limit, and exposes local health, metrics, and storage endpoints
on `127.0.0.1:2020`. Set `MATEKK_ROOT` to the repository root before starting
Fluent Bit; the FIM and process tail inputs use it to build absolute Windows
paths using native Windows separators and enable UTF-8 path handling. The tail
inputs refresh their file globs every two seconds so newly created JSONL files
are detected promptly. The output
queue is capped at 1 GiB. At capacity, Fluent Bit discards the oldest queued
chunks to make room; this bounded queue is outage protection, not an unlimited
durable queue. Rejected chunks are kept under the storage directory for
investigation. Restart Fluent Bit after changing the configuration, and retain
the `collector\storage` directory and the input SQLite state files between
restarts.

### Verify Windows Event Log delivery

The current configuration includes `Application`. In another Administrator
PowerShell window, create a harmless test event:

```powershell
eventcreate /L APPLICATION /T INFORMATION /SO FluentBit-Test /ID 101 `
    /D "Harmless Fluent Bit connectivity test"
```

Confirm Windows recorded it:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Application'
    ProviderName = 'FluentBit-Test'
    Id = 101
} -MaxEvents 1 | Format-List TimeCreated, Id, ProviderName, Message
```

Then inspect Fluent Bit's terminal. A line containing `HTTP status=200` and a
response such as `{"received":1,"alerts":0}` confirms that the backend accepted
the event batch. A harmless event normally raises no alert; accepted records
are not all expected to appear on the Alerts page.

To add more Windows channels, edit the `channels` list in
`collector\fluent-bit.yaml`, then restart Fluent Bit. Add `Security` only when
needed and run with the privileges required to read it; it can generate
substantially more events.

### Sysmon event normalization

The Fluent Bit endpoint runs incoming records through the backend normalizer.
For records from `Microsoft-Windows-Sysmon/Operational`, it parses the
multiline `Message` fields and maps:

- Event ID 1 (Process Create) to `source: process`, using `Image`,
  `CommandLine`, `ProcessId`, and `User`.
- Event ID 2 (file creation time changed) to `source: fim` with
  `change_type: creation_time_changed`.
- Event ID 11 (File Create) to `source: fim` with `change_type: created`.
- Event IDs 23 and 26 (file deletion) to `source: fim` with
  `change_type: deleted`.
- Security Event ID 4688 to a process event using `NewProcessName`,
  `ParentProcessName`, `CommandLine`, `NewProcessId`, `ProcessId`, and
  `SubjectUserName` where provided. Command-line auditing must be enabled to
  receive `CommandLine`.
- PowerShell Event ID 4104 to a log event with `ScriptBlockText`,
  `ScriptBlockId`, and user context where provided.
- Security Event IDs 4720 and 4732 to log events with account/group fields
  preserved for the matching rules.

All normalized events also retain a `fields` dictionary containing flattened
query keys, canonical names such as `Image`, `ParentImage`, `CommandLine`,
`User`, `LogonType`, `IpAddress`, and `Hashes` when present, plus the raw
structured `EventData`/OCSF payload. `EventID` and `Channel` are available
both as event metadata and in `fields`. This preserves fields for querying
without implying every event type has a detection rule. Event ID 2 reports a
creation-timestamp change, not general file-content modification. Sysmon
coverage depends on the installed Sysmon configuration; this mapping does
not make Sysmon a comprehensive file integrity monitor.

The normalizer also extracts structured EventData/OCSF-shaped values for
Security Event IDs 4624 and 4625: `LogonType`, `IpAddress`, and
`TargetUserName`. Common Windows message labels and nested OCSF
`src_endpoint.ip` / `user.name` values are accepted. Naive ISO timestamps are
treated as UTC; epoch timestamps from Fluent Bit are UTC. The normalized event
includes UTC `event_time` and `ingest_time`; the alert row persists source
event time only. Missing source timestamps fall back to normalization time.
The current pipeline does not persist every ingested event, so preserve the
labeled source dataset separately for evaluation.

Windows records are labeled `platform: windows`; the Linux-specific rules
require an explicit `platform: linux` field and therefore do not run against
the checked-in Windows collector's records. Routine Sysmon file activity is
normalized but no longer creates a generic alert.

### Current detection rules and tuning

| Rule | Behavior, data, and logic | Benign explanations and tuning | Severity and alert evidence |
| --- | --- | --- | --- |
| 4101 | Sysmon Event ID 1 or Security Event ID 4688 where an Office parent image launches `cmd`, `cscript`, `mshta`, PowerShell/`pwsh`, or `wscript`; requires parent image, child image, and child command line. | Approved macros, Office add-ins, scripts, or business automation may launch script hosts. Review software publisher, paths, user, command line, and expected workflow. The prototype has no organization allowlist. Security 4688 command-line data requires the corresponding audit policy. | Medium (6), heuristic only. Evidence includes event ID, parent/child images, command lines, user, PIDs, and process GUIDs when present. |
| 4102 | PowerShell Operational Event ID 4104 where one script block contains both a remote-content retrieval primitive (`DownloadString`, `Invoke-WebRequest`, etc.) and dynamic execution (`Invoke-Expression`/`IEX` or `[ScriptBlock]::Create`). | Software deployment and administrative scripts may retrieve and execute content. Review script block, user, script-block ID, parent process telemetry, and approved tooling; tune against the lab baseline. | High (8), suspicious behavior heuristic, not proof of malicious activity. Alert includes channel, event ID, script-block ID, user, and script text/message. |
| 4201 | Security Event ID 4720 for a user account creation with a target account name. | Approved help-desk, identity provisioning, and joiner/mover/leaver workflows routinely create accounts. Correlate the subject and target with a change ticket and expected workflow. | Medium (6), security-relevant change requiring review. Evidence includes subject, target account, channel, event ID, and source message. |
| 4202 | Security Event ID 4732 adding a member to the local Administrators group, matched by group SID `S-1-5-32-544` or the English group name. | Approved endpoint management or administrator changes can add members. Check the initiating subject and change records; localized group names need SID data for matching. | High (10), privileged-group change indicator. Evidence includes subject, group SID/name, member, event ID, and source message. |
| 1201 | Security Event IDs 4625 then 4624 for the same host, source IP, target username, and LogonType 3 or 10, with at least five failures in the prior 300 seconds. Missing/loopback IPs and other logon types are ignored. | Repeated mistyped passwords, shared NAT/VPN addresses, scheduled jobs, and account lockout/recovery can resemble this sequence. Tune failure count/window using labeled baseline data; verify the account and source endpoint. | High (10), correlated indicator, not proof of compromise. Evidence includes host/account/IP/logon type, count/window, the successful event and failed-event messages. |
| 1001, 1002, 1003 | Linux SSH failed/invalid-user/root-login text rules. | Linux auth log content is required; these do not detect Windows Security logons. | Existing levels; raw message and extracted IP. |
| 1100 | Five matching Linux SSH failure events from one source IP within 60 seconds. In-memory correlation. | NAT, scanners, and mistyped logins may cause benign matches. | High (10); event count/window and IP. Correlation state is lost on backend restart. |
| 2001, 2002 | Linux `sudo` command / authentication-failure message patterns. | Linux `sudo` messages only; not Windows UAC or PowerShell. | Existing levels; raw message. |
| 3002 | Linux FIM changes to selected `/etc` account/SSH configuration paths. | Linux FIM path and change message required. | Critical (12); raw event evidence. |
| 4001-4004 | Linux process command-line patterns for reverse-shell-like strings, download-to-shell, miner names, and SUID `chmod`. | Linux process command lines only; string matches are heuristic and can have benign examples. | Existing levels; raw command-line evidence. |

Additional Windows rules are loaded from `backend/app/rules/sigma/`. Their
supported YAML subset, required telemetry, assumptions, benign explanations,
tuning guidance, and evidence are documented in
[the Sigma rule catalog](./backend/app/rules/SIGMA_SUBSET.md). This loader is a
limited subset and rejects unsupported constructs; it is not a general Sigma
engine.

`ts` is the source event time as UTC Unix seconds. `event_time` is that same
time in UTC ISO-8601 form, and `ingest_time` records when normalization took
place. Explicit offsets are converted to UTC; naive ISO strings are treated
as UTC. When the source record has no event time, the current time is used for
`ts` and `event_time`. Fluent Bit JSONL and forwarded events are not retained
as a complete source-event archive by the backend, so preserve raw telemetry
separately for evaluation.

The lab profile collects additional events, but collection is not equivalent
to coverage: only the specific behaviors above currently have rules. PowerShell
4104 requires Script Block Logging; Security 4688 command-line visibility
requires the relevant audit policy. Validate the resulting event fields from
the actual endpoint before relying on these detections. No rule establishes
that an alert is a confirmed attack. PowerShell may split a script block across
multiple 4104 records; the current rule evaluates each record independently
and does not correlate fragments by `ScriptBlockId`, so a behavior split across
records can be missed.

All test events can include `synthetic: true`. They are tagged in the alert
database, excluded from `/api/detection/alerts` and the dashboard's operational
view by default, and available only when explicitly selecting **Synthetic
tests** (`?synthetic=true`). Synthetic correlation state is isolated from
operational events.

### Correlation, suppression, and coverage

The Alerts view groups repeated alerts by host, rule, event user, and synthetic
status. A group is bounded to five minutes from its first alert; a later alert
starts a new group. This affects presentation only and does not delete or merge
the alert records. Windows 4625/4624 correlation remains a separate rule and
includes the account, host, source address, and logon type in its correlation
key.

Scoped, expiring suppressions are available through the key-protected
`/api/detection/suppressions` API. A suppression requires a known rule ID, a
non-empty reason, a timezone-qualified future `expires_at`, and at least one of
`hostname` or `user_name`. Suppressions can be listed and revoked; expiry also
disables them automatically. They apply to operational alerts only, so
synthetic fixtures remain visible while validating detection behavior. Protect
the API key and limit suppression creation to authorized analysts. Example:

Before deploying this feature, apply the new additive database migration from
the `backend` directory with `uv run alembic upgrade head`. Existing databases
must be migrated before the updated detection engine handles operational
events; the new alert user field and suppression table are required.

```powershell
$headers = @{ "X-API-Key" = $env:SIEM_KEY }
$suppression = @{
  rule_id = 4201
  hostname = "lab-workstation"
  user_name = "LAB\provisioner"
  reason = "Approved identity provisioning change CHG-1234"
  expires_at = "2026-10-29T18:00:00Z"
} | ConvertTo-Json
Invoke-RestMethod -Method Post `
  -Uri "http://127.0.0.1:8000/api/detection/suppressions" `
  -Headers $headers -ContentType "application/json" -Body $suppression
```

`GET /api/detection/coverage` and the MITRE page's **Detection Rule &
Telemetry Coverage** panel show a curated in-scope technique inventory. A
technique is marked covered only when a configured rule, referenced test case,
and matching collector event/channel are all present. The panel distinguishes
telemetry-only and neither states. This inventory reports configuration and
test presence, not successful detection quality or complete ATT&CK coverage.

### Detection-quality evaluation

The standard-library harness accepts one JSON object per line. Labeled event
records require `host`, `event_id`, `timestamp`, and `label` (`attack` or
`benign`). Alert records require `hostname`, `event_id`, and `ts`; they can be
exported from `/api/detection/alerts` (operational alerts only by default).
The evaluator performs one-to-one matching by host and event ID within a
configurable time tolerance (default 300 seconds), reports precision/recall,
and counts false-positive alerts by host and UTC day. It reports `not enough
data` and leaves rates unavailable until both 10 labeled attack events and 10
labeled benign events are present; this is only a minimum reporting floor,
not a sufficient sample size for production claims. Correlated rules should
label the event that actually raises the alert (for rule 1201, the successful
4624 event). Unmatched alerts count as false positives; unmatched labeled
attack events count as false negatives. The harness is event-level and does
not replace analyst incident-level review.

```powershell
python backend\tools\detection_metrics.py `
  --events .\evaluation\labeled-events.jsonl `
  --alerts .\evaluation\alerts.jsonl
```

Build the dataset from a representative normal-use baseline that covers
different users, logon types, business schedules, maintenance, and expected
automation. Have a reviewer label events and preserve host, source event ID,
event timestamp, attack/benign label, and rationale. Include enough days and
host diversity to capture normal variation; remove secrets and unnecessary
personal data while preserving stable pseudonymous host/user identifiers.
Keep tuning data separate from a holdout evaluation period or host set. Then,
in an isolated VM snapshot with explicit authorization, conduct controlled
technique validation using published test IDs mapped to the rule catalog and
label the resulting endpoint telemetry; restore the snapshot after each test
cycle. Do not label synthetic API fixture events as real attack evidence.
Report true/false positives and
false negatives with their denominators. Precision = TP/(TP+FP), recall =
TP/(TP+FN), false-positive rate = labeled benign events that alerted / all
labeled benign events, and false positives per host/day are computed from the labeled
evaluation set; do not claim a detection rate without such representative
labels.

The normalized event envelope includes `event_time`, `source_type`,
`hostname`, `event_id`, `user`, `src_ip`, `dst_ip`, and `action` when available,
plus `parser_name`, `parser_version`, and the original JSON record in
`raw_event`. ISO timestamps without an explicit timezone are interpreted as
UTC. The parser metadata identifies this normalizer as version `1.1.0`.

### Additional log parsers

The Fluent Bit ingestion endpoint also accepts records tagged with one of
these `source` values. They are represented internally as generic `log` events
so the existing detection pipeline still processes them; `source_type` records
which parser handled each event:

| Input `source` | Supported input | Fields extracted |
| --- | --- | --- |
| `syslog` (also `rfc3164`, `rfc5424`) | RFC 5424, RFC 3164, or structured JSON | Timestamp, hostname, application, process ID, message ID, facility, severity, message |
| `firewall` (also `fw`, `windows_firewall`) | Structured JSON/key-value records; Windows W3C records with `field_names` and `values` arrays | Action, source/destination IP and port, protocol, direction, rule, timestamp |
| `web_server` (also `web-server`, `apache`, `nginx`, `http_access`) | Apache/Nginx combined access lines, IIS W3C rows with `field_names` and `values`, or structured JSON | Client IP, user, method, URI, protocol, status, bytes, referer, user agent, timestamp |

These parsers retain the complete input in `raw_event` and set a source-specific
`parser_name` plus normalizer `parser_version`. Generic syslog maps to the OCSF
Base Event (`0`) because syslog is a transport format and its message may
describe many different event classes. Firewall events map to Network Activity
(`4001`), and web-server access events map to HTTP Activity (`4002`). These are
source-level mappings; vendor-specific formats outside the listed shapes need
a source adapter or preprocessing before ingestion.

### OCSF output and retained events

The backend uses OCSF schema version `1.9.0`. After normalizing each request,
it retains the normalized record and OCSF event in PostgreSQL's
`ingested_events` table. Process events with a PID, supported action, and user
context map to Process Activity (`1007`); supported FIM events with a file path,
action, and user context map to File System Activity (`1001`). Events missing
required actor context, or without a supported action, map to OCSF Base Event
(`0`) rather than inventing an actor. The device type defaults to desktop
(`OCSF_DEVICE_TYPE_ID=2`); set it to the matching OCSF endpoint type for your
environment (`1` server, `2` desktop, `3` laptop, `4` tablet, `5` mobile; see
the [OCSF endpoint type definitions](https://github.com/ocsf/ocsf-schema/blob/v1.9.0/objects/endpoint.json)).
File type defaults to Regular File (`1`) when source telemetry does not
identify a folder or special file. Events that include the observed device
declare the OCSF `host` profile in metadata. The original input remains inside
`normalized_event.raw_event`; OCSF records retain it in `raw_data` for generic
events or in `unmapped.raw_event` for mapped process/file events.

The read endpoint is `GET /api/events/normalized`; it accepts `limit` (1–500,
default 100) and an optional `agent_id` filter. Send `EVENT_READ_KEY` in the
`X-Event-Read-Key` header. The database migration enables PostgreSQL row-level
security on the retained-event table without granting direct client policies;
the backend database connection must use an authorized server-side role. Apply
the migrations before starting the updated API. `EVENT_RETENTION_DAYS` defaults to
30 and must be at least 1. A background task removes records based on their
database receipt time at startup and every 24 hours. This table retains event
payloads, which can contain sensitive information; restrict database access
and choose a retention period that meets your operational and legal needs.

The local Pydantic checks enforce required base fields, supported class IDs,
activity IDs, type UID calculations, and key nested-object requirements. For a
full check against the official released schema, download the OCSF Toolkit and
compiled OCSF 1.9.0 schema, write an event returned by
`GET /api/events/normalized` to a JSON file, then run:

```powershell
ocsf-toolkit --schema .\ocsf-schema-v1.9.0.json --event .\event.json --validate --report-output -
```

The official toolkit validates an event against a compiled schema; local model
checks alone do not certify full schema conformance.

The normalizer is unit/API-tested with representative Sysmon-shaped records.
An earlier 10-minute check on 2026-10-22 found Event ID 1 process events but
no file-related Event IDs 2, 11, 23, or 26. A later benign Event ID 11 probe
was observed locally; its end-to-end handling is summarized below.

Follow-up verification on 2026-10-22:

- A local benign Sysmon Event ID 11 file-create event was observed with
  `Get-WinEvent`. Fluent Bit's `winlog.0` metrics later showed 85 records and
  152,466 bytes, followed by an aggregate HTTP 200 response (`received: 8`,
  `alerts: 0`). Because the response does not identify individual records,
  at that point it did not prove that the probe event reached the backend or
  normalized as `fim`.
- A later uniquely named file was created under a test `Downloads` directory
  matching the checked-in Sysmon FileCreate include rule. No matching local
  Event ID 11 or backend alert appeared during the 45-second check. That probe
  did not verify the active Sysmon rule path on this host.
- A subsequent probe, `C:\Users\sabri\Downloads\fluentbit-sysmon-probe-e15ef43831844bb99b09f13577d3868d.txt`,
  appeared in the backend alerts as alert ID 17 under the then-existing rule
  3001 (`Monitored file changed`). This confirmed collection and normalization,
  but the generic alert was a false positive for attack detection. Rule 3001
  has since been removed; benign file activity should not create a security
  alert.
- The FIM tail input read 6 records (786 bytes). A separate restart probe
  created while Fluent Bit was stopped was read after restart (`tail.1`:
  1 record, 106 bytes), and the backend returned HTTP 200 with
  `received: 1`, `alerts: 1`.
- A 500-record process JSONL smoke batch was read by `tail.2` and the output
  metrics showed 501 processed records, with zero errors, failed retries, or
  dropped records. This is a short smoke check, not a sustained collector
  capacity test.
- A five-minute process JSONL stream delivered 30,000 additional records.
  `tail.2` increased from 500 to 30,500 records and output `proc_records`
  increased from 517 to 30,517 in 303.2 seconds (about 99 records/second).
  Output errors, retries, failed retries, and drops all remained zero. After
  the stream, all input chunk counts were zero and `fs_chunks_down` was zero;
  the global storage snapshot still showed 12 `fs_chunks_up`, which is a
  count of chunks in memory and on disk rather than a pending-delivery count.
- During an API outage, Fluent Bit accumulated filesystem chunks and logged
  connection failures, then delivered retries after the backend restarted.
  Output metrics showed 38 retries, 198 retried records, zero failed retries,
  and zero dropped records. The input chunk counts later reached zero and
  `fs_chunks_down` reached zero. The final global snapshot retained 12
  `fs_chunks_up` chunks, which is compatible with normal active buffering.
- An API load probe accepted all 6,000 records in 27.83 seconds (215.6
  records/second). This measures API ingestion, not sustained Fluent Bit
  throughput. The separate temporary-database probe accepted 6,000 in 11.47
  seconds (523 records/second).

The FIM restart delivery, API outage retry behavior, a five-minute throughput
sample, and one Sysmon Event ID 11 end-to-end alert were observed. A nonzero
`fs_chunks_up` value is not by itself evidence of an undelivered backlog:
Fluent Bit counts chunks that are in memory and also stored on disk as `up`.
Use per-input busy chunk counts together with output failures, failed retries,
drops, and backend HTTP responses to assess delivery. The five-minute sample
does not establish long-term or production capacity.

### FIM and process JSONL inputs

The configuration also watches these repository-relative file patterns:

- `collector\data\fim-*.jsonl`
- `collector\data\process-*.jsonl`

Start Fluent Bit with the repository root as its working directory so these
paths resolve. The checked-in PowerShell examples under `collector\producers`
write the JSONL files and are suitable for local demonstrations. The FIM
watcher uses `FileSystemWatcher` to report file create, change, delete, and
rename events under a selected directory. The process example snapshots
running processes at a configurable interval; it is not a complete process
start/stop audit source.

Each input line must be one UTF-8 JSON object. FIM records should include
`file_path` and `change_type`; process records should include `process_name`
and preferably `command_line`, plus optional `pid`, `user`, and `action`.
Both may include `ts` or `timestamp` as Unix seconds or an ISO-8601 timestamp,
`level`, and `log`/`message`. The Fluent Bit endpoint accepts up to 5,000
records per request and processes them in slices of 500, matching the detection
engine's bounded batch size.
Fluent Bit stamps `source` as `fim` or `process`; the API builds the searchable
message from structured fields when `log` is absent. Keep records small and
avoid secrets or unnecessary personal data in command lines and file paths.

For local testing, set a stable agent identity before starting Fluent Bit so
the output headers are populated on Windows (the backend `.env` value is read
by FastAPI, while Fluent Bit needs its own `SIEM_KEY` environment variable):

```powershell
& .\collector\Start-FluentBit.ps1
```

Run a producer in another PowerShell window from the repository root:

```powershell
Set-Location "C:\path\to\matekk-cybercore-react"
& .\collector\producers\Watch-Fim.ps1 -WatchPath "$env:TEMP\fim-demo"
```

Create the watched directory first. In another window, create, edit, or delete
a test file there. To collect process snapshots instead, run:

```powershell
& .\collector\producers\Write-ProcessSnapshot.ps1 -IntervalSeconds 30
```

The process producer uses Windows CIM and may omit command lines when Windows
does not allow access to a process. Its output can contain sensitive command
line data; restrict access to the JSONL files and use a dedicated test path.
JSONL files are append-only inputs; use a new filename when clearing a local
test, since Fluent Bit tracks read offsets in its SQLite state databases.

### Troubleshooting and delivery limits

- `HTTP status=200` means the backend accepted that request. `received` is the
  number of events in that batch; `alerts` counts detections, not accepted
  records.
- `401` means the collector's `SIEM_KEY` does not match the backend key.
  Restart the backend after changing `backend\.env`, and set the matching key
  in the Fluent Bit PowerShell session.
- `404` usually indicates the wrong service, port, or endpoint path. The route
  is `/api/events/fluent-bit`.
- `422` means the request was rejected by input validation. Check that each
  record has a usable message and a supported source (`log`, `fim`, or
  `process`). Sysmon Event IDs 1, 2, 11, 23, and 26 are mapped by the backend;
  other Windows records remain generic logs.
- Connection refused or timeout means the backend is not reachable at the
  configured host and port.
- If Alembic or the backend reports that it cannot resolve the database host,
  confirm the exact `DATABASE_URL` hostname in the database provider settings
  and verify DNS/network access from this computer. Do not start collection
  until the backend can connect to the database.
- `cannot increase buffer` or failed HTTP flush messages mean a response or
  request failed to flush. Check the backend terminal at the matching time for
  the actual error, and do not assume the event was delivered unless Fluent
  Bit reports HTTP 200.

The API validates an entire request before processing it. A `401`, `422`, or
connection failure does not mean the records were stored. The API has no
idempotency key or per-record acknowledgement: if the server processes a
request but its response is lost, retrying can create duplicate alerts. Check
Fluent Bit's HTTP status and the backend logs, then inspect
`/api/detection/agents` and `/api/detection/alerts` to confirm accepted data.
After a prolonged outage, retain the JSONL source and Fluent Bit state files;
restart Fluent Bit after the backend is healthy and verify fresh records
arrive. Do not delete the state databases to force a replay unless duplicate
processing is acceptable. This direct pipeline has no documented guaranteed
recovery window or exactly-once delivery; test recovery with non-sensitive
sample events before relying on it operationally.

### Load and outage recovery checks

After restarting Fluent Bit with the current configuration, check its
localhost-only endpoints:

```powershell
Invoke-RestMethod http://127.0.0.1:2020/api/v1/health
Invoke-RestMethod http://127.0.0.1:2020/api/v1/storage | ConvertTo-Json -Depth 6
Invoke-RestMethod http://127.0.0.1:2020/api/v1/metrics | ConvertTo-Json -Depth 6
```

For a controlled API load probe, run the included script. It sends benign
`log` records in batches no larger than the API limit, prompts for the key
without echoing it, and reports accepted throughput:

```powershell
& .\collector\producers\Test-IngestionLoad.ps1 -Batches 12 -BatchSize 500 -DelayMilliseconds 1000
```

Increase `Batches` gradually for a longer run, while watching backend latency,
database health, Fluent Bit's `output.proc_records`, `output.retries`,
`output.retries_failed`, and the storage chunk counts. A successful probe must
accept all records and must not cause a sustained queue increase or backend
errors. This probe measures the API path; separately run the JSONL producers to
measure collector throughput.

To exercise recovery, do this only in a local test window: keep Fluent Bit
running, stop the backend, append a uniquely named benign record to one JSONL
input, and confirm `/api/v1/storage` shows queued chunks while the backend is
unavailable. Restart the backend, then confirm output `proc_records` rises,
queued chunks drain, `retries_failed` remains zero, and the agent `last_seen`
advances at `/api/detection/agents`. Repeat once with Fluent Bit stopped while
the JSONL producer appends records, then restart Fluent Bit and check that the
tail input resumes from its persisted offset. Do not delete the source file,
state database, or storage directory during this test. Record the outage
duration, queued chunk high-water mark, recovery time, and any rejected
chunks; these measurements establish the tested recovery window and capacity.

The 1 GiB output cap bounds disk use: if an outage exceeds that capacity,
Fluent Bit drops the oldest queued chunks, so the recovery test must include a
volume the configured host can sustain. The filesystem queue and input offsets
improve restart recovery for events Fluent Bit has already read, but they do
not provide exactly-once processing or replace database backups.

This direct HTTP pipeline is a development integration with bounded local
filesystem buffering; it is not an unlimited or transactional queue. The
SQLite `db` files in the Fluent Bit configuration store input offsets; they
are not the event or alert database. Events accepted by FastAPI are processed
synchronously, and matching alerts are persisted using the backend's
configured PostgreSQL database. Queue overflow, unrecoverable output errors,
disk failure, and lost responses can still cause loss or duplicates.

## Useful endpoints

| Method | Endpoint | Purpose | Authentication |
| --- | --- | --- | --- |
| `GET` | `/health` | API health | None |
| `GET` | `/api/health` | API health alias | None |
| `GET` | `/ready` | Dependency readiness; HTTP 503 if PostgreSQL or an enabled Redis queue is unavailable | None |
| `GET` | `/api/ready` | Readiness alias | None |
| `POST` | `/api/events` | Submit an agent event batch | `X-API-Key` |
| `POST` | `/api/events/fluent-bit` | Ingest Fluent Bit JSON event records | `X-API-Key`, `agent-id`, `hostname` |
| `GET` | `/api/events/normalized` | Read retained normalized and mapped OCSF events | `X-Event-Read-Key` |
| `GET` | `/api/detection/agents` | List known agents | None currently |
| `GET` | `/api/detection/alerts` | List detection alerts | None currently |
| `GET` | `/api/stats` | Dashboard statistics (case counts are database-backed; remaining demo metrics are sample data) | None |
| `GET` | `/api/alerts` | Detection alerts from PostgreSQL | None currently |
| `PATCH` | `/api/alerts/{id}` | Persist an alert status change | None currently |
| `GET` | `/api/cases` | Cases from PostgreSQL | None currently |
| `POST` | `/api/cases` | Create a persistent case | None currently |
| `PATCH` | `/api/cases/{id}` | Persist case status, owner, or note changes | None currently |
| `GET` | `/api/stream` | Server-Sent Events dashboard feed | None |

Dashboard endpoints and other routes are listed in the project's README and
in the interactive API docs at `/docs`. Dashboard state and actions retain the
existing frontend response contracts. Search still returns placeholder
results, and integration, playbook, and isolation actions are simulated.

## Persistence and security notes

- Detection agents, alerts, and cases are stored in PostgreSQL. Dashboard
  analytics and other prototype fixtures remain in process memory and reset
  when the backend restarts.
- RLS is enabled on the application tables in the current Supabase database.
  Confirm the database role used by the backend: privileged roles may bypass
  RLS. RLS does not replace application authentication or authorization.
- Do not expose `DATABASE_URL` or `SIEM_KEY` to the frontend, logs, screenshots,
  or source control.
- The frontend must not use a Supabase service-role key.
- Before deployment, implement analyst authentication, role checks, and
  security-sensitive audit logging; add narrowly scoped policies as appropriate
  for any Supabase Data API access.

## Tests

From the repository root, run the suite from the backend directory so Python
can find the `app` package. The cache option avoids writing pytest metadata into
the workspace:

```powershell
Set-Location backend
..\.venv\Scripts\python.exe -m pytest tests -q -p no:cacheprovider
```

The tests exercise API behavior and persisted CRUD using an isolated SQLite
test database; they do not prove every request path works against the live
Supabase database.
