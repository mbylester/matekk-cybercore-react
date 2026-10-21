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
- Provides health endpoints and interactive OpenAPI documentation.
- Provides dashboard analytics and prototype endpoints whose data is still
  mock/in-memory state.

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
```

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

The initial migration is `30e912bf5eb7_initial_schema.py`. The case and alert
pages use the `cases`, `case_notes`, `agents`, and `alerts` tables. Apply
`alembic upgrade head` to add the persisted detection-alert status column.
Migrations update the schema; they do not move data from SQLite or mock
fixtures.

## Run the API

From the repository root, start FastAPI:

```powershell
python -m uvicorn app.main:app --app-dir backend --reload --port 8000
```

Check health and API documentation:

- Health: `http://localhost:8000/health`
- Interactive Swagger UI: `http://localhost:8000/docs`
- OpenAPI schema: `http://localhost:8000/openapi.json`

The React development server proxies `/api` requests to FastAPI. Dashboard
routes are generally under `/api`; detection routes are under
`/api/detection`.

## Ingest a test event

Set the same `SIEM_KEY` value in the shell where you run the test request. Do
not put this key in frontend code or commit it:

```powershell
$env:SIEM_KEY = "your-local-test-key"
$body = @{
    agent_id = "endpoint-001"
    hostname = "workstation-01"
    events = @(
        @{
            source = "log"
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

The event `source` must be `log`, `fim`, or `process`. `ts` is optional and
defaults to the current Unix timestamp. A successful response includes the
number of events received and the number of alerts raised. The sample failed
SSH login can match a detection rule and create an alert.

Read the resulting records:

```powershell
Invoke-RestMethod "http://localhost:8000/api/detection/agents"
Invoke-RestMethod "http://localhost:8000/api/detection/alerts"
```

These detection read endpoints currently have no analyst authentication. Keep
them on a trusted development network until analyst authentication and
authorization are implemented.

## Install and run the Fluent Bit collector (Windows)

Fluent Bit collects records and forwards them to FastAPI; detection and alert
persistence happen in the backend. The checked-in configuration is
`collector\fluent-bit.yaml`. It currently reads the Windows `Application`
event channel, `Setup`, `Windows PowerShell`, and
`Microsoft-Windows-Sysmon/Operational`, and can also tail FIM and process
JSONL files. It sends records to `http://127.0.0.1:8000/api/events/fluent-bit`.

### Install

Download the current Windows 64-bit installer or ZIP archive from the official
[Fluent Bit Windows installation page](https://docs.fluentbit.io/manual/installation/downloads/windows).
For the ZIP package, extract it and note the location of `bin\fluent-bit.exe`.
The examples below use the standard installer location:

```text
C:\Program Files\fluent-bit\bin\fluent-bit.exe
```

If you chose a different location, substitute that path in the commands.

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
separate PowerShell window, enter it without echoing it into the command
history, then start Fluent Bit from the repository root:

```powershell
Set-Location "C:\path\to\matekk-cybercore-react"
$secureKey = Read-Host "Enter the backend SIEM_KEY" -AsSecureString
$env:SIEM_KEY = [System.Net.NetworkCredential]::new("", $secureKey).Password
& "C:\Program Files\fluent-bit\bin\fluent-bit.exe" `
    -c "$PWD\collector\fluent-bit.yaml"
```

Keep Fluent Bit in the foreground while testing. Its configuration uses
`127.0.0.1:8000`, so the backend must be reachable on port 8000 from the
collector machine. The current configuration reads `Setup`, `Windows
PowerShell`, `Microsoft-Windows-Sysmon/Operational`, and `Application`.
Windows channel permissions may require an elevated Fluent Bit process; if
the Sysmon channel cannot be read, run the collector as Administrator and
check its startup output. `Security` is deliberately not enabled by default
because it needs elevated access and can produce substantial volume.

The collector now uses filesystem buffering under `collector\storage`, enables
checksums, retries transient output errors without a retry limit, and exposes
local health, metrics, and storage endpoints on `127.0.0.1:2020`. The output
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

Other Sysmon event IDs remain generic `log` events. These mappings depend on
the Windows Event Log record including `EventID` and a Sysmon `Message` with
the expected fields. Event ID 2 reports a creation-timestamp change, not
general file-content modification. Sysmon coverage depends on the installed
Sysmon configuration; this mapping does not make Sysmon a comprehensive file
integrity monitor.

The normalizer is unit/API-tested with representative Sysmon-shaped records.
On 2026-10-22, the local Sysmon service and Operational channel were enabled
and recent Event ID 1 process events were observed. The latest checked
10-minute window contained Event ID 1 events but no Event IDs 2, 11, 23, or
26. Therefore the process-event source is confirmed to be producing telemetry,
but live file-event normalization and end-to-end alerting have not yet been
verified on this host.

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
`level`, and `log`/`message`. The API accepts up to 500 records per request.
Fluent Bit stamps `source` as `fim` or `process`; the API builds the searchable
message from structured fields when `log` is absent. Keep records small and
avoid secrets or unnecessary personal data in command lines and file paths.

For local testing, set a stable agent identity before starting Fluent Bit so
the output headers are populated on Windows (the backend `.env` value is read
by FastAPI, while Fluent Bit needs its own `SIEM_KEY` environment variable):

```powershell
$env:HOSTNAME = $env:COMPUTERNAME
$env:SIEM_KEY = "<same value configured in backend\.env>"
& "C:\Program Files\fluent-bit\bin\fluent-bit.exe" -c "$PWD\collector\fluent-bit.yaml"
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
| `POST` | `/api/events` | Submit an agent event batch | `X-API-Key` |
| `POST` | `/api/events/fluent-bit` | Ingest Fluent Bit JSON event records | `X-API-Key`, `agent-id`, `hostname` |
| `GET` | `/api/detection/agents` | List known agents | None currently |
| `GET` | `/api/detection/alerts` | List detection alerts | None currently |
| `GET` | `/api/stats` | Dashboard statistics (mock data) | None |
| `GET` | `/api/alerts` | Detection alerts from PostgreSQL | None currently |
| `PATCH` | `/api/alerts/{id}` | Persist an alert status change | None currently |
| `GET` | `/api/cases` | Cases from PostgreSQL | None currently |
| `POST` | `/api/cases` | Create a persistent case | None currently |
| `PATCH` | `/api/cases/{id}` | Persist case status, owner, or note changes | None currently |
| `GET` | `/api/stream` | Server-Sent Events dashboard feed | None |

Dashboard endpoints and other routes are listed in the project's README and
in the interactive API docs at `/docs`.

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

From the repository root:

```powershell
python -m pytest backend\tests -q
```

The tests exercise API behavior and persisted CRUD using an isolated SQLite
test database; they do not prove every request path works against the live
Supabase database.
