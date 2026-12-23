# Backend Guide

This guide describes how to configure, run, and exercise the FastAPI backend
locally. PostgreSQL is the authoritative datastore; Supabase is not required.

## What the backend does

- Serves the dashboard API and detection-agent API through one FastAPI app.
- Accepts batches of `log`, `fim`, and `process` events at `POST /api/events`.
- Requires the `X-API-Key` header for event ingestion. The key is configured as
  `SIEM_KEY`; it is not intended for browser-side use.
- Runs the curated Sigma rules, existing frequency rules, and bounded
  host-scoped sequence/first-seen correlations against ingested events.
- Stores detection agents, alerts, correlated incidents, decaying entity-risk
  state, and case-management records in PostgreSQL through SQLAlchemy.
- Stores dashboard application state in PostgreSQL, including asset status,
  integration toggles, playbook toggles/run counters, blocklist changes, and
  the initial demo/reference dataset.
- Retains normalized events and OCSF records for a configurable number of days.
- Provides health endpoints and interactive OpenAPI documentation.
- Exposes analyst incident timelines and risk scores; synthetic incident data
  remains excluded unless explicitly requested.
- Provides dashboard endpoints. Their mutable state is persisted, while some
  metrics and reference content remain seeded sample data and external-service
  actions remain simulated.

The prototype uses Keycloak OIDC for analyst sign-in and requires analyst or
admin roles for dashboard and detection writes; viewers can read. Fine-grained team access currently
applies only to shared regression-filter presets. Case, alert, evidence, and recovery
workflow actions record the authenticated subject. Production SSO hardening,
fine-grained authorization, and audit retention/tamper protection remain
outstanding. Do not expose the development configuration to an untrusted
network. The API key remains separate and is used only for machine event
ingestion.

## Requirements and environment

Use Python 3.10 or newer and PostgreSQL. The local Compose stack publishes
PostgreSQL on host port `5433`; direct non-container runs can use any configured
PostgreSQL endpoint. From the repository root, install the backend dependencies:

```powershell
python -m pip install -r backend\requirements.txt
```

Create `backend\.env` (do not commit it) with your project values:

```dotenv
DATABASE_URL=postgresql+psycopg://USER:PASSWORD@HOST:PORT/postgres
SIEM_KEY=replace-with-a-long-random-secret
```

Use the exact database host, port, username, and database from your PostgreSQL
configuration. For the local Compose service from the host, the URL is typically
`postgresql+psycopg://matekk:matekk@127.0.0.1:5433/cybercore`. URL-encode special
characters in the password. Keep this database URL private. The backend loads
this `.env` file relative to its own configuration module, so the working
directory does not determine which file is read.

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
python -m alembic -c backend\alembic.ini upgrade heads
python -m alembic -c backend\alembic.ini current
```

Migration `d7a4c91f8e20` recreates missing detection-rule state tables even if
an older database already recorded the lifecycle revision.
Migration `e8b5d2a7c913` aligns the PostgreSQL alert-confidence column with the
runtime string values. Migration `f1a6c8d93042` disables broad firewall-drop
rule 5023 in `dev`, `test`, and `prod`; raw firewall events continue to be
ingested and searchable. These migrations preserve existing alerts and
events. They do not replay Redis dead-letter batches; inspect those
separately after resolving a processing failure.

The initial migration is `30e912bf5eb7_initial_schema.py`. Later migrations add
persistent alert status, the `ingested_events` table, the
`application_state` table, case workflow history/evidence support, structured
case closure reviews, evidence-gated detection follow-up tasks, and case
detection-feedback review snapshots, assigned detection-improvement actions, and
before/after detection-action evaluation links. Apply
`alembic upgrade heads` to bring every branch up to date. Migrations update the
schema; the dashboard's bundled demo data is seeded into `application_state`
on first use. Migrations do not import or recover prior in-memory changes or
data from local SQLite files.

## Run the API

From the repository root, start FastAPI:

```powershell
python -m uvicorn app.main:app --app-dir backend --reload --port 8000
```

Check API liveness, dependency readiness, and API documentation:

- Health: `http://localhost:8000/health`
- Interactive Swagger UI: `http://localhost:8000/docs`
- OpenAPI schema: `http://localhost:8000/openapi.json`

The React development server proxies `/api` requests to FastAPI. Dashboard
routes are generally under `/api`; detection routes are under
`/api/detection`.

### Connect Collector Management to Windows Fluent Bit

The Windows Fluent Bit profile exposes its metrics and reload API on
`127.0.0.1:2020`. Keep that listener loopback-only whenever the API runs on the
same Windows host. Two API runtime options are available:

**Option 1 — native API (recommended):** Start the local dependencies, then run
the API from an elevated or regular PowerShell terminal. Redis is published
only on loopback port `6380`; PostgreSQL, Keycloak, and SeaweedFS use their
existing loopback ports.

```powershell
docker compose up -d postgres redis seaweedfs
docker compose --profile identity up -d keycloak
docker compose --profile collector stop api fluent-bit-linux
.\backend\Start-WindowsCollectorApi.ps1
```

The script binds the API to `127.0.0.1:8001`, selects the Windows collector
config and managed-input files, and uses the host-local metrics/reload URLs.
It refuses to start if port 8001 is already occupied. The Vite dev server can
continue using `FASTAPI_TARGET=http://127.0.0.1:8001`.

**Option 2 — Docker API (opt-in):** The API can reach the host collector at
`host.docker.internal`, but Fluent Bit's unauthenticated control API must not
be exposed broadly. First start the API with the override:

```powershell
docker compose -f docker-compose.yml -f docker-compose.windows-host.yml up -d api
```

Before changing the Fluent Bit listener, create a Windows Firewall inbound
allow rule for TCP port 2020 scoped to the API container's source address (run
PowerShell as Administrator). For example:

```powershell
$apiId = docker compose -f docker-compose.yml -f docker-compose.windows-host.yml ps -q api
$apiAddress = docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $apiId
if (-not $apiAddress) { throw "Could not determine the API container address." }
New-NetFirewallRule -DisplayName "CyberCore Fluent Bit API" -Direction Inbound `
  -Action Allow -Protocol TCP -LocalPort 2020 -RemoteAddress $apiAddress -Profile Any
```

Docker Desktop NAT may cause Windows to see a gateway address instead of the
container address. Verify the source address in Windows Firewall logs and
scope the rule to that exact address if needed. Recreate the rule if the
relevant address changes. Do not allow the port from `Any` or from the whole
local network. Remove the opt-in rule with
`Remove-NetFirewallRule -DisplayName "CyberCore Fluent Bit API"` when disabling
this mode.
Then set `http_listen` in `collector/fluent-bit.yaml` to `0.0.0.0` and restart
Fluent Bit with `collector/Restart-FluentBit.ps1`. The override mounts the
Windows managed-input and state files read/write and points the API at the
host metrics/reload endpoints. To return to the loopback-only setup, restore
`http_listen: 127.0.0.1`, remove the firewall rule, and recreate the API without
the Windows-host override.

The default Compose collector mode remains unchanged and targets the optional
Docker/Linux Fluent Bit sidecar. The Windows-host override is explicit and
does not modify the Windows collector listener or firewall by itself.

### Shared feature-page API endpoints

The shared React components are integrated into their production feature pages.
The following endpoints back those pages and their shared components:

| Endpoint | Status |
| --- | --- |
| `GET /api/audit?limit=100` | Existing PostgreSQL audit history |
| `GET /api/detection/rules?environment=dev` | Existing rule catalog and persisted lifecycle state |
| `PUT /api/detection/rules/{rule_id}/state` | Existing admin-managed rule state |
| `GET /api/detection/suppressions` | Existing persisted suppressions; analyst or API-key access |
| `POST /api/detection/suppressions`, `DELETE /api/detection/suppressions/{id}` | Existing persistent operations; admin or API-key access, with actor-attributed audit records for OIDC requests |
| `GET /api/hosts/{hostname}/events` | PostgreSQL events, paged at 50 by default and filterable by `source_type` |
| `POST /api/reports/export` | Multi-page PDF export accepting `{ "title": "...", "lines": ["..."] }` with at most 1,000 lines |
| `POST`, `GET /api/searches/saved` and `POST /api/searches/saved/{id}/run` | Persistent user-scoped searches stored in PostgreSQL `application_state`; capped at 500 per user |
| `GET /api/collector/status` | Live agent heartbeat summary derived from persisted agent `last_seen` values |
| `GET /api/hosts/{hostname}/graphs?range=24h` | Exact non-synthetic event/alert volume, severity, and source aggregates; top process/IP/port values use a bounded recent sample and report `detailSampled` |
| `GET /api/admin/users` | Returns `{users: [{id, username, display_name, enabled, roles}], roles, mode}` from Keycloak; requires the configured read service account |
| `PATCH /api/admin/users/{user_id}` | Accepts `{roles: ["viewer"]}` or `{roles: []}`; returns the user's updated role assignment; admin-only and disabled unless explicitly enabled |

The frontend marks read fallbacks as demo data. If a mutation API is unavailable,
the client reports `source: "unavailable"` and the UI surfaces the error rather
than displaying an in-memory change as if it were saved. Live saved searches
persist across API restarts in PostgreSQL `application_state`.

### Configure Keycloak user management

The API reads users from Keycloak when its directory service account is
configured. Copy `backend\.env.example` to `backend\.env` (or configure the
equivalent secret environment variables for your deployment), then set
`KEYCLOAK_DIRECTORY_CLIENT_ID`, `KEYCLOAK_DIRECTORY_CLIENT_SECRET`,
`KEYCLOAK_DIRECTORY_REALM`, and `KEYCLOAK_DIRECTORY_ROLE_NAMES`. The issuer
must match `OIDC_ISSUER_URL`. For Docker Compose, the API can reach Keycloak at
`http://keycloak:8080`; for a host-run API, leave
`KEYCLOAK_DIRECTORY_ADMIN_BASE_URL` blank to derive it from the issuer.

Create a confidential client in the `cybercore` realm with service accounts
enabled. Grant only read access to list users, read each user's realm-role
mappings, and list groups. The exact available `realm-management` roles depend
on the realm's Keycloak permissions; the API reads memberships through each
user's role-mapping endpoint, not the role-members endpoint. Keep the client ID
and secret in the backend environment; never put them in frontend variables.
Restart the API, then test `GET /api/admin/users` while authenticated as a
CyberCore admin.

Role updates are opt-in: `KEYCLOAK_DIRECTORY_WRITES_ENABLED` defaults to
`false`. If role updates are approved, create a **separate** confidential
service-account client, set `KEYCLOAK_DIRECTORY_WRITE_CLIENT_ID` and
`KEYCLOAK_DIRECTORY_WRITE_CLIENT_SECRET`, grant that client
`realm-management`'s `manage-users` role, and explicitly set the writes flag
to `true`. `PATCH /api/admin/users/{user_id}` accepts only
`{ "roles": ["viewer"] }` (or `analyst`, `admin`, or an empty list), and only
for role names listed in `KEYCLOAK_DIRECTORY_ROLE_NAMES`. It changes realm
role mappings only, preserves other realm/client roles, blocks self-edits and
removal of the last admin assignment, and records the change in `/api/audit`.
It does not enable/disable accounts. Keep writes disabled unless this behavior
and the service-account permissions are approved for the deployment.

### Run the isolated synthetic attack demo

The simulator generates clearly labeled synthetic events and alerts; it does
not send traffic to a source or target. Keep its data separate from the
Compose PostgreSQL database by running the API with a dedicated SQLite file.
From the repository root, use one terminal for the API:

```powershell
$simulationDb = Join-Path (Get-Location) "backend\simulation-demo.sqlite"
$env:DATABASE_URL = "sqlite:///$($simulationDb -replace '\\','/')"
$env:SIMULATED_ATTACKS_ENABLED = "true"
$env:REDIS_EVENT_QUEUE_ENABLED = "false"
python -m uvicorn app.main:app --app-dir backend --port 8001
```

In a second terminal, start the frontend pointed at that API:

```powershell
$env:FASTAPI_TARGET = "http://127.0.0.1:8001"
npm --prefix frontend run dev -- --host 127.0.0.1 --port 5174
```

Open `http://localhost:5174` and sign in through the local Keycloak service.
The simulator starts automatically and emits a synthetic detection cycle
every five minutes. Its first cycle runs shortly after the API starts. The
Alerts page hides synthetic alerts by default; enable **Include synthetic test
alerts** to view the generated detections. One rotating scenario simulates an
unattributed credential-file access event with no source IP, so its alert is
displayed as an unknown source. The five attributable scenarios use distinct
TEST-NET documentation source addresses and label PC-06 (`172.16.20.3`) as
their simulated target; no network traffic is sent to any of these addresses.
The SQLite file is ignored by Git and is independent of the Compose PostgreSQL
database. Stop both development servers with `Ctrl+C`.

### Analyst login and API authorization

For local development, copy the Keycloak bootstrap template, replace its
placeholder password, set both `CYBERCORE_*_INITIAL_PASSWORD` values, and start the identity service from the repository root:

```powershell
Copy-Item .env.keycloak.example .env.keycloak
notepad .env.keycloak
docker compose --profile identity up -d keycloak
```

Sign in to the Keycloak admin console at `http://localhost:8081` with the
bootstrap credentials, then create a user in the `cybercore` realm and grant
the `analyst` or `admin` realm role. Configure these values in `backend\.env`:

```dotenv
OIDC_ISSUER_URL=http://localhost:8081/realms/cybercore
OIDC_AUDIENCE=cybercore-api
```

The frontend defaults to the `cybercore-web` public client at
`http://localhost:8081` and uses Authorization Code + PKCE S256. Open the app
at `http://localhost:5173`, sign in through Keycloak, and restart FastAPI after
changing the backend environment. Optional frontend overrides are
`VITE_KEYCLOAK_URL`, `VITE_KEYCLOAK_REALM`, and `VITE_KEYCLOAK_CLIENT_ID`.
To enable team-shared regression presets, configure a Keycloak protocol mapper
that includes each user's group paths in the access token's `groups` array.
Only admins who belong to a group can publish or delete presets for it; other
members can view, apply, and save a personal copy. Local demo auth is disabled
unless `DEMO_AUTH=true` is explicitly set in a non-production environment.
When enabled for a local prototype, it accepts
`DEMO_AUTH_GROUPS=/Detection,/Threat Hunting` to exercise group-scoped access.
The API refuses to start if demo auth is enabled with
`DETECTION_ENVIRONMENT=prod`.

FastAPI verifies RS256 signature via the realm JWKS and validates expiry,
issuer, and `cybercore-api` audience. Dashboard and detection API routes
require a CyberCore role in `realm_access.roles`: any role, including `viewer`,
for reads, and `analyst` or `admin` for writes. Missing credentials
return 401 and missing roles return 403. The browser sends the access token as
an `Authorization: Bearer` header, including for the live event stream.
Health/readiness remain public. Event ingestion remains protected by `SIEM_KEY`
and retained normalized event reads by `EVENT_READ_KEY`; do not put those
machine/read keys in browser code.

### Case, task, and detection-action SLA escalations

The backend periodically checks open cases, active investigation tasks, and
open, in-progress, or blocked detection-improvement actions. By default, case
response targets are 1 hour (critical), 4 hours (high), 24 hours (medium), and
72 hours (low); case alerts become due-soon within 1 hour. Tasks and detection
actions with due dates alert within 24 hours and again when overdue. Each alert
is persisted once per deadline, recorded in the case audit timeline, and shown
in the notification bell. Direct assignments notify the assigned analyst;
overdue alerts can also notify the configured escalation team. Administrators
can change targets, warning windows, and the optional overdue escalation team
from Settings; changes are persisted and take effect on the next scan without
an API restart. Policy updates are recorded in the audit log.

The environment variables provide initial defaults and the scan interval. Set
`CASE_SLA_CRITICAL_HOURS`,
`CASE_SLA_HIGH_HOURS`, `CASE_SLA_MEDIUM_HOURS`, `CASE_SLA_LOW_HOURS`,
`CASE_SLA_DUE_SOON_HOURS`, and `TASK_SLA_DUE_SOON_HOURS`. The scan interval is
`SLA_ESCALATION_SCAN_SECONDS` (default 60). Environment changes require a
FastAPI restart; runtime policy changes do not. Apply database migrations with
`alembic upgrade heads` before starting a deployment that has not already
created the notification table.

### Search retained events and alerts

The Search page and `POST /api/search` query PostgreSQL directly. PostgreSQL is
the authoritative store; the route does not query OpenSearch. Enter plain
literal text such as an IP address, hostname, or phrase in **Text contains**.
The box does not execute SPL, SQL, or OpenSearch syntax. For example, search
for `192.0.2.102`, not `index=* "192.0.2.102" | stats count by src_ip`.

The UI defaults to the preceding 24 hours. You can filter by time range,
record type (`all`, `events`, or `alerts`), hostname, agent ID, source type,
and event ID. Time ranges must be positive and no longer than 90 days. Results
are ordered newest first, with pages of up to 50 records. Event retention uses
`EVENT_RETENTION_DAYS`; alert retention is not currently automated. A
`source_type` filter applies to event records, so alerts are excluded when it
is set.

The Alerts page lists rule-matched detections rather than all collected logs.
Source tabs separate alerts with an IP from those without one; an “unknown
source” label means no source IP was recorded and does not identify an
attacker. The alert detail view presents structured matched fields and
correlation context, with the original evidence available in an expandable
section. Search (SIEM) remains the place to inspect retained raw events.

Firewall and WFP telemetry is retained even when it is not alert-eligible.
Routine allowed/benign endpoint traffic is marked `alert_eligible=false` and
excluded from alert creation and scan correlations; blocked or unknown WFP
activity can remain eligible for review. Security events 5156/5157 are normalized
with `firewall_action_class`, so an allow decision is not mistaken for a block.
This preserves searchable network context without turning every endpoint flow
into an alert.

The firewall scan correlations use inbound, alert-eligible events normalized
with `Direction=RECEIVE`: rule 5209 requires nine distinct destination IPs from
one source within five minutes, rule 5210 requires four distinct destination
ports, and rule 5211 requires five distinct blocked WFP ports within two
minutes. Rule 5212 consumes Suricata scan signatures. These thresholds indicate
scan-like activity, not a confirmed attack; they require target-side
firewall/WFP logs or mirrored sensor traffic to be collected and forwarded.
Rule 5141 detects `nmap.exe` process creation on a monitored Windows endpoint
from Sysmon Event ID 1 or Security Event ID 4688. It does not detect a phone's
remote scan merely because that scan targets the endpoint.

Example request for the previous 24 hours:

```powershell
$body = @{
    query = "192.0.2.102"
    record_type = "all"
    limit = 50
    offset = 0
} | ConvertTo-Json

Invoke-RestMethod -Uri "http://localhost:8000/api/search" `
    -Method Post -ContentType "application/json" -Body $body
```

The response includes `total`, `limit`, `offset`, `next_offset`, the applied
time bounds, elapsed time, and matching `results`. An empty query returns
records matching the selected time and filters. Use `next_offset` for the
next page; leave it unset/null when there are no more results.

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
authentication. It enables append-only persistence in the named `redisdata`
volume mounted at `/data`; this survives container recreation but is not a
substitute for backups, monitoring, or a production queue design.

Failed event batches can be retried and eventually moved to the event
dead-letter stream. A schema fix or API restart does not automatically replay
dead-letter entries. Inspect the recorded failure reason, fix the cause, and
then replay them as an administrator. See "Ingest outages, dead letters and
replay" in `backend/docs/operations.md`.

Install development/test dependencies with:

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

These detection read endpoints require a Keycloak Bearer token with any CyberCore role,
like the dashboard APIs. Keep the development deployment on a trusted network
and configure production authorization before exposing it more broadly.

## Install and run the Fluent Bit collector (Windows)

Fluent Bit collects records and forwards them to FastAPI; detection and alert
persistence happen in the backend. The Windows entry point is
`collector\fluent-bit.yaml`; shared policy lives in
`collector\fluent-bit-windows-filters.yaml` and shared delivery/storage settings
in `collector\fluent-bit-delivery.yaml`. It uses `winevtlog` for all Windows
event channels with `read_existing_events: false`, so a checkout without offset
files tails new records instead of replaying the event log. The primary Sysmon
input is unfiltered and the isolated lab profile uses an allowlist. Security,
System, and PowerShell Operational are filtered to the event IDs required by
current rules. It can also tail FIM,
process, and `*eve.json` sensor files. By default, it sends records to
`http://127.0.0.1:8000/api/events/fluent-bit` on the same computer.

For a beginner-friendly walkthrough, including multi-computer setup, see
[Windows Sysmon and Fluent Bit Setup](docs/WINDOWS_SYSMON_FLUENT_BIT_SETUP.md).

### Install

Download the current Windows 64-bit installer or ZIP archive from the official
[Fluent Bit Windows installation page](https://docs.fluentbit.io/manual/installation/downloads/windows).
For the ZIP package, extract it and note the location of `bin\fluent-bit.exe`.
The examples below use the standard installer location:

```text
C:\Program Files\fluent-bit\bin\fluent-bit.exe
```

If you chose a different location, substitute that path in the commands.

### Configure agent ingestion and start the backend

For each endpoint, create an enrolled agent and install its protected
per-agent `X-Agent-Key` config. `SIEM_KEY` is retained only as a bootstrap and
migration key; after old collectors have moved to per-agent keys, set
`ALLOW_LEGACY_AGENT_KEY=false` and restart the API. Do not put `SIEM_KEY`, a
database credential, or an agent key in frontend code or source control. Keep
`DATABASE_URL` private in `backend\\.env`.

For LAN/VPN/Tailscale deployment, keep the API on loopback behind the private
TLS reverse proxy. Follow [Agent Network Security](docs/AGENT_NETWORK_SECURITY.md)
for firewall boundaries, optional mTLS, credential handling, and audit checks.

From the repository root, start the backend in one PowerShell window:

```powershell
python -m uvicorn app.main:app --app-dir backend --reload --port 8000
```

Confirm it is responding before starting the collector:

```powershell
Invoke-RestMethod http://127.0.0.1:8000/health
```

The collector must send the same `SIEM_KEY` that the backend uses. In a
separate PowerShell window, start the checked-in launcher from any directory.
It defaults to backend host `127.0.0.1`; set `SIEM_HOST` first if the backend is
on another computer:

```powershell
powershell -ExecutionPolicy Bypass -File "C:\path\to\matekk-cybercore-react\collector\Start-FluentBit.ps1"
```

The launcher sets the repository root and hostname, imports
`collector\.env` and then `backend\.env` without replacing variables already set
in the process, prints the number of matching FIM JSONL files, and starts Fluent
Bit. If no ingestion key is configured, it prompts securely without echoing it.
The process-scoped execution policy bypass above does not change the machine's
policy.

For a new endpoint, run the elevated setup script first; it configures Sysmon,
audit policy, firewall telemetry, and starts Fluent Bit in the foreground:

```powershell
powershell -ExecutionPolicy Bypass -File "C:\path\to\matekk-cybercore-react\collector\Setup-WindowsCollector.ps1"
```

Use the elevated restart script after configuration changes or a failed service
start:

```powershell
powershell -ExecutionPolicy Bypass -File "C:\path\to\matekk-cybercore-react\collector\Restart-FluentBit.ps1"
```

To start Fluent Bit manually, load the same environment files and run:

```powershell
Set-Location "C:\path\to\matekk-cybercore-react"
. .\collector\FluentBit.Common.ps1
$root = Get-MatekkRepositoryRoot
Set-MatekkCollectorEnvironment -RepositoryRoot $root
$fluentBit = Resolve-FluentBitPath
& $fluentBit -c (Resolve-FluentBitConfigPath -RepositoryRoot $root)
```

Keep Fluent Bit in the foreground while testing. It sends to
`SIEM_HOST:8000`, so the backend must be reachable on port 8000 from the
collector machine. The current configuration reads the base channels and selected Security,
System, and PowerShell Operational event IDs through `winlog`, and Sysmon's
Operational channel through `winevtlog`.
Windows channel permissions may require an elevated Fluent Bit process; if
the Sysmon or Security channels cannot be read, run the collector with the
required Windows Event Log permissions and check its startup output. The
Security input is restricted to the configured event IDs; review event volume
and host policy before expanding that filter.

The collector now uses filesystem buffering under `collector\storage`, enables
checksums and its health-check endpoint, retries transient output errors
without a retry limit, and exposes local health, metrics, and storage endpoints
on `127.0.0.1:2020`. Set `MATEKK_ROOT` to the repository root before starting
Fluent Bit; the FIM and process tail inputs use it to build absolute Windows
paths using native Windows separators. The tail inputs refresh their file globs
every two seconds so newly created JSONL files are detected promptly. The output
queue is capped at 1 GiB. At capacity, Fluent Bit discards the oldest queued
chunks to make room; this bounded queue is outage protection, not an unlimited
durable queue. Rejected chunks are kept under the storage directory for
investigation. Restart Fluent Bit after changing the configuration, and retain
the `collector\storage` directory and the input SQLite state files between
restarts.

### Network detection with Suricata and Zeek

Suricata contributes signature-based network detection; Zeek contributes
protocol metadata and connection context. They only see traffic on their capture
interface. Detecting scans against other LAN hosts requires a mirrored/SPAN
interface, a network TAP, or equivalent firewall/flow logs from those hosts.

On Windows, use the checked-in elevated scripts to install/configure Npcap and
Suricata, select the capture interface, and enable scan telemetry:

```powershell
powershell -ExecutionPolicy Bypass -File .\collector\Install-SuricataWindows.ps1
powershell -ExecutionPolicy Bypass -File .\collector\Configure-SuricataWindows.ps1
powershell -ExecutionPolicy Bypass -File .\collector\Enable-NetworkScanTelemetry.ps1
```

The Windows collector tails `collector\data\*eve.json`; the Lua filter preserves
Suricata alert, flow, and DNS fields before delivery. Fluent Bit health and
metrics remain on `127.0.0.1:2020`. DNS requests and responses remain searchable;
responses are not alert-eligible, and rule 5203 is disabled by default through
an audited migration because routine query diversity exceeded its low-confidence
threshold.

For Linux, run the optional Docker sensor and NDR collector. The base Compose
sensor is profiled, so include `network-sensor` when combining it with the NDR
override:

```bash
SIEM_HOST=127.0.0.1 SIEM_KEY=your-local-test-key docker compose \
  -f docker-compose.yml -f docker-compose.ndr.yml \
  --profile network-sensor up -d
```

The standalone `docker-compose.ndr.yml` can also run Zeek, Suricata, and Fluent
Bit with host networking. Docker Suricata writes `collector/data/eve.json`, which
the Linux collector mounts read-only and tails. EVE JSON and other generated
sensor logs are runtime data and are ignored by Git.

Suricata scan signatures can satisfy rule 5212; firewall/WFP correlations 5209,
5210, and 5211 require their own telemetry. Sensor visibility, dropped packets,
encryption, slow scans, and distributed sources all limit detection. Treat a
scan alert as an indicator for investigation, not proof of malicious intent.
The HTTP ingestion path uses `SIEM_KEY` over plain HTTP and must stay on a trusted
network or loopback; use an authenticated TLS transport for untrusted networks.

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

To add more Windows channels or event IDs, update the relevant input and filter
in `collector\fluent-bit.yaml`, then restart Fluent Bit. Review event volume
and permissions before broadening the Security filter.

## Install and run the Fluent Bit collector (Linux)

The host profile is `collector/fluent-bit-linux.yaml`. It tails
`/var/log/auth.log` and `/var/log/secure` when present, plus
`/var/log/audit/audit.log`. The auth/syslog lines are parsed by the backend;
auditd `EXECVE` records are normalized into process events with command-line
and argument fields while retaining the raw record. Other auditd records remain
raw log messages. Linux process execution is collected through auditd rather
than a separate process agent.

For a Linux host using systemd journald, the Compose `collector` profile runs
`fluent-bit-linux` with `collector/fluent-bit-linux-docker.yaml`. It reads only
new journal entries with the `auth` or `authpriv` syslog facility, using
read-only journal mounts. To enable auditd telemetry, install auditd and the
CyberCore audit rules on the host:

```bash
sudo ./collector/setup-auditd.sh
```

For inbound network-scan telemetry, the Linux host must also produce firewall
logs. If nftables is available, install the optional CyberCore log-only rule:

```bash
sudo ./collector/setup-nftables-logging.sh
```

This installs a dedicated nftables input chain and a systemd unit to restore it
at boot. It logs new inbound TCP/UDP connections on non-loopback interfaces with
the `CYBERCORE_SCAN` prefix, capped at 10 records per minute with a 20-packet
burst. The chain has no drop/reject rules and does not change the verdicts of
other firewall chains. Fluent Bit forwards these kernel journal records as
firewall events; the backend normalizes their source, destination, ports, and
direction for firewall scan correlations such as rule 5210, which requires
four distinct destination ports from one source within five minutes. No
firewall logging source is active until this host-side setup is run with root
privileges.

The rules record metadata for reads of `/etc/shadow` and `/etc/gshadow`,
changes to cron and systemd service configuration, and execution of audit
control tools. They also watch `/etc/passwd` and `/etc/group` for account
creation, account-state, and local group changes, which feed Linux rules
5142–5144. Syscall rules also record process execution arguments for Linux
command-based detections, including the Linux counterparts added for portable
discovery, execution, persistence, impact, and defense-evasion behaviors. This
is high-volume and may record sensitive command arguments; enable it only in
the isolated lab. Audit rules record metadata, not file contents. The setup
script installs the rules in `/etc/audit/rules.d/50-cybercore.rules`, enables
auditd, loads the rules, and prints the audit subsystem status.

After auditd is active, start or recreate the collector:

```bash
docker compose --profile identity --profile monitoring --profile collector up -d
```

The collector uses read-only mounts for the journal and `/var/log/audit`, and
persists its journal/audit cursors. A local-only `collector/.env` may contain
`SIEM_KEY` equal to the backend's key. The Windows launcher imports
`collector/.env` and then `backend/.env` without replacing existing process
variables. General file-integrity telemetry is not collected by this setup.
Review auditd's status and Fluent Bit's `HTTP status=200` logs before relying
on coverage.

Run Fluent Bit on a Linux host with the required environment variables set
through the host's secret/service manager: `SIEM_HOST`, `SIEM_KEY`, and
`HOSTNAME`. Its service account must be able to read the selected log files and
write under `/var/lib/fluent-bit`. Keep the API key out of command history and
the configuration file. Confirm backend reachability and Fluent Bit's
`HTTP status=200` before relying on the source. Linux collection remains
unvalidated until host permissions, auditd configuration, event delivery, and
positive/benign rule tests are verified.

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

The normalized event envelope includes `event_time`, `source_type`,
`hostname`, `event_id`, `user`, `src_ip`, `dst_ip`, and `action` when available,
plus `alert_eligible` and `firewall_action_class` for firewall/WFP policy,
`parser_name`, `parser_version`, and the original JSON record in `raw_event`.
ISO timestamps without an explicit timezone are interpreted as UTC. The parser
metadata identifies this normalizer as version `1.1.0`.

### Additional log parsers

The Fluent Bit ingestion endpoint also accepts records tagged with one of
these `source` values. They are represented internally as generic `log` events
so the existing detection pipeline still processes them; `source_type` records
which parser handled each event:

| Input `source` | Supported input | Fields extracted |
| --- | --- | --- |
| `syslog` (also `rfc3164`, `rfc5424`) | RFC 5424, RFC 3164, or structured JSON | Timestamp, hostname, application, process ID, message ID, facility, severity, message |
| `firewall` (also `fw`, `windows_firewall`) | Structured JSON/key-value records; Windows W3C records with `field_names` and `values` arrays; the Fluent Bit Windows collector also parses the standard `pfirewall.log` row format | Action, source/destination IP and port, protocol, direction, rule, timestamp |
| `suricata`, `suricata_alert`, `suricata_flow` | Suricata EVE JSON, including nested `alert`, `dns`, and `flow` objects, or records flattened by the Lua filter | Event type, source/destination IP and ports, protocol, signature/category/severity/action, DNS query/answer, flow state/reason |
| `zeek` | Zeek JSON logs for connection, DNS, HTTP, TLS, and other supported protocols | Source/destination IP and ports, protocol/service, DNS fields, HTTP fields, TLS/JA3/JA3S/certificate fields, connection state and byte counts |
| `web_server` (also `web-server`, `apache`, `nginx`, `http_access`) | Apache/Nginx combined access lines, IIS W3C rows with `field_names` and `values`, or structured JSON | Client IP, user, method, URI, protocol, status, bytes, referer, user agent, timestamp |

These parsers retain the complete input in `raw_event` and set a source-specific
`parser_name` plus normalizer `parser_version`. Generic syslog maps to the OCSF
Base Event (`0`) because syslog is a transport format and its message may
describe many different event classes. Firewall, Suricata, and Zeek events map to
Network Activity (`4001`), and web-server access events map to HTTP Activity
(`4002`). These are source-level mappings; vendor-specific formats outside the
listed shapes need a source adapter or preprocessing before ingestion.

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
  appeared in the backend alerts as alert ID 17 under rule 3001 (`Monitored
  file changed`). This confirms that a Sysmon Event ID 11 file-create event
  was collected by Fluent Bit, normalized as FIM, and accepted by the backend.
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
are not the event or alert database. With `REDIS_EVENT_QUEUE_ENABLED=false`,
FastAPI processes accepted events synchronously. With the optional Redis Streams
queue enabled, HTTP acceptance means the batch was queued and a background
worker performs detection and PostgreSQL persistence. In either mode, queue
overflow, unrecoverable output errors, disk failure, and lost responses can
still cause loss or duplicates.

## Useful endpoints

| Method | Endpoint | Purpose | Authentication |
| --- | --- | --- | --- |
| `GET` | `/health` | API health | None |
| `GET` | `/api/health` | API health alias | None |
| `POST` | `/api/events` | Submit an agent event batch | Enrolled `X-Agent-Key` (`SIEM_KEY` only when legacy fallback is enabled) |
| `POST` | `/api/events/fluent-bit` | Ingest Fluent Bit JSON event records | Enrolled `X-Agent-Key` (`SIEM_KEY` only when legacy fallback is enabled) |
| `GET` | `/api/events/normalized` | Read retained normalized and mapped OCSF events | Analyst/admin Bearer token and `X-Event-Read-Key` |
| `GET` | `/api/detection/agents` | List known agents | Analyst/admin Bearer token |
| `GET` | `/api/detection/alerts` | List detection alerts | Analyst/admin Bearer token |
| `GET` | `/api/stats` | Dashboard statistics (case counts are database-backed; remaining demo metrics are sample data) | Analyst/admin Bearer token |
| `GET` | `/api/alerts` | Detection alerts from PostgreSQL | Analyst/admin Bearer token |
| `PATCH` | `/api/alerts/{id}` | Persist alert status and record history | Analyst/admin Bearer token |
| `PATCH` | `/api/alerts/{id}/case` | Link or unlink an alert to a case | Analyst/admin Bearer token |
| `GET` | `/api/alerts/{id}/history` | Read alert status and audit history | Analyst/admin Bearer token |
| `GET` | `/api/detection/operations` | Detection operations metrics and pending alert/case closure feedback queues and active improvement actions | Analyst/admin Bearer token |
| `GET` | `/api/detection/case-actions` | List active detection-improvement actions assigned to the authenticated analyst | Analyst/admin Bearer token |
| `GET` | `/api/detection/case-action-effectiveness` | Summarize action completion and regression remediation; supports optional `start_at`, `end_at`, `target`, `outcome`, `limit`, and `offset` filters | Analyst/admin Bearer token |
| `GET` | `/api/detection/case-action-effectiveness/export` | Download all matching regression history as a CSV report (up to 10,000 events) | Analyst/admin Bearer token |
| `GET` | `/api/detection/case-action-effectiveness/presets` | List the signed-in analyst's saved regression filters | Analyst/admin Bearer token |
| `POST` | `/api/detection/case-action-effectiveness/presets` | Save a personal preset or publish one to a Keycloak group (up to 20 per owner/group; team scope requires group membership and admin role) | Analyst/admin Bearer token |
| `DELETE` | `/api/detection/case-action-effectiveness/presets/{preset_id}` | Delete a personal preset or, for admins, a preset shared to one of their groups | Analyst/admin Bearer token |
| `GET` | `/api/cases` | Cases from PostgreSQL | Analyst/admin Bearer token |
| `POST` | `/api/cases` | Create a persistent case | Analyst/admin Bearer token |
| `GET` | `/api/cases/{id}/tasks` | List case investigation and detection follow-up tasks | Analyst/admin Bearer token |
| `POST` | `/api/cases/{id}/tasks` | Create a case task; detection follow-ups record related ATT&CK techniques | Analyst/admin Bearer token |
| `PATCH` | `/api/cases/{id}/tasks/{task_id}` | Update a task; detection follow-ups require a matching verified run and analyst review before completion | Analyst/admin Bearer token |
| `PATCH` | `/api/cases/{id}` | Persist case changes and closure review; closing requires an outcome and resolution | Analyst/admin Bearer token |
| `PUT` | `/api/cases/{id}/mitigation-checklist` | Save case recovery checklist and analyst progress | Analyst/admin Bearer token |
| `POST` | `/api/cases/{id}/recover` | Mark recovered only after all checklist steps are complete, closure outcome/resolution are recorded, and the analyst confirms | Analyst/admin Bearer token |
| `GET` | `/api/cases/{id}/history` | Read case history and audit events | Analyst/admin Bearer token |
| `PUT` | `/api/detection/case-feedback/{id}/review` | Record an analyst disposition and, when applicable, create an assigned improvement action | Analyst/admin Bearer token |
| `PUT` | `/api/detection/case-feedback/{id}/action` | Update an improvement action; completion requires comparable runs and passes the regression gate | Analyst/admin Bearer token |
| `PUT` | `/api/detection/case-feedback/{id}/action/override` | Complete an action despite a regression gate block, with a documented reason | Admin Bearer token |
| `GET` | `/api/detection/evaluations` | List stored detection evaluation runs and verified techniques | Analyst/admin Bearer token |
| `POST` | `/api/detection/evaluations` | Store a detection evaluation run for later review | Analyst/admin Bearer token |
| `POST` | `/api/detection/evaluations/{id}/verify` | Admin-verify techniques in a persisted evaluation run | Admin Bearer token |
| `POST` | `/api/cases/{id}/evidence` | Add an HTTP(S) evidence reference | Analyst/admin Bearer token |
| `GET` | `/api/audit` | Read the latest identity-attributed workflow audit events | Analyst/admin Bearer token |
| `GET` | `/api/integrations/status` | Report server-side AbuseIPDB and shuffle configuration state | Analyst/admin Bearer token |
| `POST` | `/api/threat-intel/abuseipdb` | Explicitly look up and cache a public IP; private/non-public IPs are rejected | Analyst/admin Bearer token |

Detection-improvement actions record a selected baseline evaluation separately
from their administrator-verified completion run. The baseline must predate the
follow-up, both runs must use the same dataset name and kind, and at least one
linked rule or ATT&CK technique must have comparable metrics. The Cases page
reports target sample-threshold coverage, precision/recall/detection-rate deltas,
completion time, and later confirmed case closures with shared rules or
techniques. These are descriptive comparisons, not proof of causation or
production representativeness; rule changes remain manual.

Action completion is blocked when a sample-qualified comparison shows a
precision or recall drop greater than 5 percentage points, a false-positive
rate increase greater than 2 points, or no matched metrics meet sample
thresholds. An administrator can use the override endpoint only with a reason
of at least 10 characters; both blocked attempts and approved overrides are
recorded in the audit log.
| `POST` | `/api/response-actions` | Submit a typed-confirmed IP-block or enrolled-host isolation request to shuffle | Analyst/admin Bearer token |
| `GET` | `/api/stream` | Server-Sent Events dashboard feed | Analyst/admin Bearer token |

Each case transition to `closed` or `recovered` creates an immutable detection
feedback snapshot of its closure outcome, review fields, linked production
alerts, rules, and recorded ATT&CK techniques. Pending snapshots are included in
`feedback.case_closure_queue` from `/api/detection/operations`; the Dashboard
groups potentially related cases by outcome and technique mapping. An analyst
must select a disposition and record a review note of at least 10 characters.
Actionable dispositions (`create_rule`, `update_rule`, `add_coverage`,
`add_regression_tests`, and `improve_telemetry`) also require an analyst owner
and due date, then appear in `feedback.case_improvement_actions`. `no_action`
and `duplicate` dispositions do not create active actions. Actions can be
tracked as open, in progress, or blocked; completion requires a persisted
detection evaluation run that an administrator verified for every ATT&CK
technique recorded on the case, plus a completion note of at least 10
characters. Dispositions and action changes are audited and never alter or
disable production detection rules. `GET /api/detection/case-actions` returns
only active actions assigned to the authenticated analyst, and the Task Queue
allows those owners to update status, due date, or validation evidence.
A regression-gate failure keeps the assigned action active and blocked, and
persists the failed metric details plus baseline and regressed evaluation run
IDs on that action. The owner can address the regression and submit a new
administrator-verified run; the action can complete only when that run passes
the gate. Administrators may still override with an audited reason.
The effectiveness panel reports currently blocked actions, gate-block events,
mean time from the latest block to a clean verified revalidation, and rules or
techniques blocked repeatedly. Administrator overrides are audited separately
and are not counted as clean remediations.
The regression history accepts timezone-aware ISO 8601 `start_at` and `end_at`
values, inclusive of both boundaries, a case-insensitive `target` substring
for rule or ATT&CK technique identifiers, and an `outcome` of `blocked`,
`remediated`, or `overridden`. `limit` defaults to 50 (maximum 50) and `offset`
defaults to 0; `regression_remediation` returns the filtered
`total_events`, page metadata, and the page's recent events. Date filters apply
to the original block event while any later remediation or override remains
paired with that block.
The export endpoint uses the same date and target filters, exports all matching
events rather than only the current page, and rejects result sets above 10,000
events so callers can narrow the request explicitly.
The Cases panel stores up to 20 personal presets per authenticated analyst and
up to 20 shared presets per Keycloak group in the backend database. Personal
presets follow the same OIDC subject across browsers. Group presets are visible
only when the authenticated token's `groups` claim contains the matching group;
admins must also belong to a group to publish or delete that group's presets.
Browser-local presets created before account sync are not automatically
imported because they have no verified account owner.

Correlation windows, sequence stages, process-local state caps, worker-sharing
limitations, risk decay, incident deduplication, and synthetic-event behavior
are described in [`backend/docs/phase4_correlation.md`](backend/docs/phase4_correlation.md).

Dashboard endpoints and other routes are listed in the project's README and
in the interactive API docs at `/docs`. Dashboard state retains the existing
frontend response contracts. Search and playbook execution remain prototypes;
AbuseIPDB lookups and confirmed shuffle response requests use the configured
server integrations described below. Old block/isolation simulation routes
return HTTP 410.

### Test the case workflow

1. Sign in to the frontend with a Keycloak account that has the `analyst` or
   `admin` realm role.
2. In **Cases**, create a case. In **Alerts**, open an alert and select that
   case under **Linked case**. Confirm the alert appears in the case details.
3. Change the alert status, then change the case status or owner and add a
   note. Add an HTTP(S) evidence URL reference to the case.
4. Check the alert and case **Status & audit history** sections. Entries should
   show the Keycloak username; notes and evidence references should show their
   creator.
5. Refresh the app or restart the backend and confirm the case, linked alert,
   evidence, and history remain. `/api/audit` returns the latest global events
   for an authenticated analyst/admin.
6. In the case details, generate the mitigation checklist, update each item as
   work is verified, and select **Mark fully recovered** only after every item
   is complete. Confirm the dialog; the checklist is guidance only and does not
   execute host, account, or network actions.
7. Record a post-incident outcome and resolution before closing or recovering
   the case. Root cause, impact, and lessons learned are included in the exported
   evidence report when recorded; changes and closure actor/time are audited.
   The Cases page summarizes recorded outcomes and mean/median time from case
   creation to closure; older closures without a recorded review are counted
   separately and excluded from resolution-time calculations.
8. For a confirmed incident, link the relevant operational alerts. The case
   checks linked rule and ATT&CK references against detection coverage and can
   create a tracked follow-up task for unmapped or unvalidated coverage.
   The task links to ATT&CK coverage validation; synthetic alerts are excluded
   and production detection rules are never changed automatically.
9. A detection follow-up task cannot be marked done until it links a persisted
   evaluation run verified by an administrator. The run must verify all
   technique IDs attached to the task, and an analyst must save a review note
   of at least 10 characters. Changing the linked run clears the previous
   review note and reviewer metadata.

History is recorded from the migration onward; existing cases and alerts are
not backfilled with historical status changes or actor identities.

### Threat intelligence and SOAR

AbuseIPDB lookup remains analyst-initiated and only sends globally routable IPs
to the provider. Private, reserved, loopback, and documentation ranges are
rejected before external lookup.

For SOAR configuration and the Shuffle webhook/API modes, use the [Shuffle
integration guide](docs/soar/SHUFFLE_INTEGRATION.md). The SOAR UI defaults to
dry-run. Real response actions require server-side target checks and an
independent approver; use native mode for destructive actions. A provider 2xx
means `accepted`, not `completed`.

Deployment guidance is in [SOAR deployment notes](docs/soar/DEPLOYMENT.md), and
residual risks are documented in the [SOAR threat model](docs/soar/THREAT_MODEL.md).

The old `/api/block/{value}` and `/api/assets/{id}/isolate` simulation routes
return HTTP 410 and do not change app state.

## Persistence and security notes

- Detection agents, alerts, cases, retained events, and mutable dashboard
  application state are stored in PostgreSQL. Some dashboard analytics and
  reference content remain seeded sample data; they are not the authoritative
  event or alert store.
- Migration `c1a6f9b27d40` enables row-level security on `ingested_events`.
  Confirm the database role used by the backend because privileged roles may
  bypass RLS. Other application tables rely on API authorization and database
  permissions; RLS does not replace application authentication or authorization.
- Do not expose `DATABASE_URL` or `SIEM_KEY` to the frontend, logs, screenshots,
  or source control. The frontend must never contain database credentials.
- Analyst API actions record the authenticated Keycloak subject and username
  for case creation/changes, alert status changes, case links, notes, and
  evidence references. Per-case authorization, audit retention/tamper
  protection, and external audit shipping still need production design.

## Tests

From the repository root, run the suite from the backend directory so Python
can find the `app` package. The cache option avoids writing pytest metadata into
the workspace:

```powershell
Set-Location backend
..\.venv\Scripts\python.exe -m pytest tests -q -p no:cacheprovider
```

The tests exercise API behavior and persisted CRUD using an isolated temporary
SQLite database by default, plus rule compilation, fixture polarity, lifecycle,
collector, queue, coverage, and migration checks. The test bootstrap rejects a
non-SQLite `DATABASE_URL` unless `CYBERCORE_ALLOW_NON_SQLITE_TEST_DATABASE=1`
is explicitly set. Only use that override with a disposable integration
database, never a production or personal database. Passing tests do not prove
every request path works against a deployed PostgreSQL environment, so run
migration and readiness checks against the intended disposable environment as
part of deployment validation.
