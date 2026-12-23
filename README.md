# MATEKK CYBERCORE

A security operations center (SOC) dashboard built with React. It brings SIEM detections, SOAR automation, case management, threat intelligence, endpoint response and framework coverage (MITRE ATT&CK, NIST CSF 2.0) into one live, dark/light themed console.

**Version:** 0.6.0 · **Status:** working prototype with mock data (see [Project status](#project-status))

---

## Table of contents

- [Features](#features)
- [Tech stack](#tech-stack)
- [Documentation](#documentation)
- [Getting started](#getting-started)
- [Project structure](#project-structure)
- [API reference](#api-reference)
- [Theming](#theming)
- [Project status](#project-status)
- [Roadmap](#roadmap)
- [Troubleshooting](#troubleshooting)
- [Credits](#credits)

---

## Documentation

- [Windows Sysmon and Fluent Bit Setup](docs/WINDOWS_SYSMON_FLUENT_BIT_SETUP.md): beginner walkthrough for the Windows collector, what changed, local setup, multi-computer setup, and verification.
- [Real alert source and endpoint IPs](docs/WINDOWS_ALERT_IPS.md): address extraction, endpoint IP enrichment, and blocked network event collection.
- [Backend guide](backend-guide.md): setup, migrations, API usage, and current
  limitations, including [Windows Fluent Bit installation and setup](backend-guide.md#install-and-run-the-fluent-bit-collector-windows).
- [Operations guide](backend/docs/operations.md): evidence storage, monitoring, alerts, retention, and local verification.
- [Telemetry profiles](docs/TELEMETRY_PROFILES.md): collector profile selection, required event fields, and source availability.
- [Rule lifecycle](backend/docs/rule_lifecycle.md): status defaults, environment behavior, validation, and promotion requirements.
- [Unified security platform roadmap](docs/UNIFIED_SECURITY_PLATFORM_ROADMAP.md): approval-gated milestones toward trusted telemetry, validated detections, unified investigations, safe integrations, and production readiness.
- [Detection capability gap register](docs/detection/DETECTION_GAP_REGISTER.md): current coverage evidence, open gaps, and closure criteria.
- [MITRE ATT&CK technique detection gap register](docs/detection/MITRE_TECHNIQUE_GAP_REGISTER.md): per-technique evidence gaps and recommended defensive telemetry/tool profiles for the pinned 625-technique ATT&CK v14.1 catalog.
- [Ingestion contract and JSONL producers](backend-guide.md#fim-and-process-jsonl-inputs): supported event fields, local producer scripts, and recovery limits.
- [Lab web target](lab/vuln-web/README.md): deliberately vulnerable local web app for Kali practice, web-access telemetry, and detection verification.
- [Changelog](changelog.md): notable backend and database changes.

---

## Features

| Area | Page | What it does |
|---|---|---|
| Overview | **Dashboard** | Persisted non-synthetic alert volume and severity, current agent/service readiness, rule-backed ATT&CK coverage, observed alert sources and targets, operations quality, recent alerts and case records |
| Overview | **Threat Map** | Global attack map with animated arcs, top origins, attack types, plus a network topology tab and defense-stack coverage |
| Investigation | **Alerts** | Filterable PostgreSQL detections with analyst workflow, advanced severity/status/source/host/IP/rule/time filters, structured evidence, investigation exports, and atomic case creation from up to 50 selected alerts |
| Investigation | **Detection Agents** | PostgreSQL-backed agent status and rule-based detection alerts |
| Investigation | **Cases** | PostgreSQL-backed cases with status/owner history, linked alerts, notes, evidence references, Keycloak-attributed audit history, and configurable response SLA escalations |
| Investigation | **Task Queue** | Cross-case analyst/team queues for investigation tasks, with due-soon and overdue SLA notifications |
| Investigation | **Search (SIEM)** | Time-bounded literal-text and structured-filter search over retained PostgreSQL events and detection alerts |
| Intelligence | **MITRE ATT&CK** | Complete Enterprise v14.1 inventory of 625 techniques across 14 tactics, with filters for tactic and rule/test/telemetry evidence; independent evaluation status is shown separately |
| Intelligence | **Threat Intel** | Persisted analyst/feed indicators (IP, domain, hash, URL) with confidence, verdict, source, tags, type filter and text search; explicit AbuseIPDB and VirusTotal lookups |
| Intelligence | **Assets & Endpoints** | Reference inventory with an explicitly confirmed shuffle isolation request when configured |
| System | **Integrations** | Live server configuration status for AbuseIPDB and shuffle |
| Automation | **SOAR Playbooks** | Playbook cards with trigger, steps, run count, success rate and average time. Run on demand or toggle on and off |
| Framework | **NIST CSF 2.0** | Function coverage cards and tool mapping |

**What is new in v0.6**

- **Global Threat Map:** a dot-matrix world map with animated attack arcs heading to the Manila HQ. Pins are clickable and open Entity 360. Filter by severity, and see top origins and attack types. The geo-IP data is simulated. The previous network topology view is now a second tab.
- **Dashboard provenance:** charts and alert summaries use the newest 100 persisted, non-synthetic detections; unbacked posture scores, trend deltas, kill-chain counts, and activity heatmaps are not presented as observed data. Source badges distinguish recorded, stale, unavailable, configured, and sample content.
- **Integrations page:** reports whether the server-side AbuseIPDB and shuffle settings are configured. Other provider cards and connector health checks are not live integrations.
- **Alerts CSV export** of the currently filtered list.
- **Advanced alert investigations:** combine host, source IP, rule, severity, status, source type, and time-range filters; open an alert for related-event timelines, rule explanations, and safe analyst checks; export filtered evidence to CSV or a structured JSON investigation report.

**Interactive features (v0.5)**

- **Entity 360 drawer:** click any IP, host, domain or hash to see its risk score, threat intel verdict, asset details and related alerts. Public-IP AbuseIPDB lookups require an explicit click. Configured shuffle workflows can receive a confirmed block/isolation request; analysts must verify execution in shuffle and the target control.
- **Clickable dashboard:** KPI cards open their pages, severity donut slices filter the Alerts page, and analyst and technique rows jump to Cases and MITRE.
- **Alert filters:** severity and unacknowledged chips on the Alerts page. Filters and selected alerts are stored in the URL, so they can be linked.
- **Alert evidence:** alert details show confidence, ATT&CK technique, matched fields, and correlation context before expandable raw evidence. The Alerts page separates alerts with an identified source IP from those without one; “unknown source” does not mean “unknown attacker” or confirm malicious activity. Raw collected events remain in **Search (SIEM)**.
- **MITRE technique dialog:** click a technique for its detection count, a suggested hunt query, and a link to the official MITRE page.
- **Playbook runner:** "Run now" opens a step-by-step execution view with a progress bar and a live log.
- **Notification bell:** unread warning and critical events from the live stream, with a mark-all-read action.
- **Toasts:** confirmation messages for actions, with shortcuts such as "View cases".

**Platform features**

- Dark and light themes with a toggle in the top bar. The choice is remembered, and the first visit follows your OS setting.
- Live updates over Server-Sent Events (SSE): the operations feed, alert status changes, host isolation and playbook runs.
- Command palette (`Ctrl+K` / `Cmd+K`) for jumping to any page.
- Live UTC clock in the top bar.

## Tech stack

| Layer | Technology |
|---|---|
| Frontend | React 18, Vite, React Router |
| UI | MUI v5, with a CSS-variable theme for instant light/dark switching |
| Charts | Recharts |
| Tables | TanStack Table, TanStack Virtual (virtualized Alerts table) |
| Live data | Server-Sent Events (`/api/stream`) |
| Backend | Python FastAPI, including dashboard API and detection-event ingestion |
| Data (current) | Agents, alerts, cases, retained events, and dashboard application state use PostgreSQL. Dashboard charts and reference content are still seeded demo data |
| Infrastructure | PostgreSQL stores metadata; Redis Streams can buffer ingestion; SeaweedFS/S3 stores private evidence objects; Prometheus, Grafana, Loki, and Alloy are opt-in monitoring services |

### Reconnaissance detection (ATT&CK TA0043)

Open **Intelligence → Reconnaissance** (or `/reconnaissance`) for the live-updating TA0043 dashboard. Simulator mode generates clearly labeled synthetic telemetry in the browser; live mode reads authenticated normalized telemetry from firewall, web-server, DNS, email, Suricata, and Zeek sources when configured. The bounded event buffer retains at most 5,000 events. The dashboard covers all 12 TA0043 techniques and their listed sub-techniques. Visibility badges distinguish victim-side observations from partial enrichment and third-party OSINT; techniques marked **NOT OBSERVABLE** show exposure guidance instead of a detection count.

- **Add a technique:** add its ATT&CK ID, name, visibility, description, sub-techniques, sources, and mitigations to `frontend/src/pages/Reconnaissance.jsx`'s `TECHNIQUES` array. Add detection logic only for telemetry the victim can actually observe; annotate every rule with its ATT&CK technique ID and include the relevant normalized evidence events.
- **Tune a threshold:** change `INITIAL_THRESHOLDS` defaults or adjust the visible threshold controls on the page. Threshold values apply to the sliding detection window, configurable in minutes.
- **Connect Windows Firewall telemetry:** enable Windows Defender Firewall and dropped-packet/successful-connection logging for the active network profile in `wf.msc` → Windows Defender Firewall Properties → **Private Profile** or **Public Profile** → **Logging** → **Customize…**. Enabling a firewall profile applies its inbound/outbound policy, so review existing allow rules before turning it on. The default log path is `C:\Windows\System32\LogFiles\Firewall\pfirewall.log`. The collector tails and parses that W3C file; restart Fluent Bit after changing its configuration. In the dashboard, choose **Live collected events** to poll `/api/recon/telemetry`; available records also depend on the enabled collectors. Backend rules 5209 and 5210 correlate inbound (`RECEIVE`) blocked or verdict-less events from non-loopback sources: 5209 requires nine distinct destination IPs per source within five minutes, and 5210 requires four distinct destination ports in five minutes. Rule 5211 separately correlates WFP Event ID 5157 blocked connections at five distinct destination ports in two minutes. A matching threshold creates a scan alert, but a scan signal is not proof of malicious intent. Allowed firewall connections do not feed these scan correlations. Firewall and WFP records involving loopback, unspecified, multicast, or broadcast endpoints remain searchable but are marked `alert_eligible=false`; external unicast blocked scans remain eligible. Rule 5023, which previously alerted on every firewall `DROP`, is disabled in dev, test, and prod to reduce routine noise; firewall events are still retained for **Search (SIEM)**. Previously stored alerts remain available for review. Keep simulator mode for clearly labeled synthetic demonstrations.
- **Interpret Nmap detections:** rule 5141 detects `nmap.exe` process creation on a monitored Windows endpoint (Sysmon Event ID 1 or Security Event ID 4688); it does not depend on firewall logging and does not detect Nmap started only on a phone. To detect a phone's scan, the target-side firewall or network sensor must produce the fields required by the firewall correlation rules, and the collector/backend must receive them. A public/private IP address or successful scan alone does not guarantee an alert.
- **Connect another real feed:** ingest it with a supported normalized `source_type` (`web_server`, `dns`, `email`, `suricata`, `suricata_alert`, `suricata_flow`, or `zeek`) through the backend's authenticated event endpoint. The live stream displays available IPs, ports, paths or DNS queries, HTTP status, and sensor signatures; missing values are allowed. Web detections use scanner/probe indicators, distinct 404 paths, and repeated sensitive endpoint requests. Identity and organization page detections require automation indicators and remain partial signals. Internal DNS queries are shown as telemetry but are not treated as evidence of external DNS reconnaissance. Do not mix simulated and real events without labeling their provenance.
- **Connect external intelligence:** replace `createExternalIntelAdapterStub()` with an authenticated backend-mediated feed. Call its observation callback with `{ id, provider, observed_at, technique_id, subject?, summary, reference_url?, confidence? }`; `technique_id` must be a TA0043 technique/sub-technique marked `NOT OBSERVABLE`, and `reference_url` must use HTTP(S). Call the status callback with `connected` when the provider is actually connected and the error callback when feed data cannot be processed. The dashboard validates and bounds these provider-supplied observations separately from victim telemetry. Do not put provider credentials in the browser or turn these records into victim-side detections; a provider observation is not proof an adversary searched that source.

The backend Sigma pack includes experimental rules 5201–5210 for scanner/probe requests, web 404 bursts, DNS query bursts, credential-themed email links, sensitive website paths, host software endpoints, employee-directory pages, organization-information pages, distinct firewall destinations, and distinct destination ports. Rules 5201–5202 and 5204–5210 are under `backend/app/rules/sigma/reconnaissance/`; DNS rule 5203 is under `command_and_control/`. Rules 5211–5212 are under `backend/app/rules/sigma/discovery/` for WFP blocked-port scans and Suricata network-scan alerts (ATT&CK T1046). The normalized `source_type` values include `web_server`, `firewall`, `dns`, `email`, `suricata_alert`, `suricata_flow`, and `zeek`; configure the matching collector profile before expecting matches. Firewall IP/port sweeps and DNS rule 5203 count distinct values: 5203 requires twelve distinct query names from one source in five minutes, so repeated resolver retries for one name do not create a burst alert. The web 404 and website-path rules remain event-count companion signals, not substitutes for the dashboard's distinct-path rules. Partial identity, host, and organization detections are indirect page-request signals. The five NOT OBSERVABLE techniques expose review checklists instead of detection counts; public AI and third-party OSINT activity is not victim-side telemetry.

Suricata and Zeek add network-sensor visibility when their capture interface sees the traffic. They do not observe scans against other LAN devices unless traffic is mirrored/SPAN'd to the sensor or those devices forward equivalent firewall/flow logs. Slow scans below the correlation thresholds and scans distributed across source addresses can still evade detection.

## Getting started

### Prerequisites

- **Python 3.10 or newer** (required by `backend/pyproject.toml`)
- **Node.js 18 or newer** (check with `node -v`)
- Two terminals: one for the backend, one for the frontend
- A configured PostgreSQL database for persisted detection data (optional for a local dashboard demo)

### 1. Start the backend

Create a virtual environment and install dependencies:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
```

For a local dashboard demo, you can skip the database configuration: the
backend creates `backend\cybercore.sqlite` automatically. This local database
starts empty, so alerts and cases appear after they are ingested or created.
For this mode, skip the migration command and start FastAPI directly:

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --reload --port 8000
```

For persistent PostgreSQL data, create `backend\.env` with `DATABASE_URL`, a
private `SIEM_KEY`, a separate private `EVENT_READ_KEY`, and
`EVENT_RETENTION_DAYS=30`, then apply migrations. Follow the
[Backend Guide](backend-guide.md) for database setup:

```powershell
.\.venv\Scripts\python.exe -m alembic -c backend\alembic.ini upgrade head
.\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --reload --port 8000
```

You should see Uvicorn start on port 8000. `/health` checks that the API process
is responding and reports database/queue dependency status. `/ready` is the
readiness check and returns HTTP 503 until PostgreSQL and any enabled Redis
queue worker are ready. Open the interactive API docs at
`http://localhost:8000/docs` for the full endpoint list.

### 2. Start the frontend

In a **new PowerShell terminal**:

```powershell
cd frontend
npm install
npm run dev
```

Open **http://localhost:5173**. Vite proxies `/api/*` to FastAPI (see `frontend/vite.config.js`), so no CORS setup is needed.

Agent event batches are accepted at `POST /api/events` with the `X-API-Key` header matching `SIEM_KEY`. Fluent Bit can send Windows Event Log and JSONL records to `POST /api/events/fluent-bit`. Normalized events and OCSF 1.9.0 records are retained for the configured period and can be read from the authenticated `GET /api/events/normalized` endpoint. See the [Backend Guide](backend-guide.md#install-and-run-the-fluent-bit-collector-windows) for installation, configuration, and a delivery test. The browser never receives this ingestion key.

Evidence file bytes are stored in the private SeaweedFS/S3 bucket; PostgreSQL contains
only metadata and hashes. For a containerized local stack, copy
the Compose and backend environment templates if you do not already have local
files:

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
if (-not (Test-Path backend\.env)) { Copy-Item backend\.env.example backend\.env }
```

In `backend\.env`, set private random values for `SIEM_KEY` and
`EVENT_READ_KEY`, and keep `OIDC_ISSUER_URL=http://localhost:8081/realms/cybercore`.
Compose supplies the container-only database, Redis, and evidence-storage
addresses. Before starting the `identity` profile, create the local Keycloak
admin credentials as described in [Keycloak local setup](docs/KEYCLOAK_LOCAL_SETUP.md).
Then run:

```powershell
docker compose --profile identity up --build -d
```

This builds and starts the web frontend, API, PostgreSQL, Redis, and SeaweedFS,
creates the private evidence bucket, runs migrations, and starts local Keycloak
for OIDC login. Open **http://localhost:5173** to use the app. The frontend
container serves the optimized React build and forwards `/api` requests to the
API container, so the browser does not need to reach the API container directly.
The API is also available on port 8001 on this workstation; PostgreSQL uses host
port 5433.
Upload/list/download/delete endpoints are scoped to
the case owner or an explicitly granted analyst; admins can grant case access.
In the frontend, open **Cases**, select a case, then use **Uploaded Evidence** to
upload, download, soft-delete, or (as an admin) manage legal hold and case access.
See the [Operations guide](backend/docs/operations.md) for retention, API usage,
and SeaweedFS verification.

To opt into local dashboards, logs, alerts, and traces, run:

```powershell
docker compose -f docker-compose.yml -f docker-compose.monitoring.yml --profile monitoring up --build -d
```

Grafana is at `http://localhost:3000` (local development credentials documented
in the Operations guide); Prometheus is at `http://localhost:9090`. Optional
OpenTelemetry tracing is disabled by default; set `OTEL_ENABLED=true` in
`backend\.env` when running the monitoring profile. Sentry is also optional and
requires the observability dependency extra and a DSN.
The frontend's **Operations** page links to Grafana, Prometheus, Loki/Explore,
Tempo/Explore, and the local SeaweedFS endpoint.

> **Windows PowerShell note:** older versions of PowerShell do not support `&&`. Run each command on its own line, as shown above.

### 3. Optional: local infrastructure

```bash
docker compose up -d
```

This starts PostgreSQL, Redis, OpenSearch and SeaweedFS with development-only
credentials. The backend uses the PostgreSQL database selected by `DATABASE_URL`;
Redis Streams are used when `REDIS_EVENT_QUEUE_ENABLED=true`. OpenSearch remains
unwired. Compose Redis uses the `REDIS_PASSWORD` ACL credential, disables the
default user, and restricts access to the application key prefix and required
read/write/stream commands. It persists append-only data in the `redisdata`
volume at `/data` and is published only on loopback. Keep the password in the
ignored root `.env`; do not expose Redis to an untrusted network.

Event ingestion is processed by a separate `event-worker` service so API
requests do not share its process/GIL. The default uses one worker. To run four
host-sharded workers, set `EVENT_QUEUE_SHARD_COUNT=4` in the root `.env` and
start with `--profile event-shards`; keep exactly one replica per shard. Drain
the default `matekk:events` stream before changing the shard count. Hostnames
are routed consistently so a host's events share one worker's in-memory
correlation state. Queue payloads larger than 1 KiB are zlib-compressed when
that reduces their stored size; workers transparently decode them, and
uncompressed legacy messages remain readable.

How many workers to run: 2 on a 4-core host, with `EVENT_QUEUE_SHARD_COUNT=2` and
`docker compose up -d api event-worker event-worker-1`. The profile also starts
workers 2 and 3, which fail to start when the count is 2. Use 4 only on a host with 8 or more
cores, because each busy worker uses about one core. In a load test on 4 cores with
PostgreSQL limited to 1.5, 1, 2 and 4 workers handled about 370, 610 and 1,090 events
a second when every event raised an alert, and 1,030, 1,590 and 2,270 when one in ten
did. More workers do not speed up events from a single host. Keep one API process:
its rate limits and activity feed are held in memory.

To start the optional local Keycloak identity provider, follow
[Keycloak local setup](docs/KEYCLOAK_LOCAL_SETUP.md). It is isolated behind the
`identity` Compose profile. The frontend uses OIDC/PKCE and FastAPI validates
Keycloak RS256 tokens and analyst/admin roles when this profile is configured.

To run the Linux Fluent Bit container on Windows Docker Desktop, use the
Windows override so it does not try to bind-mount Linux host journal and audit
paths:

```powershell
docker compose -f docker-compose.yml -f docker-compose.windows.yml --profile identity --profile collector up --build -d
```

This container can read mounted files under `collector\data`, but Windows
Event Logs are not exposed through Linux mounts. For Windows host telemetry,
install and run the Windows collector as described in the
[Windows Fluent Bit setup guide](docs/WINDOWS_SYSMON_FLUENT_BIT_SETUP.md).
The shared delivery config keeps TLS off for the loopback-only local stack.
For remote agents, use an HTTPS API endpoint, set `SIEM_TLS=on` in the
collector environment, and keep `SIEM_TLS_VERIFY=on` so the server certificate
is validated.

### Production build

```bash
cd frontend
npm run build
```

The output is written to `frontend/dist`.

## Project structure

```
matekk-cybercore-react/
├── backend/
│   ├── app/                 # FastAPI routes, detection, DB repositories, and demo seed data
│   └── tests/               # API, rule, collector, and fixture tests
├── collector/              # Fluent Bit profiles, Windows setup, producers, and sensor configs
├── frontend/
│   ├── public/logo.svg
│   └── src/
│       ├── api/client.js        # fetch wrappers + SSE hook
│       ├── context/             # LiveContext (SSE), ThemeMode, Toast, Entity (Entity 360)
│       ├── theme.js             # Palettes, CSS variables, MUI theme
│       ├── components/          # Layout, Sidebar, Topbar, tables, charts, panels
│       └── pages/               # Dashboard, Alerts, Cases, Search, ThreatMap,
│                                # Mitre, ThreatIntel, Assets, Playbooks, Integrations, NistCsf
├── docker-compose.yml       # Local PostgreSQL/Redis, optional Keycloak, OpenSearch and SeaweedFS
└── README.md
```

## API reference

Dashboard routes are served from FastAPI at `http://localhost:8000` and proxied at `/api` by the Vite dev server. Detection-agent data is available from `/api/detection/*`; trusted agents submit batches to `/api/events`.

| Method | Route | Description |
|---|---|---|
| GET | `/api/stats` | Dashboard KPIs |
| GET | `/api/alerts` | All alerts |
| PATCH | `/api/alerts/:id` | Update alert status (broadcasts `alert-update` over SSE) |
| GET | `/api/cases` | All cases |
| PATCH | `/api/cases/:id` | Persist case status, owner, or note |
| GET | `/api/volume` | 7-day alert volume |
| GET | `/api/csf` | NIST CSF 2.0 coverage |
| GET | `/api/network` | Network topology nodes and links |
| POST | `/api/search` | Time-bounded search over retained PostgreSQL events and alerts (literal text, filters, pagination; not SPL) |
| GET | `/api/mitre` | ATT&CK tactics, techniques and detection counts |
| GET | `/api/iocs` | Legacy demo IOC catalog (not used by the persisted watchlist) |
| GET | `/api/threat-intel/indicators` | Persisted indicators from analyst entry and configured feeds |
| GET | `/api/assets` | Endpoint inventory |
| POST | `/api/assets/:id/isolate` | Retired simulation endpoint (HTTP 410); use the confirmed shuffle request instead |
| GET | `/api/playbooks` | SOAR playbooks |
| POST | `/api/playbooks/:id/run` | Run a playbook (simulated, broadcasts to the live feed) |
| GET | `/api/analysts` | Analyst workload and SLA |
| GET | `/api/geo` | Simulated attack origins and the target location |
| GET | `/api/overview` | Alert-derived source IPs, targets, and source attribution from the newest 100 persisted non-synthetic alerts |
| GET | `/api/integrations/status` | Report server-side AbuseIPDB and shuffle configuration |
| POST | `/api/threat-intel/abuseipdb` | Explicitly look up/cache a public IP; private/non-public IPs are rejected |
| POST | `/api/response-actions` | Submit an analyst-confirmed IP-block or registered-host isolation request to shuffle |
| GET | `/api/entity/:value` | Entity 360: IOC match, asset match, related alerts, risk score, blocked state |
| POST | `/api/block/:value` | Retired simulation endpoint (HTTP 410) |
| POST | `/api/cases` | Create a case (`title`, `severity`) |
| GET | `/api/stream` | SSE stream (`feed` and `alert-update` events) |
| GET | `/api/detection/agents` | Agents registered through event ingestion |
| GET | `/api/detection/alerts` | Rule-generated detection alerts |
| POST | `/api/events` | Ingest an authenticated event batch (`X-API-Key`) |
| POST | `/api/events/fluent-bit` | Ingest Fluent Bit event records (`X-API-Key`, `agent-id`, `hostname`) |

Approval names in this prototype are self-reported and are not authenticated accounts. An approval records review only; it does not apply a firewall rule or execute another response action.

## Theming

Colors live in one place: `frontend/src/theme.js`.

- `palettes.dark` and `palettes.light` define the real color values.
- `colors.*` returns CSS variables (for example `var(--accent)`), so components do not re-render when the theme changes.
- Use `tint(color, percent)` for transparent versions of a color. Do not append hex alpha (such as `${color}22`), because it does not work with CSS variables.

To re-skin the app, edit the two palette objects.

## Project status

The frontend uses the migrated FastAPI routes. Alerts, agents, cases, retained
events, and dashboard application state use PostgreSQL; some dashboard analytics
and reference content remain seeded demo data. Apply pending Alembic migrations
before starting the updated backend. Keycloak OIDC/PKCE and analyst/admin role
checks are integrated locally, and case/alert workflow actions record the
authenticated subject. Production SSO hardening, fine-grained authorization,
and audit retention/tamper protection remain outstanding; do not expose the
development configuration to an untrusted network.

| Spec item | Status | Notes |
|---|---|---|
| React | Done | Vite + React 18 |
| Component library | Done | MUI v5 |
| Charts | Done | Recharts (ECharts and Superset embeds not used) |
| Virtualized data tables | Done | TanStack Table + Virtual on Alerts. The Threat Intel and Assets tables are not virtualized |
| API migration | Done | Dashboard and detection API routes use FastAPI; Express server removed |
| PostgreSQL / SQLAlchemy / Alembic | Partially done | Agents, alerts, cases, retained events, and dashboard state persist. Backup/restore and failover drills remain unverified; demo metrics remain mock-backed |
| Analyst authentication / RBAC | Initial local integration | React uses Keycloak OIDC/PKCE; FastAPI validates RS256 issuer/audience/expiry and requires analyst/admin roles. Evidence access is case-scoped and audited; production SSO and audit hardening remain outstanding |
| Event ingestion | Local development flow verified | Windows Security/Sysmon/WFP, Linux auth/auditd/process/FIM, Suricata/Zeek, CloudTrail, M365, and YARA producers normalize into one retained-event pipeline. Firewall/WFP noise remains searchable but is excluded from alerts and scan correlations unless it represents actionable behavior. Fluent Bit has durable SQLite offsets, bounded filesystem buffering, and atomic producer checkpoints; exactly-once delivery and production capacity remain unproven |
| WebSockets or SSE | Partial | SSE works, but its feed is simulated/in-process |
| PostgreSQL search | Implemented (initial) | `/api/search` queries retained events and alerts; bounded literal-text search and pagination. Not production-scale validated |
| OpenSearch / Elastic | Optional / not wired | PostgreSQL remains authoritative; no OpenSearch index is populated or queried |
| Redis Streams | Partially done | Optional event-ingestion queue, consumer worker, retries, dead-letter handling, and a persistent local `redisdata` volume are implemented. Production outage/recovery, backups, and durability limits remain to be validated |
| S3-compatible evidence storage | Implemented (initial) | SeaweedFS is the local dev adapter; managed S3 deployment remains to be validated |

## Roadmap

See the [Unified Security Platform Roadmap](./docs/UNIFIED_SECURITY_PLATFORM_ROADMAP.md) for the current approval-gated product roadmap. The [Tools and Implementation Roadmap](./docs/TOOLS_AND_IMPLEMENTATION_ROADMAP.md) has implementation history and technology-specific notes; the [Detection Capability Gap Register](./docs/detection/DETECTION_GAP_REGISTER.md) records current detection evidence and limitations.

## Troubleshooting

| Problem | Fix |
|---|---|
| `node` is not recognized | Install the Node.js LTS release, then fully close and reopen VS Code |
| `&&` is not a valid separator | Use Windows PowerShell 5.1 syntax: run each command on its own line |
| `running scripts is disabled` | Run the collector launcher with `powershell -ExecutionPolicy Bypass -File .\collector\Start-FluentBit.ps1`; this bypass applies only to that process |
| `ERR_CONNECTION_REFUSED` on `localhost:5173` | The frontend is not running. Start it with `npm run dev` in `frontend` |
| Pages load but show no data or `OFFLINE` | The backend is not running. Start Uvicorn from the repository root on port 8000 |
| Fluent Bit returns `401` | Confirm its `SIEM_KEY` matches `backend\.env`, then restart the backend and Fluent Bit |
| Fluent Bit does not show `HTTP status=200` | Check API liveness at `/health`, dependency readiness at `/ready`, the configured host/port and route, and the backend terminal; see the [Fluent Bit troubleshooting guide](backend-guide.md#troubleshooting-and-delivery-limits) |
| Fluent Bit process will not restart or appears stopped | Run `powershell -ExecutionPolicy Bypass -File .\collector\Restart-FluentBit.ps1` from an elevated PowerShell window, then inspect the process, loopback health, and collector logs |
| Suricata is running but no NDR events appear | Confirm the selected capture interface sees the traffic, EVE JSON is enabled, and `collector\data\*eve.json` matches the sensor output; Docker Suricata writes `collector/data/eve.json` |
| Outside scans are not alerting | Verify target-side firewall/WFP logs or mirrored Suricata/Zeek traffic are actually collected. Rules 5209/5210/5211 correlate scan-like patterns; they cannot see unmonitored network paths |
| `EADDRINUSE` (port in use) | Another copy is still running. Close the old terminal |
| `ENOSPC` during `npm install` | Free disk space on the system drive |

## Credits

The layout and information architecture are original, inspired by the general structure of SIEM and case-management tools such as Splunk Enterprise and DFIR-IRIS, and by the NIST Cybersecurity Framework 2.0 and MITRE ATT&CK. No proprietary branding or assets are used. This project is not affiliated with or endorsed by any of those products or organizations.
