# MATEKK CYBERCORE

A security operations center (SOC) dashboard built with React. It brings SIEM detections, SOAR automation, case management, threat intelligence, endpoint response and framework coverage (MITRE ATT&CK, NIST CSF 2.0) into one live, dark/light themed console.

**Version:** 0.6.0 · **Status:** working prototype with mock data (see [Project status](#project-status))

---

## Table of contents

- [Features](#features)
- [Tech stack](#tech-stack)
- [Getting started](#getting-started)
- [Project structure](#project-structure)
- [API reference](#api-reference)
- [Theming](#theming)
- [Project status](#project-status)
- [Roadmap](#roadmap)
- [Troubleshooting](#troubleshooting)
- [Credits](#credits)

---

## Features

| Area | Page | What it does |
|---|---|---|
| Overview | **Dashboard** | KPI cards (open cases, assigned alerts, MTTD, MTTR), 7-day alert volume, severity donut, threat-level gauge, live operations feed, analyst workload and SLA, top ATT&CK techniques, recent alerts and open cases |
| Overview | **Threat Map** | Global attack map with animated arcs, top origins, attack types, plus a network topology tab and defense-stack coverage |
| Investigation | **Alerts** | Virtualized, sortable table. Click a row to open a detail drawer with Acknowledge, Close and Escalate actions that update every open tab in real time |
| Investigation | **Attacker Detection** | Persist alert-backed attacker activity and a complete detection/mitigation/approval response timeline in `backend/data/attacker-history.json`, review attacker details, follow attack-specific response plans through triage, containment, eradication, recovery and lessons learned, request a second-person review for proposed IP blocks, and print PDF-ready incident reports or export CSV and JSON |
| Investigation | **Cases** | Sortable case table with a detail drawer |
| Investigation | **Case reports** | Download a printable HTML investigation report with linked alerts, tasks, notes, evidence metadata, and case activity |
| Investigation | **Search (SIEM)** | SPL-style query box wired to `POST /api/search` (stub) |
| Intelligence | **MITRE ATT&CK** | Heatmap of 12 tactics and their techniques, shaded by detection count |
| Intelligence | **Threat Intel** | IOC watchlist (IP, domain, hash, URL) with reputation score, verdict, source, tags, type filter and text search |
| Intelligence | **Assets (EDR)** | Endpoint inventory with risk scores and one-click **Isolate / Restore** host response |
| System | **Integrations** | Connector health, latency, last sync, test and enable/disable |
| Automation | **SOAR Playbooks** | Playbook cards with trigger, steps, run count, success rate and average time. Run on demand or toggle on and off |
| Framework | **NIST CSF 2.0** | Function coverage cards and tool mapping |

**What is new in v0.6**

- **Global Threat Map:** a dot-matrix world map with animated attack arcs heading to the Manila HQ. Pins are clickable and open Entity 360. Filter by severity, and see top origins and attack types. The geo-IP data is simulated. The previous network topology view is now a second tab.
- **Richer dashboard:** a security posture banner, KPI trend sparklines with week-over-week deltas, six quick-stat tiles, a mini attack map, kill chain progress, top attackers, most targeted assets, alerts by source, and a 7-day by hour alert heatmap. Everything is clickable.
- **Integrations page:** health cards for Splunk, DFIR-IRIS, Shuffle, CrowdStrike, Wazuh, VirusTotal, AbuseIPDB and OTX, with test connection and enable/disable.
- **Alerts CSV export** of the currently filtered list.

**Interactive features (v0.5)**

- **Entity 360 drawer:** click any IP, host, domain or hash (in Alerts, Threat Intel, Assets, alert details, or the live feed) to see its risk score, threat intel verdict, asset details and related alerts. From there you can **Block** at the firewall, **Isolate** a host, **Hunt in SIEM** or **Create a case**.
- **Clickable dashboard:** KPI cards open their pages, severity donut slices filter the Alerts page, and analyst and technique rows jump to Cases and MITRE.
- **Alert filters:** severity and unacknowledged chips on the Alerts page. Filters and selected alerts are stored in the URL, so they can be linked.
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
| Backend | Node.js, Express |
| Data (current) | SQLite for cases, notes, tasks, activity and alert links; mock data for the other modules |
| Infra stubs | `docker-compose.yml` for PostgreSQL, Redis, OpenSearch and MinIO (not wired in yet) |

## Getting started

### Prerequisites

- **Node.js 22 or newer** (the backend uses the built-in `node:sqlite` module; check with `node -v`)
- Two terminals: one for the backend, one for the frontend

### 1. Start the backend

```bash
cd backend
npm install
npm run dev
```

You should see `MATEKK CYBERCORE API listening on http://localhost:4000`. To verify, open `http://localhost:4000/api/alerts` in a browser and check that JSON is returned.

### 2. Start the frontend

In a **new terminal**:

```bash
cd frontend
npm install
npm run dev
```

Open **http://localhost:5173**. Vite proxies `/api/*` to the backend (see `frontend/vite.config.js`), so no CORS setup is needed.

> **Windows PowerShell note:** older versions of PowerShell do not support `&&`. Run each command on its own line, as shown above.

### 3. Optional: infrastructure stubs

```bash
docker compose up -d
```

This starts PostgreSQL, Redis, OpenSearch and MinIO with development-only credentials. The app does not use them yet, and the credentials in `docker-compose.yml` must be changed before any real deployment.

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
│   ├── server.js            # Express API + SSE stream
│   └── data/mock.js         # Mock data (alerts, cases, MITRE, IOCs, assets, playbooks, analysts)
├── frontend/
│   ├── public/logo.svg
│   └── src/
│       ├── api/client.js        # fetch wrappers + SSE hook
│       ├── context/             # LiveContext (SSE), ThemeMode, Toast, Entity (Entity 360)
│       ├── theme.js             # Palettes, CSS variables, MUI theme
│       ├── components/          # Layout, Sidebar, Topbar, tables, charts, panels
│       └── pages/               # Dashboard, Alerts, Cases, Search, ThreatMap,
│                                # Mitre, ThreatIntel, Assets, Playbooks, Integrations, NistCsf
├── docker-compose.yml       # PostgreSQL, Redis, OpenSearch, MinIO (stubs)
└── README.md
```

## API reference

All routes are served from `http://localhost:4000` and proxied at `/api` by the Vite dev server.

| Method | Route | Description |
|---|---|---|
| GET | `/api/stats` | Dashboard KPIs |
| GET | `/api/alerts` | All alerts |
| GET | `/api/detection-agent/history` | Read saved attacks, mitigation and approval state, and the complete response event timeline |
| POST | `/api/detection-agent/run` | Scan current alerts, save findings and timeline events to `backend/data/attacker-history.json`, and return the updated history |
| PATCH | `/api/detection-agent/mitigations/:sourceIp` | Save an analyst-managed mitigation checklist status (`not_started`, `in_progress` or `done`) |
| POST | `/api/detection-agent/approvals/:sourceIp` | Request a recorded human review of a proposed IP block |
| PATCH | `/api/detection-agent/approvals/:sourceIp/:approvalId` | Record a second-person approval or decline, with reviewer and note |
| PATCH | `/api/alerts/:id` | Update alert status (broadcasts `alert-update` over SSE) |
| GET | `/api/cases` | All cases |
| GET | `/api/cases/:id` | Case details, notes, activity, tasks and linked alert IDs |
| PATCH | `/api/cases/:id` | Update case fields and record changes in the activity timeline |
| POST | `/api/cases/:id/notes` | Add a case note |
| POST | `/api/cases/:id/attachments` | Upload evidence (`file` multipart field; up to 10 MB; `.txt`, `.log`, `.csv`, `.json`, `.pdf`, `.png`, `.jpg`, `.jpeg`, `.pcap`) |
| GET | `/api/cases/:id/attachments/:attachmentId` | Download case evidence |
| DELETE | `/api/cases/:id/attachments/:attachmentId` | Remove case evidence |
| POST | `/api/cases/:id/tasks` | Add an investigation task |
| PATCH | `/api/cases/:id/tasks/:taskId` | Update a task or mark it complete |
| DELETE | `/api/cases/:id/tasks/:taskId` | Remove a task |
| POST | `/api/cases/:id/alerts/:alertId` | Link an existing alert to a case |
| DELETE | `/api/cases/:id/alerts/:alertId` | Unlink an alert from a case |
| GET | `/api/overview` | Includes open cases by analyst, overdue task count, and daily case resolutions for the last 7 days |
| GET | `/api/volume` | 7-day alert volume |
| GET | `/api/csf` | NIST CSF 2.0 coverage |
| GET | `/api/network` | Network topology nodes and links |
| POST | `/api/search` | SIEM search (stub) |
| GET | `/api/mitre` | ATT&CK tactics, techniques and detection counts |
| GET | `/api/iocs` | Threat intel indicators |
| GET | `/api/assets` | Endpoint inventory |
| POST | `/api/assets/:id/isolate` | Toggle host isolation (broadcasts to the live feed) |
| GET | `/api/playbooks` | SOAR playbooks |
| POST | `/api/playbooks/:id/run` | Run a playbook (simulated, broadcasts to the live feed) |
| GET | `/api/analysts` | Analyst workload and SLA |
| GET | `/api/geo` | Simulated attack origins and the target location |
| GET | `/api/overview` | Dashboard details: posture, trends, quick stats, top attackers and targets, kill chain, heatmap |
| GET | `/api/integrations` | Connector status |
| POST | `/api/integrations/:id/test` | Test a connector (simulated latency) |
| POST | `/api/integrations/:id/toggle` | Enable or disable a connector |
| GET | `/api/entity/:value` | Entity 360: IOC match, asset match, related alerts, risk score, blocked state |
| POST | `/api/block/:value` | Toggle a firewall block for an IP, domain, URL or hash (simulated) |
| POST | `/api/cases` | Create a case (`title`, `severity`) |
| GET | `/api/stream` | SSE stream (`feed` and `alert-update` events) |

Approval names in this prototype are self-reported and are not authenticated accounts. An approval records review only; it does not apply a firewall rule or execute another response action.

## Theming

Colors live in one place: `frontend/src/theme.js`.

- `palettes.dark` and `palettes.light` define the real color values.
- `colors.*` returns CSS variables (for example `var(--accent)`), so components do not re-render when the theme changes.
- Use `tint(color, percent)` for transparent versions of a color. Do not append hex alpha (such as `${color}22`), because it does not work with CSS variables.

To re-skin the app, edit the two palette objects.

## Project status

The frontend is complete against the original spec. The storage layer is still mocked.

| Spec item | Status | Notes |
|---|---|---|
| React | Done | Vite + React 18 |
| Component library | Done | MUI v5 |
| Charts | Done | Recharts (ECharts and Superset embeds not used) |
| Virtualized data tables | Done | TanStack Table + Virtual on Alerts. The Threat Intel and Assets tables are not virtualized |
| WebSockets or SSE | Done | SSE |
| OpenSearch / Elastic | Not started | `/api/search` returns a fixed stub |
| SQLite | In use for case records, notes, tasks, activity and alert links | Other dashboard modules still use mock data |
| PostgreSQL | Not started | Planned replacement for SQLite and mock stores |
| Redis | Not started | A `setInterval` simulates pub/sub |
| S3 / MinIO | Not started | |

## Roadmap

1. **Persistence:** replace `backend/data/mock.js` with PostgreSQL (via `pg`, Prisma or Drizzle). SQLite is a good stepping stone if Docker is not available.
2. **Search:** index alerts and cases in OpenSearch and implement `POST /api/search` against it.
3. **Live feed:** replace the `setInterval` in `server.js` with a Redis `SUBSCRIBE` on a `threat-feed` channel, fed by Splunk or SOAR webhooks.
4. **Authentication:** add sessions or JWT and role-based access before exposing the app on a network.
5. **Attachments and exports:** add `/api/cases/:id/attachments` with signed upload URLs backed by MinIO or S3.
6. **More SOC features:** case timelines and notes, CSV export, notifications, real threat intel enrichment (VirusTotal, AbuseIPDB), and automated tests.

## Troubleshooting

| Problem | Fix |
|---|---|
| `node` is not recognized | Install the Node.js LTS release, then fully close and reopen VS Code |
| `&&` is not a valid separator | Use Windows PowerShell 5.1 syntax: run each command on its own line |
| `running scripts is disabled` | Run `Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned` once |
| `ERR_CONNECTION_REFUSED` on `localhost:5173` | The frontend is not running. Start it with `npm run dev` in `frontend` |
| Pages load but show no data or `OFFLINE` | The backend is not running. Start it in `backend` and restart it after updating |
| `EADDRINUSE` (port in use) | Another copy is still running. Close the old terminal |
| `ENOSPC` during `npm install` | Free disk space on the system drive |

## Credits

The layout and information architecture are original, inspired by the general structure of SIEM and case-management tools such as Splunk Enterprise and DFIR-IRIS, and by the NIST Cybersecurity Framework 2.0 and MITRE ATT&CK. No proprietary branding or assets are used. This project is not affiliated with or endorsed by any of those products or organizations.
