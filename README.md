# MATEKK CYBERCORE — React build (v0.4.0)

Rebuild ng SOC tool gamit ang stack na nasa spec niyo:

- **Frontend:** React (Vite) + MUI
- **Charts:** Recharts (severity donut, volume bar chart, threat gauge)
- **Tables:** TanStack Table — Alerts table gumagamit ng TanStack Virtual para sa virtualization
- **Live data:** Server-Sent Events (SSE) mula sa backend papunta sa Live Feed widget at real-time alert status updates
- **Backend:** Node + Express API (`/api/...`) — in-memory mock data muna, pero structured na parang totoong query papunta sa PostgreSQL/OpenSearch
- **Infra stubs:** `docker-compose.yml` na may Postgres, Redis, OpenSearch, MinIO — hindi required para tumakbo ang app, pero nandiyan na para pag-ugnayin mo

## Bakit "mock data muna, pero totoong architecture"

Hindi ko puwedeng i-provision ang totoong PostgreSQL/OpenSearch/Redis/S3 servers mo dito (yun ay infrastructure na sa sarili mong machine o cloud account dapat tumakbo). Sa halip, ginawa ko ang **tamang seams**:

- Lahat ng data access sa backend (`backend/server.js`, `backend/data/mock.js`) ay nakasulat na parang query function — may comments doon kung saan papalitan ng totoong `pg`/OpenSearch client calls.
- May tunay na **SSE endpoint** (`/api/stream`) na nagpapadala ng live events — kapag pinalitan mo ng Redis pub/sub ang `setInterval` sa `server.js`, hindi na kailangang galawin ang frontend.
- May tunay na REST API layer (`frontend/src/api/client.js`) — hindi direkta sa mock arrays kumukuha ang React app, kundi sa `fetch()` calls.

## Paano patakbuhin

Kailangan mong may **Node.js 18+** installed. Dalawang terminal ang kailangan mo (backend at frontend).

### 1. Backend

```
cd backend
npm install
npm run dev
```

Tatakbo sa `http://localhost:4000`. I-check mo: buksan ang `http://localhost:4000/api/alerts` sa browser, dapat may JSON na lumabas.

### 2. Frontend

Sa **bagong terminal**:

```
cd frontend
npm install
npm run dev
```

Tatakbo sa `http://localhost:5173`. Automatic na pinoproxy ng Vite ang `/api/*` papunta sa backend (tingnan ang `frontend/vite.config.js`), kaya hindi mo na kailangang i-configure ang CORS URLs manually.

### 3. (Opsyonal) Infra stubs

Kung gusto mong subukan ang totoong Postgres/Redis/OpenSearch/MinIO (hindi pa connected sa app, stubs lang muna):

```
docker compose up -d
```

## Mga feature

- **Dashboard** — stat cards, 7-day volume bar chart (Recharts), severity donut, animated threat gauge, live operations feed (SSE), recent alerts + open cases
- **Threat Map** — animated SVG network topology (hostile traffic pulsing papunta sa gateway), live threat feed, defense-stack coverage cards
- **Alerts** — virtualized, sortable TanStack table; i-click ang row para sa detail drawer na may Acknowledge / Close / Escalate actions — totoong tumatawag sa `PATCH /api/alerts/:id` at nag-a-update sa ibang connected clients via SSE
- **Cases** — sortable table + detail drawer
- **Search** — SPL-style query box na tumatawag sa `POST /api/search` (stub ngayon, dito mo ilalagay ang totoong OpenSearch query)
- **NIST CSF 2.0** — function coverage cards + tool mapping table, laman mula sa `/api/csf`
- **Command Palette** — `Ctrl+K` kahit saang page, instant navigation

## Susunod na hakbang papunta sa production

1. Palitan ang `backend/data/mock.js` arrays ng totoong database calls (Prisma/Drizzle/`pg` papunta sa Postgres).
2. I-sync ang alerts/cases index papunta sa OpenSearch para sa `/api/search`.
3. Palitan ang `setInterval` sa `server.js` ng totoong Redis `SUBSCRIBE` sa isang `threat-feed` channel — doon ipapasok ng Splunk/SOAR webhook ang events.
4. Dagdagan ng authentication (session o JWT) bago i-deploy sa publicly reachable na server.
5. Gamitin ang MinIO/S3 para sa case attachments o exported reports — maglagay ng `/api/cases/:id/attachments` endpoint na nagbibigay ng signed upload URL.

## Pinagbasehan

Layout, information architecture, at color palette ay sarili naming disenyo, hango lang sa structure ng Splunk Enterprise at DFIR-IRIS (sidebar nav, stat cards, alert/case tables) at sa NIST Cybersecurity Framework 2.0 — walang kinopyang proprietary branding o assets.

## v0.4 upgrade
- Dark/Light theme toggle (top bar, remembered in localStorage) + new "Neon Ops" cyan palette
- New pages: MITRE ATT&CK heatmap, Threat Intel (IOC watchlist), Assets (EDR + isolate host), SOAR Playbooks (run/toggle)
- Dashboard: Analyst Workload & SLA, Top ATT&CK Techniques, live UTC clock
- New API routes: /api/mitre, /api/iocs, /api/assets, /api/playbooks, /api/analysts
- Restart the backend after updating (new routes).
