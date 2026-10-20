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

## Useful endpoints

| Method | Endpoint | Purpose | Authentication |
| --- | --- | --- | --- |
| `GET` | `/health` | API health | None |
| `GET` | `/api/health` | API health alias | None |
| `POST` | `/api/events` | Submit an agent event batch | `X-API-Key` |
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
