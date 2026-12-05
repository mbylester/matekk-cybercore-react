# FastAPI backend

FastAPI is the single API server for both the dashboard and detection-agent
endpoints. Dashboard, case, agent, alert, and event data are PostgreSQL-backed
through SQLAlchemy; the initial schema and subsequent migrations are managed
with Alembic.

Run locally from the repository root:

```powershell
python -m pip install -r backend\requirements.txt
$env:SIEM_KEY = "change-this-to-a-private-value"
python -m uvicorn app.main:app --app-dir backend --reload --port 8000
```

The frontend development proxy forwards `/api/*` to port 8000. Interactive API
documentation is available at `http://localhost:8000/docs`.

`POST /api/events` requires the `X-API-Key` header. This is the machine-ingestion
credential only. Analyst access uses Keycloak OIDC/PKCE with `analyst` and
`admin` authorization; security-sensitive mutations require the appropriate
role and are audited. Keep machine and analyst credentials separate, and do
not expose the development configuration to untrusted networks. For database
setup, identity configuration, API examples, and current limitations, see the
[Backend Guide](../backend-guide.md) and the
[consolidated implementation roadmap](../docs/TOOLS_AND_IMPLEMENTATION_ROADMAP.md).
