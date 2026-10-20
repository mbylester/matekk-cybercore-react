# FastAPI backend

FastAPI is the single API server for both the dashboard and detection-agent
endpoints. Dashboard routes preserve the prior Express response shapes using
in-memory mock data; detection alerts and agent records are stored in
PostgreSQL through SQLAlchemy. The initial schema is managed with Alembic.

Run locally from the repository root:

```powershell
python -m pip install -r backend\requirements.txt
$env:SIEM_KEY = "change-this-to-a-private-value"
python -m uvicorn app.main:app --app-dir backend --reload --port 8000
```

The frontend development proxy forwards `/api/*` to port 8000. Interactive API
documentation is available at `http://localhost:8000/docs`.

`POST /api/events` requires the `X-API-Key` header. This machine-ingestion
credential is separate from analyst authentication; analyst login and
role-based authorization are not implemented. Dashboard and detection read
routes are not protected by analyst authentication, so do not expose this
prototype to untrusted networks. For database setup, migrations, API examples,
and current limitations, see the [Backend Guide](../backend-guide.md) and the
[consolidated implementation roadmap](../docs/TOOLS_AND_IMPLEMENTATION_ROADMAP.md).
