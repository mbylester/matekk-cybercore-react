# FastAPI backend

FastAPI is the single API server for both the dashboard and the detection
agent endpoints. Dashboard routes currently preserve the prior Express
response shapes using in-memory mock data; detection alerts and agent records
are stored in SQLite.

Run locally from the repository root:

```powershell
python -m pip install -r backend\requirements-dev.txt
$env:SIEM_KEY = "change-this-to-a-private-value"
python -m uvicorn app.main:app --app-dir backend --reload --port 8000
```

The frontend development proxy forwards `/api/*` to port 8000. Interactive API
documentation is available at `http://localhost:8000/docs`.

`POST /api/events` requires the `X-API-Key` header. Dashboard routes and
detection-agent read routes are not yet protected by analyst authentication;
do not expose this prototype to untrusted networks.
