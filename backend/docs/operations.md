# Operations: evidence and service monitoring

## Local startup

1. Copy `.env.example` to the ignored repository-root `.env` and set the
   required Compose credentials. Also copy `backend\.env.example` to
   `backend\.env` for host-run settings. Keep secrets local; do not copy
   production credentials into development or commit either file.
2. Run `docker compose --profile identity up --build -d` from the repository root
   to start the API and local Keycloak together. The Compose
   stack starts the API, PostgreSQL, Redis, and SeaweedFS; the one-shot init service
   creates the private `matekk-evidence` bucket and the migration service applies
   Alembic heads. Keycloak runs under the `identity` profile. The API validates
   the public issuer from `OIDC_ISSUER_URL` while using Docker's internal Keycloak
   service URL for JWKS retrieval.
3. Check the API URL selected by `API_PORT` (8001 on this workstation):
   `http://localhost:8001/health` and `http://localhost:8001/ready`.
   `/health` remains a liveness response and reports dependency states;
   `/ready` returns 503 when PostgreSQL or an enabled Redis worker is not ready.
   OpenSearch is intentionally not part of readiness until its search backend
   is enabled.

Start the React console with `npm run dev` from `frontend`; it is available at
`http://localhost:5173`. Its Vite proxy reads `FASTAPI_TARGET` from the
repository-root `.env` (default `http://127.0.0.1:8000`). In this workstation's
local `.env`, the API target and host port are both set to 8001.

Compose maps PostgreSQL to host port 5433 to avoid colliding with an existing
local PostgreSQL service; the API container connects to the Compose PostgreSQL
service by its internal hostname. For a host-run backend, `DATABASE_URL` in
`backend\.env` targets `127.0.0.1:5433`. The ignored repository-root `.env`
sets `API_PORT=8001` and `FASTAPI_TARGET=http://127.0.0.1:8001` on this
workstation; Compose reads it automatically, and the same target configures
Vite's API proxy. Without these values the API host port defaults to 8000.

The local SeaweedFS S3 API is bound to loopback at port 8333. Compose requires
separate `EVIDENCE_S3_ACCESS_KEY` / `EVIDENCE_S3_SECRET_KEY` and
`EVIDENCE_S3_BOOTSTRAP_ACCESS_KEY` / `EVIDENCE_S3_BOOTSTRAP_SECRET_KEY`
credentials. A one-shot backend service writes the SeaweedFS config into a
private named volume with restrictive file permissions; the API credential is
limited to the evidence bucket, while the bootstrap identity can create it.
S3-compatible production deployments should use a private bucket,
least-privilege credentials, server-side encryption, and lifecycle/backup
policies appropriate to the case-retention policy.

## Evidence API and retention

Evidence writes require an analyst/admin OIDC token, and reads require at least
`viewer`. All of them also need an application case permission:

- `POST /api/cases/{case_id}/evidence-files` — multipart field `file`, optional
  `retention_days` query parameter.
- `GET /api/cases/{case_id}/evidence-files` — metadata only.
- `GET /api/cases/{case_id}/evidence-files/{file_id}/download` — creates a
  short-lived, private S3 presigned URL after authorization, fetches and verifies
  the object, then streams it through the API with attachment, no-store, and
  `nosniff` headers. The S3 URL and object key are never returned to the client.
- `DELETE /api/cases/{case_id}/evidence-files/{file_id}` — soft-deletes and
  schedules purge after `EVIDENCE_DELETE_GRACE_DAYS`; returns 409 during legal
  hold.
- `PATCH /api/cases/{case_id}/evidence-files/{file_id}` — admin-only legal-hold
  and retention metadata changes.
- `POST /api/cases/{case_id}/evidence-access` — admin-only grant body:
  `{"principal_sub":"<OIDC subject>"}`.

In the React console, select a case from **Cases** to use **Uploaded Evidence**:
analysts with case access can upload, list, download, and soft-delete files;
admins can toggle legal hold and grant case access by exact OIDC subject.
The console downloads through the authenticated API and does not receive object
keys or presigned URLs. The **Operations** page shows live API/dependency
readiness and links to the local Grafana dashboard, Prometheus, Loki, Tempo, and
SeaweedFS services.

New cases are owned by their creator's OIDC subject. Existing cases have no
verified subject owner and are accessible to admins until an admin grants a
case membership. Analysts with a grant can access evidence; other analysts
receive 404 to avoid disclosing case existence. Legacy URI-only `case_evidence`
records remain metadata references and are not treated as uploaded file bytes.

Uploads stream from the request's disk-backed upload spool into a temporary file,
enforce `EVIDENCE_MAX_FILE_SIZE`, check both extension and detected signature or
UTF-8 text content, compute SHA-256, then stream to object storage. The client
declared MIME type is ignored. The allow-list is configured with
`EVIDENCE_ALLOWED_EXTENSIONS`. Duplicate content is deliberately not
deduplicated: each upload receives a new opaque object key, keeping ownership,
retention, and legal-hold decisions independent. The hash can be used to find
matching content without exposing object keys.

`EVIDENCE_RETENTION_DAYS` is the default retention duration; an upload may set
its own duration and admins may update it. With Redis enabled, a daily
idempotently scheduled purge task is put on the existing Redis tasks stream and
processed by a maintenance worker. If Redis is disabled, the API's lifespan
worker runs the purge directly once per day. The job marks expired files
deleted, waits through the grace period, then removes object bytes and
metadata. Legal hold blocks soft deletion and purge. Keep the API worker running
for this scheduled job and monitor storage errors.

Example test upload against local SeaweedFS (replace the bearer token and case ID):

```powershell
curl.exe -X POST "http://localhost:8001/api/cases/C-001/evidence-files" `
  -H "Authorization: Bearer <OIDC_TOKEN>" `
  -F "file=@.\sample.txt;type=text/plain"
curl.exe -i "http://localhost:8001/api/cases/C-001/evidence-files" `
  -H "Authorization: Bearer <OIDC_TOKEN>"
```

Verify that SeaweedFS has the object, PostgreSQL has only evidence metadata/hash,
unauthorized analysts receive 404, and the API's internal S3 presigned request
uses `EVIDENCE_SIGNED_URL_TTL` (60–300 seconds). The client receives the verified
file stream, not the signed URL. Never log or persist that URL. Do not enable
public bucket policies.

## Monitoring stack

The deployment maintains Prometheus, Grafana, Loki, and Grafana Alloy as the
default opt-in monitoring profile. OpenTelemetry Collector and Tempo are part of
that profile for local traces; application tracing remains off unless
`OTEL_ENABLED=true`. Sentry is optional and external, enabled only by a `SENTRY_DSN`
and installing `pip install -e ".[observability]"`. OpenSearch is not monitored
for readiness while search remains future work.

Start the stack from the repository root:

```powershell
docker compose -f docker-compose.yml -f docker-compose.monitoring.yml --profile monitoring up --build -d
```

Set a strong `METRICS_TOKEN` in the ignored repository-root `.env`. `/metrics`
fails closed with HTTP 503 and logs a warning while the token is unset. Before
starting monitoring, sync the configured token to the ignored Prometheus token
file without printing the value:

```powershell
$metricsToken = ""
foreach ($line in Get-Content .env) {
    if ($line -match '^METRICS_TOKEN=(.*)$') {
        $metricsToken = $matches[1].Trim('"')
        break
    }
}
if ([string]::IsNullOrWhiteSpace($metricsToken)) {
    throw "Set METRICS_TOKEN in the ignored repository-root .env."
}
Set-Content -Path "backend/monitoring/prometheus/metrics-token.local" `
    -Value $metricsToken -NoNewline -Encoding ascii
```

Prometheus reads the token from that file without storing it in tracked
configuration.
`/metrics` requires that bearer token from every caller; there is no loopback
bypass. Keep the path private at any ingress.
The endpoint exposes only bounded method/route/status labels; it never labels
by case or user. The admin API rate limit is an in-memory, per-process limit and
is not shared across multiple API workers or replicas.

- Grafana: `http://localhost:3000`; set `GRAFANA_ADMIN_PASSWORD` when including
  the optional monitoring Compose file.
- Prometheus: `http://localhost:9090`; alert rules are in
  `backend/monitoring/prometheus/alerts.yml`.
- Loki logs: Grafana Explore, Loki data source. Alloy reads Docker container
  logs through the local Docker socket; the API emits JSON with request/trace
  IDs. Host-run API processes are not collected by this Docker log source.
- Traces: Grafana Tempo. Set `OTEL_ENABLED=true` and
  `OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4317` for the Compose API.
  Leave the toggle off when the collector is unavailable.
- Sentry: optional. `before_send` removes the full request/user payload and
  scrubs sensitive fields; default PII sending is disabled. To use it in the
  Compose API, set `INSTALL_OBSERVABILITY=true` in the repository-root Compose
  `.env`, set `SENTRY_DSN` in `backend\.env`, then rebuild the API image.

### Starting thresholds and response

| Alert | Starting threshold | Initial response |
|---|---:|---|
| API 5xx rate | >5% for 5 minutes | Inspect API JSON logs and recent deploys; check PostgreSQL/Redis before restarting. |
| API p95 latency | >800 ms for 10 minutes | Compare API and DB latency; use traces when enabled; scale only after identifying the bottleneck. |
| Queue backlog | >1,000 for 5 minutes | Check worker heartbeat, Redis health/capacity, and dead-letter growth; preserve queued events. |
| Oldest queue job | >300 seconds for 5 minutes | Verify the worker is consuming; inspect repeated failures before replaying. |
| Background job failures | 5 failures in 10 minutes | Inspect worker errors and the DLQ; pause unsafe retries until the cause is understood. |
| API not ready | readiness gauge 0 for 2 minutes | Check PostgreSQL and the enabled Redis worker; `/ready` reports the status. |
| Evidence storage errors | any increase over 5 minutes | Check SeaweedFS/S3 availability, private bucket existence, credentials, permissions, and free capacity. |

### Ingest outages, dead letters and replay

- With Redis or PostgreSQL down, ingest routes answer HTTP 503 and the sender
  retries. With the queue enabled, a PostgreSQL outage is absorbed by the queue
  until it is full. `/ready` returns 503 and shows `redis_available` and
  `database_available`, also when the event queue is disabled.
- The worker pauses while either service is unreachable, without using up
  attempts. Other temporary errors are retried after 1, 2, 4, 8 and then every
  15 minutes, `REDIS_TRANSIENT_MAX_RETRIES` attempts in total (default 8, about
  an hour), before the batch is dead-lettered. Errors caused by the data itself
  keep the shorter `REDIS_MAX_RETRIES` limit.
- Dead letters are counted in `/ready` (`queue.dead_letter_count`), in the
  `matekk_redis_dead_letter_messages` metric and, per stream, in
  `GET /api/admin/dead-letters`. Each one is a batch of up to 500 events.
- After fixing the cause, an administrator can call
  `POST /api/admin/dead-letters/replay`, optionally with `{"limit": 100}`
  (1 to 1000). It moves the oldest batches back to the queue and is recorded in
  the admin audit log.
- Repeated events are dropped by event ID: the Windows computer, channel, record
  number and time, or the `matekk_event_uid` that Fluent Bit adds to each record.
  Events without either are never merged, so a sender that repeats one after a
  lost reply is counted twice. Collectors need the current `collector/` files.
- Event IDs are kept for 7 days in `processed_event_keys`. The background
  scheduler removes older ones. After that, a repeat of the same event counts
  again.

### Ownership and retention

| Service | Operational owner |
|---|---|
| API and evidence retention worker | `<API on-call owner>` |
| PostgreSQL and evidence metadata backup | `<Database owner>` |
| Redis Streams and background workers | `<Queue owner>` |
| SeaweedFS/S3 object storage and recovery | `<Storage owner>` |
| Prometheus, Grafana, Loki/Alloy, and Tempo | `<Observability owner>` |
| OIDC and Sentry configuration | `<Identity / application owner>` |

Starting retention targets: Loki logs 30 days, Prometheus metrics 15 days, and
Tempo traces 7 days. Sentry retention is controlled by the Sentry project plan.
Set database backups, object-store lifecycle/replication, and audit-log retention
to the organization's legal and incident-response requirements; the application
does not silently shorten evidence retention.

## Verification

Run backend tests from the repository root:

```powershell
.\backend\.venv\Scripts\python.exe -m pytest backend\tests\test_api.py backend\tests\test_evidence.py
```

After `docker compose up -d seaweedfs evidence-bucket-init`, run the optional
adapter integration test against local SeaweedFS:

```powershell
$env:EVIDENCE_S3_TEST_ENDPOINT_URL = "http://localhost:8333"
$env:EVIDENCE_S3_BUCKET = "matekk-evidence"
foreach ($line in Get-Content .env) {
    if ($line -match '^EVIDENCE_S3_ACCESS_KEY=(.*)$') {
        $env:EVIDENCE_S3_ACCESS_KEY = $matches[1].Trim('"')
    }
    if ($line -match '^EVIDENCE_S3_SECRET_KEY=(.*)$') {
        $env:EVIDENCE_S3_SECRET_KEY = $matches[1].Trim('"')
    }
}
if ([string]::IsNullOrWhiteSpace($env:EVIDENCE_S3_ACCESS_KEY) -or
    [string]::IsNullOrWhiteSpace($env:EVIDENCE_S3_SECRET_KEY)) {
    throw "Set the evidence-store credentials in the ignored repository-root .env."
}
.\backend\.venv\Scripts\python.exe -m pytest -p no:cacheprovider backend\tests\test_evidence_s3_integration.py -q
```

Check metrics using the configured token:

```powershell
$metricsToken = ""
foreach ($line in Get-Content .env) {
    if ($line -match '^METRICS_TOKEN=(.*)$') {
        $metricsToken = $matches[1].Trim('"')
        break
    }
}
if ([string]::IsNullOrWhiteSpace($metricsToken)) {
    throw "Set METRICS_TOKEN in the ignored repository-root .env."
}
curl.exe -H "Authorization: Bearer $metricsToken" http://localhost:8001/metrics
Remove-Variable metricsToken
```

Exercise uploads, download redirects, unauthorized-case denial, file-size/type
rejection, retention grace, legal hold, and audit rows in the evidence tests.
When Sentry is enabled, the scrubber tests assert that headers, cookies, bodies,
tokens, and signed URL query values are absent before sending.

## Background scheduler

The scheduler creates the daily event partitions, deletes expired data, and runs
SOAR, SLA, saved-search, report and source-health jobs. Without it, ingestion
stops about three days after the API last started, because no partition exists
for the new day.

1. Count what it would delete or run. This changes nothing:
   `docker compose --profile scheduler run --rm scheduler python -m app.scheduler --preview`
2. Start it: `docker compose --profile scheduler up --build -d scheduler`

Ordinary logs are deleted after `NON_ALERT_EVENT_RETENTION_DAYS` (7). Agents with
an alert in that period keep their logs for `EVENT_RETENTION_DAYS` (30). Each job
takes a PostgreSQL lock, so a second scheduler skips work that is already running.
`matekk_event_partitions_missing` rises above 0, and an alert fires, when future
partitions run short.
