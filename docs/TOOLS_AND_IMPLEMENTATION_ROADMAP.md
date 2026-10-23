# Tools and Implementation Roadmap

This is the consolidated implementation plan for MATEKK CYBERCORE. It combines
the proposed 12-step tool list with the current repository roadmap, notes
completed work, and avoids adding infrastructure before the project needs it.

## Current starting point

- **Step 1 is complete:** the React frontend uses Vite and calls the migrated
  FastAPI API; the Express API has been removed.
- **Step 2 is partially complete:** Supabase PostgreSQL, SQLAlchemy models, and
  Alembic migrations are configured. The initial migration is applied and the
  schema check passed. Detection agents and alerts use PostgreSQL; dashboard,
  case, and other fixture-backed data still uses in-memory state.
- **Step 3 is not started:** event ingestion uses a shared `SIEM_KEY`, but
  analyst sign-in, roles, and action auditing are not implemented. This must
  be addressed before exposing the application to untrusted networks.
- The FastAPI event endpoint accepts batches and runs existing deterministic
  rules synchronously. A Windows Fluent Bit configuration is connected to the
  endpoint and has passed a local delivery test. OCSF 1.9.0 mappings are
  connected for supported process and file activity; Redis buffering is not
  connected.
- `docker-compose.yml` has development infrastructure services, but OpenSearch,
  Redis, and MinIO are not wired into the application.
- Treat mock dashboard indicators, ATT&CK counts, and integrations as examples,
  not live security data.

## How this plan consolidates the proposed steps

The proposed event-collection step becomes **Step 4** here, after analyst
identity and authorization. That sequencing keeps ingestion and dashboard
access from being exposed without user-level access control. The proposed
authentication step is therefore pulled forward to **Step 3**. The remaining
tools and goals are grouped into the matching phases below; optional tools
remain optional until there is a concrete need.

## Recommended implementation phases

### 1. Maintain the migrated API contract

**Status: Complete**

**Tools**

- FastAPI and Uvicorn for the unified API.
- Pydantic for request/response validation.
- FastAPI's generated OpenAPI documentation for the API contract.
- Pytest and HTTPX for API tests.
- The dashboard API has been migrated to FastAPI with response shapes
  preserved. Keep route-contract and SSE tests as the contract evolves.

**Work and exit criteria**

- Keep route-contract tests aligned with the endpoints and response shapes used
  by the frontend.
- Verify reads, mutations, error responses, and SSE updates when the API
  contract changes.
- The Express server has been removed; keep the Vite proxy pointed at FastAPI.

### 2. Add persistent application storage

**Status: Partially complete**

**Tools**

- PostgreSQL as the system of record.
- SQLAlchemy 2 for Python database access and models.
- Alembic for versioned database migrations.
- Docker Compose for local PostgreSQL.
- Pytest with a separate test database or isolated test schema.

**Work and exit criteria**

- The initial Supabase schema and Alembic migration are applied. Detection
  agents and alerts now use SQLAlchemy/PostgreSQL.
- Move dashboard alerts, cases, assets, and other application data off the
  in-memory mock store in an incremental, frontend-compatible way.
- Add users and audit records when analyst authentication and audited actions
  are implemented; persist rules only if rule management becomes an
  application feature.
- Continue adding migrations and indexes with schema changes; don't rely on
  creating tables at application import time.
- Preserve IDs and relationships when replacing mock arrays.
- Test persistence across application restarts and prove migrations work on a
  clean database, including backup/restore expectations.

### 3. Add analyst identity and authorization

**Status: Not started**

**Tools**

- OAuth2/OIDC.
- Keycloak if the project needs a self-hosted identity provider, SSO, or
  multiple applications; otherwise start with a well-maintained application
  authentication library and secure server-side sessions.
- Role-based access control in FastAPI.
- PostgreSQL audit records for security-sensitive actions.

**Work and exit criteria**

- Keep analyst sign-in separate from machine/agent ingestion credentials.
- Define roles before exposing write actions such as closing alerts, changing
  cases, or isolating assets.
- Audit who performed sensitive changes and when.
- Do not store provider secrets or API keys in frontend code.
- Enable authentication and role checks on dashboard and detection read/write
  routes before making the service available to untrusted users. The existing
  `SIEM_KEY` remains a separate machine-ingestion credential.

### 4. Collect and ingest security events

**Status: Complete for the defined local-development scope; production deployment still requires Step 3 access controls and host-specific operating limits**

**Tools**

- One collector to start: Fluent Bit for lightweight log forwarding, or Vector
  for richer transforms and routing.
- OpenTelemetry Collector only for telemetry pipelines that use OpenTelemetry;
  it is not a replacement for every endpoint log collector.
- A documented FastAPI ingestion API for agents and trusted services.
- Redis Streams when buffering, consumer groups, or retryable asynchronous
  processing are needed.
- Kafka only when measured throughput, retention, replay, or multi-consumer
  needs justify its operational cost.

**Work and exit criteria**

- Document the event endpoint, authentication, batch limits, retries, and
  failure responses.
- Validate event batches and record ingestion failures.
- Start with direct-to-FastAPI ingestion; add a queue when the service needs
  buffering or processing must be decoupled from the request.
- Windows Fluent Bit installation and local setup are documented in
  `backend-guide.md`. `collector/fluent-bit.yaml` reads the configured Windows
  Event Log channels and forwards records to `POST /api/events/fluent-bit`;
  a benign event was accepted by the local backend in an end-to-end test.
- The Fluent Bit endpoint accepts up to 5,000 events per HTTP request, then
  processes them in batches of 500. Incoming records pass through a Sysmon normalizer:
  process create and selected file create/time-change/delete events map to
  `process` or `fim`; other Sysmon IDs remain generic logs. Matching alerts are
  stored in PostgreSQL.
- Verification on 2026-10-22: all 19 backend tests passed, the installed
  Fluent Bit binary accepted the current YAML in a native dry run, and the
  Sysmon64 service and Operational channel were active. A local benign Sysmon
  Event ID 11 file-create event was observed. Fluent Bit later reported 85
  `winlog.0` records / 152,466 bytes and an aggregate HTTP 200 (`received: 8`,
  `alerts: 0`), but that response cannot correlate the specific probe event or
  prove backend normalization at that point. A fresh probe under a test
  `Downloads` directory matching the
  checked-in FileCreate rule produced no matching local Event ID 11 or backend
  alert during a 45-second check. That probe did not verify the active host
  rule path.
- Subsequent end-to-end verification: the backend alerts endpoint returned
  alert ID 17, rule 3001 (`Monitored file changed`), for
  `C:\Users\sabri\Downloads\fluentbit-sysmon-probe-e15ef43831844bb99b09f13577d3868d.txt`.
  This confirms one Sysmon Event ID 11 file-create event was collected,
  normalized, and accepted by the backend.
- A controlled API load probe on 2026-10-22 used a temporary SQLite database
  on port 18765: all 6,000 records were accepted (12 batches of 500) in 11.47
  seconds, or 523 records/second. The load script now uses `SIEM_KEY` from the
  current process environment when set, with its secure prompt as fallback.
- Follow-up against the user's running backend on 2026-10-22: 6,000 of 6,000
  records were accepted (12 batches of 500) in 27.83 seconds, or 215.6
  records/second. This is an API ingestion probe, not a Fluent Bit throughput
  or buffering measurement.
- A preliminary probe on port 8000 also received 6,000 accept responses, but
  the isolated server failed to bind because that port was occupied. Its
  database target could not be established, so those responses are not counted
  as isolated verification. A preceding wrong-key attempt returned HTTP 401
  and accepted no records.
- A later collector snapshot showed `proc_records: 2273`, `errors: 0`,
  `retries: 185`, `retries_failed: 0`, `dropped_records: 0`, and
  `retried_records: 5881`. Retry values are cumulative counters. The storage
  snapshot showed 46 total filesystem chunks, all `up` and zero `down`; this
  is not evidence of 46 undelivered chunks. Fluent Bit defines `fs_chunks_up`
  as chunks present in memory and on the filesystem; `fs_chunks_down` counts
  filesystem-only chunks. The five-minute stream reported all input chunks at
  zero after delivery, and output metrics reported no failed retries or drops.
- Follow-up collector checks observed FIM tail delivery (6 records) and a
  restart probe created while Fluent Bit was stopped (1 record delivered;
  backend replied `received: 1`, `alerts: 1`). During an API outage, filesystem
  chunks accumulated and were retried after backend restart. Metrics showed
  38 retries, 198 retried records, zero failed retries and drops; input chunks
  later reached zero and `fs_chunks_down` reached zero. The final global
  storage snapshot still had 12 `fs_chunks_up`, which indicates chunks
  resident in memory and on disk rather than proving they were undelivered.
- FIM and process JSONL inputs have example PowerShell producers in
  `collector/producers/`, with the event contract and limitations documented
  in `backend-guide.md`. Fluent Bit has bounded filesystem buffering and
  unlimited transient retries configured, with a 1 GiB output queue cap.
  A 500-record process JSONL smoke batch was read; output metrics showed 501
  processed records and zero errors, failed retries, or drops. The API load
  probe accepted 6,000 records in 27.83 seconds (215.6 records/second). These
  checks were followed by a five-minute process JSONL stream of 30,000
  additional records. Fluent Bit read and forwarded all 30,000 in 303.2
  seconds (about 99 records/second), with zero output errors, retries, failed
  retries, or drops. All input chunks reached zero and `fs_chunks_down` was
  zero afterward; the global storage snapshot still had 12 `fs_chunks_up`, a
  normal storage-state count that does not by itself indicate undelivered
  events. One event-level Sysmon file-create alert is also verified. This
  establishes a five-minute local throughput sample, not a long-duration or
  production capacity guarantee.
  Queue overflow or lost HTTP responses can still cause event loss or duplicate
  processing.
- Follow-up on 2026-10-23 identified intermittent HTTP 422 responses: the
  backend capped a Fluent Bit request at 500 records, while Fluent Bit can send
  a larger filesystem chunk in one request. The API now accepts up to 5,000
  records and processes them in 500-record slices. Regression tests pass (20),
  and a live 501-record request was accepted. After the change, Fluent Bit
  output advanced to 3,627 processed records and the Sysmon busy chunk count
  reached zero, with zero failed retries or drops. This validates recovery
  from the observed 500-record limit; malformed records can still be rejected.
- Latest live check on 2026-10-23: Fluent Bit reported 6,208 processed output
  records, `errors: 0`, `retries_failed: 0`, and `dropped_records: 0`. The
  Sysmon input showed one chunk `up`, zero `down`, and `busy: 0`, so its pending
  queue was drained at the time of the snapshot. The `retries: 19` and
  `retried_records: 8595` counters are cumulative and reflect earlier retry
  activity, not a currently failing queue. This is a point-in-time local
  development check, not a long-term availability or production guarantee.
- Why this collection path matters: Sysmon records host activity selected by
  its rules; Fluent Bit transports and temporarily buffers those records; the
  authenticated backend validates, normalizes, and evaluates them; and
  PostgreSQL retains matching alerts for review. The live queue and output
  metrics provide evidence that the collector is delivering, while the benign
  file-create probe verifies the end-to-end path. These controls improve
  visibility and outage recovery but do not replace analyst authentication,
  role checks, or production availability planning.

### 5. Normalize and enrich events

**Status: Implemented for current Windows/Sysmon, structured FIM/process JSONL, generic logs, common syslog, firewall, and HTTP access-log formats; vendor-specific integrations remain future work**

**Tools**

- Pydantic schemas for validation and internal types.
- OCSF 1.9.0 is the primary interoperable event format for mapped process and
  file activity. Keep the internal Pydantic event envelope separate from the
  OCSF output adapters.
- Source-specific parsers/adapters for agents, syslog, firewall, and web-server
  events.
- MaxMind GeoLite2 only when IP geolocation is useful and its licensing and
  update process are understood.

**Work and exit criteria**

- The Pydantic normalized envelope carries event time, source type, host, event
  ID, user, source/destination IP, action, parser name/version, and raw input.
  The Fluent Bit route adds the request hostname. Normalized and mapped OCSF
  records are retained in PostgreSQL's `ingested_events` table and can be read
  through the separately protected `/api/events/normalized` endpoint.
- The normalizer maps Sysmon process-create and selected file events, as well
  as structured FIM/process JSONL, RFC 5424/RFC 3164 syslog, common structured
  and Windows W3C firewall events, and Apache/Nginx combined, IIS W3C, or JSON
  access logs, into the existing detection event types. ISO timestamps without a
  timezone are treated as UTC.
- Process activity maps to OCSF Process Activity (`1007`); supported file
  activity maps to File System Activity (`1001`); other log events map to the
  generic Base Event (`0`) and retain their original payload. Local Pydantic
  validation checks classification IDs and key required nested fields.
- Retention is configured with `EVENT_RETENTION_DAYS` (30 by default); a
  background task purges expired event payloads daily and at startup.
- Representative generic-log, File System Activity, and Process Activity
  records passed the official OCSF Toolkit validator against the compiled
  1.9.0 schema on 2026-10-24 (exit code 0). This is a sample-level check, not
  exhaustive validation of every source event or optional field.
- The added syslog, firewall, and web-server parsers currently produce the
  generic OCSF Base Event (`0`); dedicated Network Activity and HTTP Activity
  mappings remain future work. Vendor-specific formats also need dedicated
  adapters. No external enrichment is currently applied; enrichment
  provenance should be added if enrichment is introduced.
- On 2026-10-24, the configured PostgreSQL database reported Alembic head
  `c1a6f9b27d40`. Five synthetic events (process, syslog, firewall, web server,
  and generic log) were ingested through a separate API process, then retrieved
  after stopping and restarting that process. All five records and their raw
  payloads remained available. This verifies short restart persistence, not
  backup restoration, failover, or long-duration outage recovery.
- Remaining before production sign-off: verify backup restoration/failover,
  validate representative samples from each deployment's exact vendor formats,
  and add dedicated OCSF Network Activity/HTTP Activity mappings if required.
- Avoid sending internal or sensitive indicators to external services by
  default.

### 6. Make detections testable and traceable

**Status: Partially complete**

**Tools**

- Start with deterministic rules in the existing FastAPI detection service.
- Pytest fixtures and representative, sanitized event samples.
- Sigma and pySigma when portable log detection rules and backend conversion
  become a requirement.
- MITRE ATT&CK's official data for technique IDs and descriptions.
- YARA only for scanning file contents or malware samples; it does not detect
  general network activity by itself.

**Work and exit criteria**

- Give each rule an ID, description, severity, source requirements, and tests
  for both matches and non-matches.
- Map rules to ATT&CK techniques and show rule-backed coverage, not fabricated
  counts.
- Test event volume/correlation thresholds against representative data and
  document expected false positives.
- Keep response actions separate from detection logic.
- Existing deterministic patterns include SSH authentication failures and
  brute-force correlation, suspicious sudo activity, monitored-file changes,
  and selected suspicious process command lines. They are not comprehensive
  attack coverage; add representative tests and accurate ATT&CK mappings.

### 7. Add search and investigation

**Status: Not started**

**Tools**

- PostgreSQL for application records and modest initial searches.
- OpenSearch and OpenSearch Dashboards when event volume or search features
  require a dedicated index.
- Docker Compose for local OpenSearch development.

**Work and exit criteria**

- Implement time-bounded search, filters, pagination, and safe query validation.
- Define which records are authoritative in PostgreSQL and which event
  documents are indexed in OpenSearch.
- Plan index mappings, retention, and reindexing before relying on search in
  investigations.
- Keep OpenSearch optional until measured query volume or latency justifies
  operating it.

### 8. Manage alerts and cases

**Status: Partially complete**

**Tools**

- FastAPI and PostgreSQL for a focused in-app workflow.
- DFIR-IRIS as an alternative/integration if mature incident and case
  management is preferable to building it all in-house.

**Work and exit criteria**

- A basic dashboard case workflow exists, but it uses in-memory mock data.
  Detection alerts are stored separately in PostgreSQL and are not yet
  integrated into the dashboard case workflow.
- Link alerts to cases and store status history, ownership, notes, and evidence
  references.
- Add audit history and authorization to analyst actions.
- Choose either an internal case system or an external system of record; avoid
  silently maintaining conflicting copies.

### 9. Integrate response and threat intelligence

**Status: Not started; dashboard integrations are simulated**

**Tools**

- Shuffle for orchestrating response workflows, if automation is needed.
- Celery with Redis for Python background jobs and retries; avoid adding it if
  synchronous work is sufficient.
- Provider/vendor APIs for approved EDR, firewall, SIEM, and threat-intel
  integrations.
- OTX, URLhaus, AbuseIPDB, GreyNoise, or VirusTotal as optional enrichment
  sources; select based on coverage, terms, privacy, and API limits.
- MISP or OpenCTI later if the team needs a broader threat-intelligence
  management and sharing platform.

**Work and exit criteria**

- Keep provider credentials on the server in environment-specific secret
  storage.
- Record source, confidence, lookup time, expiration, and evidence for each
  enriched indicator.
- Avoid submitting internal/private indicators externally without approval.
- Require authorization, confirmation where appropriate, audit logging, and
  clear error handling for containment actions.

### 10. Store evidence and attachments

**Status: Not started**

**Tools**

- MinIO for a self-hosted S3-compatible development/test service, or managed S3
  in an appropriate production environment.
- PostgreSQL for file metadata, ownership, hashes, and case relationships.

**Work and exit criteria**

- Store files outside relational database rows and keep metadata and access
  control in the application.
- Set upload size/type limits and retention rules.
- Use private buckets and short-lived signed URLs; audit evidence access.

### 11. Monitor and operate the services

**Status: Not started**

**Tools**

- Prometheus and Grafana for metrics and dashboards.
- OpenTelemetry for traces when diagnosing cross-service latency.
- Loki for centralized application logs.
- Sentry for application error reporting, configured to avoid leaking secrets
  or sensitive event contents.
- Health/readiness checks for FastAPI, PostgreSQL, Redis, and OpenSearch.

**Work and exit criteria**

- Track API errors/latency, ingest rate and delay, queue backlog, search
  latency, and background-job failures.
- Define retention, alert thresholds, and an operational owner for each service.
- Add only the observability components that the deployment can maintain.

### 12. Build and deploy safely

**Status: Development setup exists; production pipeline is not complete**

**Tools**

- Docker Compose for repeatable local development and integration tests.
- GitHub Actions for linting, tests, builds, migrations checks, and deployment
  workflows.
- Trivy for container image and dependency vulnerability scanning.
- A secrets manager such as Vault or the deployment platform's managed secret
  store for production credentials.
- Nginx or Traefik as a reverse proxy when deploying; use it for TLS,
  routing, and request limits, not as a substitute for application
  authorization.

**Work and exit criteria**

- Separate local, test, and production configuration and secrets.
- Run tests and security scans before deployment.
- Back up PostgreSQL and object storage and test restoration.
- Document how to roll back application releases and database migrations.

## Keep the initial stack small

Recommended next priorities:

1. Complete Step 2 by moving dashboard/case data to PostgreSQL and validating
   restart persistence.
2. Complete Step 3 analyst authentication, role authorization, and audit
   logging before any network-accessible deployment.
3. Harden Step 4 ingestion, document its contract, and add a collector only
   when there is a real event source to connect.
4. Normalize event data and expand tested detections with accurate ATT&CK
   mappings.
5. Add OpenSearch, Redis Streams, Kafka, Keycloak, MinIO, Celery, and the
   observability stack only when a concrete feature or measured operational
   need justifies them.

Docker Compose is already present, but its sample credentials and disabled
OpenSearch security are for local development only and must not be exposed as
production configuration.

## Definition of a completed milestone

For each phase, require:

- A documented API/data contract and configuration.
- Tests for normal, invalid, and unauthorized behavior as applicable.
- A frontend or integration check against the real service, not mock fixtures.
- A migration/rollback or recovery plan when persistent state is involved.
- Updated setup documentation and no secrets committed to the repository.
