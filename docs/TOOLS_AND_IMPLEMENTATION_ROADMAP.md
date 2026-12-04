# Tools and Implementation Roadmap

This document records implementation history and technology-specific planning
for MATEKK CYBERCORE. For the current approval-gated product sequence, use the
[Unified Security Platform Roadmap](./UNIFIED_SECURITY_PLATFORM_ROADMAP.md).
Detection evidence and open gaps are tracked in the
[Detection Capability Gap Register](./detection/DETECTION_GAP_REGISTER.md).
Avoid treating earlier recommendations in this historical plan as the current
execution order.

> **Correction (2026-11-27):** Statements below about Windows-only collection,
> absent Linux telemetry, unauthenticated analyst access, MinIO, and Redis
> without persistence are historical. The current stack uses Keycloak
> OIDC/PKCE with analyst/admin authorization, SeaweedFS for S3-compatible
> storage, persistent Redis data with append-only mode, and separate Windows
> and Linux Fluent Bit profiles. Current profiles share
> `collector/fluent-bit-windows-filters.yaml` and
> `collector/fluent-bit-delivery.yaml`; Linux collection is configured in
> `collector/fluent-bit-linux.yaml`. Scan rules `5211` and `5212` are under
> `backend/app/rules/sigma/discovery/`. Collector environment precedence is
> `collector/.env`, then `backend/.env`, with existing process variables
> winning. Suricata EVE JSON is ignored runtime data; Windows and the optional
> Docker sensor tail `*eve.json`, including `collector/data/eve.json`. Use the
> [current detection gap register](detection/DETECTION_GAP_REGISTER.md),
> [telemetry profiles](TELEMETRY_PROFILES.md), and
> [backend guide](../backend-guide.md) for current behavior.

## Current starting point

- **Step 1 is complete:** the React frontend uses Vite and calls the migrated
  FastAPI API; the Express API has been removed.
- **Step 2 is complete for application-managed state:** PostgreSQL,
  SQLAlchemy models, and Alembic migrations persist agents, alerts, cases,
  ingested events, and the dashboard application-state document. Dashboard
  actions and initial demo/reference content survive backend restarts. Static
  metrics and threat-intelligence/map/reference content still originate from
  bundled demo data; they are persisted as initial state, not live integrations.
- **Step 3 is complete for local authentication and authorization:** Keycloak
  OIDC/PKCE provides analyst/admin sign-in and role checks, while machine event
  ingestion uses the shared API key. Production secret management, transport,
  and identity-provider hardening remain deployment responsibilities.
- The FastAPI event endpoint accepts batches and runs existing deterministic
  rules synchronously when queueing is disabled. When
  `REDIS_EVENT_QUEUE_ENABLED=true`, it accepts batches into Redis Streams for
  the background worker. Windows Fluent Bit has passed local delivery and
  buffering checks. OCSF 1.9.0 mappings cover process, file, firewall, and HTTP
  access activity; generic syslog remains a Base Event until its message is
  identified as a more specific event class.
- PostgreSQL, Redis, and SeaweedFS/S3 evidence storage are wired into the
  application. OpenSearch remains optional and is not queried; Compose
  PostgreSQL/Redis services are development instances.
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

**Status: Complete for current prototype data and operational state; backup/recovery validation remains**

**Tools**

- PostgreSQL as the system of record.
- SQLAlchemy 2 for Python database access and models.
- Alembic for versioned database migrations.
- Docker Compose for local PostgreSQL.
- Pytest with a separate test database or isolated test schema.

**Work and exit criteria**

- Detection agents, alerts, cases, case notes, retained normalized/OCSF
  events, and the dashboard application-state document use
  SQLAlchemy/PostgreSQL. The state document preserves the existing frontend
  response shapes while persisting asset status, integration toggles, playbook
  toggles/run counters, blocklist changes, and the initial bundled demo data.
- API routes no longer use the in-memory mock store as the source of dashboard
  state. The in-memory feed loop only supplies demo SSE feed lines.
- Static metrics and reference/demo content are seeded from
  `backend/app/data/mock_data.json` the first time the dashboard state is read.
  They survive restarts, but are not generated by live telemetry or connected
  threat-intelligence integrations.
- Add users and audit records when analyst authentication and audited actions
  are implemented; persist rules only if rule management becomes an
  application feature.
- Continue adding migrations and indexes with schema changes; don't rely on
  creating tables at application import time.
- Preserve IDs and relationships when replacing mock arrays.
- Persistence across a backend restart has been checked for the configured
  PostgreSQL event store. Run the new migration on each target database before
  deployment. Clean-database migration and backup/restore/failover validation
  are still required for production sign-off.

### 3. Add analyst identity and authorization

**Status: Initial local OIDC sign-in and analyst/admin API role checks implemented; audit and production hardening remain**

**Tools**

- OAuth2/OIDC.
- Keycloak is available as an optional localhost-only Compose service with a
  development realm/client; see `docs/KEYCLOAK_LOCAL_SETUP.md`. It is not yet
  connected to the React app or FastAPI.
- Role-based access control in FastAPI.
- PostgreSQL audit records for security-sensitive actions.

**Work and exit criteria**

- Keep analyst sign-in separate from machine/agent ingestion credentials.
- Define roles before exposing write actions such as closing alerts, changing
  cases, or isolating assets.
- Audit who performed sensitive changes and when; identity-attributed audit
  history is still outstanding.
- Do not store provider secrets or API keys in frontend code.
- Enable authentication and role checks on dashboard and detection read/write
  routes before making the service available to untrusted users. The existing
  `SIEM_KEY` remains a separate machine-ingestion credential.
- Never treat the local Keycloak service or its development settings as
  production-ready identity infrastructure.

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
  buffering or processing must be decoupled from the request. **Update:** the
  optional Redis Streams path is implemented and selected with
  `REDIS_EVENT_QUEUE_ENABLED`.
- With the Redis queue enabled, the API publishes event batches to the events
  stream and a consumer-group worker normalizes, detects, and persists them.
  Failures are retried and exhausted messages are moved to a dead-letter
  stream. A successful ingestion response confirms queue acceptance, not
  PostgreSQL persistence; check `/ready` and retained records for completion.
- The backend tests use pinned `fakeredis` and do not require a live Redis
  service. On 2026-10-28, the full backend test suite passed (51 tests). This
  validates the application queue behavior with a test Redis implementation;
  it does not replace a live Redis outage/recovery, data durability, or
  production load test. The local Compose Redis has no authentication or data
  volume and is for development only.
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
  activity maps to File System Activity (`1001`); firewall events map to
  Network Activity (`4001`); and web-server access records map to HTTP Activity
  (`4002`). Generic logs and syslog without a more specific semantic parser map
  to Base Event (`0`) and retain their original payload. Local Pydantic
  validation checks classification IDs and key required nested fields.
- Retention is configured with `EVENT_RETENTION_DAYS` (30 by default); a
  background task purges expired event payloads daily and at startup.
- Representative generic-log, File System Activity, and Process Activity
  records passed the official OCSF Toolkit validator against the compiled
  1.9.0 schema on 2026-10-24 (exit code 0). This is a sample-level check, not
  exhaustive validation of every source event or optional field.
- OCSF output for the added sources is intentionally differentiated: syslog
  maps to Base Event because the transport alone does not reveal event meaning;
  firewall maps to Network Activity (`4001`); web-server access maps to HTTP
  Activity (`4002`). The mappings are representative, not exhaustive vendor
  parsers. The official Toolkit validation recorded above covered the generic,
  file, and process samples; separate firewall and HTTP samples still need full
  Toolkit validation. No external enrichment is currently applied; enrichment
  provenance should be added if enrichment is introduced.
- On 2026-10-24, the configured PostgreSQL database reported Alembic head
  `c1a6f9b27d40`. Five synthetic events (process, syslog, firewall, web server,
  and generic log) were ingested through a separate API process, then retrieved
  after stopping and restarting that process. All five records and their raw
  payloads remained available. This verifies short restart persistence, not
  backup restoration, failover, or long-duration outage recovery.
- Remaining before production sign-off: verify backup restoration/failover,
  validate representative samples from each deployment's exact vendor formats,
  run the official OCSF Toolkit against firewall and HTTP samples, and test
  queue recovery against a live Redis service after a PostgreSQL outage.
- Avoid sending internal or sensitive indicators to external services by
  default.

### Step 1 and Step 2 implementation notes (2026-10-27)

- Step 1's frontend-facing FastAPI routes and response shapes remain in place;
  at that date, search remained a stub for the later search/investigation
  phase. Step 7 below now records the PostgreSQL-backed implementation.
  The frontend search client reports non-success HTTP responses instead of
  silently trying to parse them as successful results.
- Step 2 now stores mutable dashboard state in PostgreSQL's
  `application_state` JSON document. This keeps the current API shapes and
  persists dashboard operations across process restarts. Its first read seeds
  the document from the checked-in demo data. Detection alerts, cases, and
  event records continue to use their relational tables.
- This persistence does not make simulated integrations, playbook execution,
  endpoint isolation, threat maps, or dashboard demo metrics real external
  operations or live telemetry. Those need real service connectors/data feeds.
- PostgreSQL backups and restore/failover drills have not been completed.
- Database state design checks completed on 2026-10-27: a temporary blocklist
  entry survived a backend restart, and two concurrent temporary entries both
  remained present; both probes were removed afterward. This validates the
  current low-volume JSON-document persistence path, not its performance at
  realistic scale or whether relational tables would be better.
- Deferred database-design comparison (do not run against the live project):
  use a disposable PostgreSQL database with representative projected volumes
  for assets, integrations, playbooks, and blocklist entries; compare the
  current JSON document with a relational prototype for response latency,
  concurrent independent updates, per-record filtering/aggregation, constraint
  enforcement, and index behavior. Record dataset sizes and p50/p95 latency,
  check results for lost updates, and remove the disposable database after the
  comparison. Decide on normalization only if these measurements or required
  relational constraints justify it.

### 6. Make detections testable and traceable
**Status: Implemented for the current curated rules; broader production validation remains**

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
- Rule-backed ATT&CK mappings live with loaded rule metadata. The
  `/api/detection/coverage` endpoint derives mapped rule IDs from those rules
  and reports named tests plus collector-profile event coverage; unmapped
  patterns are not counted, and coverage does not claim observed attacks.
- Positive and nearby negative pytest samples cover the current deterministic
  Linux and curated Windows rules. Correlation thresholds and expiry boundaries
  are tested. Expected benign matches and tuning guidance are documented in
  [`backend/app/rules/SIGMA_SUBSET.md`](../backend/app/rules/SIGMA_SUBSET.md).
- The authenticated `/api/detection/coverage/{technique_id}/test` action runs
  repository-owned synthetic positive and benign fixtures against mapped
  Sigma matchers and shows per-rule results. It does not send telemetry, create
  alerts, or validate collector delivery.
- The MITRE page displays backend rule/test/telemetry coverage rather than
  bundled example technique counts. Controlled matcher results remain separate
  from collector health and real alert validation; none of these alone implies
  measured detection effectiveness. Its "What's next" panel prioritizes missing
  tests, compatible telemetry, end-to-end alert validation, and unruled gaps.
- Keep response actions separate from detection logic.
- Existing deterministic patterns include SSH authentication failures and
  brute-force correlation, suspicious sudo activity, monitored-file changes,
  and selected suspicious process command lines. They are not comprehensive
  attack coverage. Only patterns with a defensible ATT&CK relationship are
  mapped; broad sudo and file-change signals intentionally remain unmapped.
- Remaining: validate rule quality against independently labeled deployment
  data, measure precision/recall and real-world false-positive rates, and add
  a Linux collector profile before claiming Linux telemetry coverage.

### 7. Add search and investigation

**Status: Implemented for initial PostgreSQL-backed investigation; OpenSearch remains optional**

**Tools**

- PostgreSQL for application records and modest initial searches.
- OpenSearch and OpenSearch Dashboards when event volume or search features
  require a dedicated index.
- Docker Compose for local OpenSearch development.

**Work and exit criteria**

- `POST /api/search` searches retained normalized events and detection alerts
  in PostgreSQL. PostgreSQL is authoritative; this endpoint does not read or
  write an OpenSearch index.
- Searches default to the previous 24 hours and require a positive time range
  no longer than 90 days. Literal case-insensitive text, hostname, agent,
  source type, event ID, and record-type filters are supported, with bounded
  offset pagination. Query text is not an SPL, SQL, or OpenSearch query.
- Normalized events use the configured `EVENT_RETENTION_DAYS` cleanup. Alert
  retention is not currently automated, so operators must account for that
  separately when planning storage and retention.
- Before enabling OpenSearch for investigations, define an event/alert mapping
  (`@timestamp`, record type and PostgreSQL ID, agent, hostname, source type,
  event ID, normalized event/OCSF data, and alert details), align index
  retention with PostgreSQL retention, and provide an idempotent reindex path
  from PostgreSQL. PostgreSQL remains the source of truth; OpenSearch is not
  currently required by the application.
- Keep OpenSearch optional until measured query volume or latency justifies
  operating it. The initial PostgreSQL search has not been validated as a
  high-volume or production-scale investigation store.

### 8. Manage alerts and cases

**Status: Partially complete; cases, alert links, evidence references, status history, and identity-attributed audit events persist**

**Tools**

- FastAPI and PostgreSQL for a focused in-app workflow.
- DFIR-IRIS as an alternative/integration if mature incident and case
  management is preferable to building it all in-house.

**Work and exit criteria**

- The internal FastAPI/PostgreSQL workflow stores cases, notes, and evidence
  URL references. Alerts can be linked to one case and are shown in case
  details.
- Case and alert status transitions are recorded as history. Case creation,
  owner changes, notes, alert links, and evidence additions are recorded in the
  audit log with the authenticated Keycloak subject and username.
- Fine-grained authorization beyond the shared `analyst`/`admin` role check
  remains outstanding. Existing records are not backfilled with historical
  status transitions or actors.
- Choose either an internal case system or an external system of record; avoid
  silently maintaining conflicting copies.
- The internal case system remains the selected source of truth for this
  prototype. Keycloak protects analyst APIs with `analyst`/`admin` roles;
  per-case authorization, retention policy, and immutable external audit
  shipping remain future hardening work.

### 9. Integrate response and threat intelligence

**Status: Partially implemented; explicit AbuseIPDB lookups and confirmed Shuffle webhook actions are available when configured**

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

- AbuseIPDB credentials are server-side. An analyst must explicitly request
  enrichment; only globally routable IP addresses are accepted, and
  internal/private indicators are never sent. Successful results retain source,
  confidence, lookup time, expiration, provider evidence, and requesting
  identity in PostgreSQL.
- Shuffle accepts confirmed IP-block and managed-agent host-isolation requests
  only when its HTTPS production webhook is configured. Each request requires analyst
  authorization, a reason, typed `EXECUTE` confirmation, an enrolled/observed
  target, and identity-attributed audit records. A successful webhook response
  means accepted for processing, not that containment completed; analysts must
  verify the Shuffle execution and resulting control state.
- The previous local block/isolation toggles now return HTTP 410 rather than
  claiming simulated state as a real containment result.
- Shuffle actions, AbuseIPDB response/error handling, privacy gates, and
  persistence need continued integration testing with approved provider
  credentials and a non-production workflow. Other providers and direct EDR or
  firewall connectors are not configured.
- Keep provider credentials on the server in environment-specific secret
  storage. Do not send internal/private indicators externally.

### 10. Store evidence and attachments

**Status: Implemented for initial SeaweedFS/S3-backed evidence storage**

**Tools**

- SeaweedFS as the local S3-compatible development/test adapter, or managed S3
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
- `/health` reports API liveness and PostgreSQL/Redis worker status; `/ready`
  reports dependency readiness and returns HTTP 503 when PostgreSQL or an
  enabled Redis queue is not ready. OpenSearch health checks remain future work.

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

Current execution order is maintained in the
[Unified Security Platform Roadmap](./UNIFIED_SECURITY_PLATFORM_ROADMAP.md).
This document contains historical status notes that may predate later
implementation; verify current code and tests before using an individual
status statement as deployment evidence.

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
