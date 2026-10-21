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
  endpoint and has passed a local delivery test. A normalized ECS/OCSF schema
  and Redis buffer are not connected.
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

**Status: Windows collection, Sysmon normalization, and bounded buffering are implemented; live file-event and recovery verification remain**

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
- The Fluent Bit endpoint validates batches of up to 500 events and runs rules
  synchronously. Incoming Fluent Bit records pass through a Sysmon normalizer:
  process create and selected file create/time-change/delete events map to
  `process` or `fim`; other Sysmon IDs remain generic logs. Matching alerts are
  stored in PostgreSQL.
- Verification on 2026-10-22: all 19 backend tests passed, the installed
  Fluent Bit binary accepted the current YAML in a native dry run, Sysmon was
  running and recent Event ID 1 events were observed, and the backend route
  responded locally. The last checked 10-minute Sysmon window had no file
  event IDs 2, 11, 23, or 26, so live file-event normalization and alerting
  have not been demonstrated on the host.
- FIM and process JSONL inputs have example PowerShell producers in
  `collector/producers/`, with the event contract and limitations documented
  in `backend-guide.md`. Fluent Bit has bounded filesystem buffering and
  unlimited transient retries configured, with a 1 GiB output queue cap.
  Load, sustained delivery, and outage/restart recovery exercises still need
  to be run and measured on the target Windows host before treating this as
  production ingestion. Queue overflow or lost HTTP responses can still cause
  event loss or duplicate processing.

### 5. Normalize and enrich events

**Status: Not started beyond basic Pydantic validation**

**Tools**

- Pydantic schemas for validation and internal types.
- Choose one primary security event format: OCSF for a security-focused
  normalized model, or ECS if aligning with Elastic tooling.
- Source-specific parsers/adapters for agents, syslog, firewall, and web-server
  events.
- MaxMind GeoLite2 only when IP geolocation is useful and its licensing and
  update process are understood.

**Work and exit criteria**

- Define common fields such as event time, source, host, user, source/destination
  address, action, and raw event.
- Preserve the original event for investigation while storing normalized
  fields.
- Track parser/version and enrichment provenance so analysts can interpret
  results.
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
