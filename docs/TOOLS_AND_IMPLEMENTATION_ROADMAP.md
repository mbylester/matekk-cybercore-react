# Tools and Implementation Roadmap

This note turns the proposed SOC-platform stack into an incremental plan for
MATEKK CYBERCORE. The goal is to replace mock data and split backend services
without introducing every infrastructure dependency at once.

## Current starting point

- The React frontend uses Vite and calls an Express API for most dashboard
  screens.
- The Express API currently uses in-memory mock data; its state resets on
  restart.
- A separate FastAPI service and Detection Agents view provide an initial path
  for event ingestion and rule-based detections.
- `docker-compose.yml` contains PostgreSQL, Redis, OpenSearch, and MinIO
  development services, but the application does not yet use them.
- Treat mock dashboard indicators, ATT&CK counts, and integrations as examples,
  not live security data.

## Recommended implementation phases

### 1. Define and migrate the API contract

**Tools**

- FastAPI and Uvicorn for the target API.
- Pydantic for request/response validation.
- FastAPI's generated OpenAPI documentation for the API contract.
- Pytest and HTTPX for API tests.
- Keep Express running during migration; remove it only after every frontend
  route and SSE behavior has a verified FastAPI replacement.

**Work and exit criteria**

- Inventory the routes and response shapes used by each frontend page.
- Migrate one route group at a time, such as alerts, then cases, then dashboard
  read models.
- Update the Vite proxy to point the migrated routes to FastAPI.
- Verify reads, mutations, errors, and live updates in the browser before
  switching the next group.
- Remove the Express API only when no frontend code or deployed client depends
  on it.

### 2. Add persistent application storage

**Tools**

- PostgreSQL as the system of record.
- SQLAlchemy 2 for Python database access and models.
- Alembic for versioned database migrations.
- Docker Compose for local PostgreSQL.
- Pytest with a separate test database or isolated test schema.

**Work and exit criteria**

- Start with users, alerts, cases, assets, rules, and audit records that the
  application actually needs.
- Add migrations and indexes with the schema; don't rely on creating tables at
  application import time.
- Preserve IDs and relationships when replacing mock arrays.
- Prove data survives an application restart and migrations can be applied to
  a clean database.

### 3. Add analyst identity and authorization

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

### 4. Collect and ingest security events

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
- Test with authorized sample logs before connecting real systems.

### 5. Normalize and enrich events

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

### 7. Add search and investigation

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

**Tools**

- FastAPI and PostgreSQL for a focused in-app workflow.
- DFIR-IRIS as an alternative/integration if mature incident and case
  management is preferable to building it all in-house.

**Work and exit criteria**

- Link alerts to cases and store status history, ownership, notes, and evidence
  references.
- Add audit history and authorization to analyst actions.
- Choose either an internal case system or an external system of record; avoid
  silently maintaining conflicting copies.

### 9. Integrate response and threat intelligence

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

For the next useful milestone, prioritize:

1. FastAPI API contract and route-by-route frontend migration.
2. PostgreSQL, SQLAlchemy 2, and Alembic.
3. Authentication/authorization before any network-accessible deployment.
4. Pytest coverage and documented, normalized event ingestion.
5. Reliable, tested detections mapped to ATT&CK.

Defer Kafka, OpenSearch, Keycloak, MinIO, Celery, and the full monitoring stack
until a concrete feature or measured operational need calls for them. Docker
Compose is already present, but its sample credentials and disabled
OpenSearch security are for local development only and must not be exposed as
production configuration.

## Definition of a completed milestone

For each phase, require:

- A documented API/data contract and configuration.
- Tests for normal, invalid, and unauthorized behavior as applicable.
- A frontend or integration check against the real service, not mock fixtures.
- A migration/rollback or recovery plan when persistent state is involved.
- Updated setup documentation and no secrets committed to the repository.
