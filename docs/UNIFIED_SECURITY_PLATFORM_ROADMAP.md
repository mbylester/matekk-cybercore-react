# Unified Security Platform Roadmap

Status: **Proposed — execute one milestone at a time with an explicit review gate**
Planning basis: repository state and detection evidence reviewed on 2026-11-27

## Goal

Build one web console that brings together security telemetry and search,
endpoint detections, alert triage, investigations/cases, threat intelligence,
and approval-controlled response orchestration. The intended experience is
integrated; it does not require reimplementing every feature or query language
from Splunk, Wazuh, DFIR-IRIS, or Shuffle.

The roadmap prioritizes trustworthy evidence and safe operations over raw
feature count. Adding rules is not a substitute for collecting the right
telemetry, validating detections, or proving the system can process events
reliably.

## Starting point

- The React console and FastAPI backend already have alert, case, search,
  ATT&CK coverage, operations, threat-intelligence, and SOAR surfaces.
- Authenticated event endpoints accept Fluent Bit and normalized events.
  Windows and Linux collector profiles are documented; deployed-host
  completeness and attribution still require environment-specific evidence.
- Events can be processed directly or through the optional Redis Streams
  worker. PostgreSQL stores normalized events and detections.
- ATT&CK v14.1 coverage is currently 378/625 in-scope techniques claimed and
  0/625 independently validated. At the catalog/test/configured-telemetry
  level, Windows has 321 fully covered techniques and Linux has 45. These are
  catalog counts, not efficacy scores.
- Production identity binding, representative benign/attack-aligned
  evaluations, and the specified production SLOs remain open.
- Alert-created SOAR workflows are disabled by default using
  `ALERT_CREATED_WORKFLOWS_ENABLED=false`; preserve alert-only behavior during
  ingestion and detection validation.

See the [Detection Capability Gap Register](./detection/DETECTION_GAP_REGISTER.md)
for the detailed evidence, limitations, and closure criteria.

## Delivery rules

1. Work only in authorized development, test, or explicitly isolated lab
   environments until the production-readiness gate is approved.
2. Do not execute malware, exploit payloads, or tests against third-party or
   production systems. Prefer benign events, reviewed public datasets, and
   non-destructive emulation in disposable endpoints.
3. Keep synthetic provenance trustworthy. Never relabel synthetic/replay
   records as live data to improve metrics; exclude synthetic records from
   production efficacy and operational SLO reports.
4. Keep response alert-only by default. Any later automation requires an
   explicit design review, approval controls, audit trail, idempotency, and
   verified rollback/containment behavior.
5. At each phase gate, review evidence and approve the next phase before
   implementation. If a gate fails, address the gap rather than advancing
   coverage claims.
6. Publish claimed, test-referenced, and independently validated coverage
   separately. Unknown telemetry is not equivalent to absent telemetry.

## Phases and gates

Indicative durations below assume a small team and are planning ranges, not
commitments. Dependencies, staffing, hosting, identity provider, and data
volume can change them.

### Phase 0 — Product scope and deployment boundary

**Indicative effort:** 1–2 weeks

**Outcome:** An agreed first supported deployment profile and system-of-record
map.

**Work**

- Select the first supported environment: development, isolated pilot, or
  production-like; explicitly list the endpoint OS versions and source types.
- Decide which functions are in-house and which remain integrations: endpoint
  collection, event search, case management, TI, and response orchestration.
- Define operator/analyst/admin roles, trust boundaries, data retention,
  privacy limits, and alert-only default.
- Document which screens are live-backed versus demo/sample-backed.
- Set a deployment topology for API, PostgreSQL, Redis, collectors, frontend,
  identity provider, backups, and monitoring.

**Exit gate**

- Architecture/data-flow diagram and source inventory reviewed.
- Production and lab networks, credentials, data handling, and response
  boundaries are explicit.
- Product owner approves the initial scope and defers unsupported features.

### Phase 1 — Trustworthy endpoint identity and ingestion

**Indicative effort:** 2–4 weeks

**Depends on:** Phase 0

**Outcome:** Accepted telemetry has attributable, revocable source identity and
well-defined validation behavior.

**Work**

- Replace shared fleet-wide ingestion identity with per-agent credentials or
  mutual TLS; bind credentials to a registered agent and authorized hostname.
- Provide enrollment, rotation, revocation, and audit workflows; do not expose
  credentials to browser code or logs.
- Define server-side synthetic classification and separate credentials or
  routes for test/replay sources. Do not trust a caller-set `synthetic=false`
  flag as proof of production data.
- Validate event size, batch limits, timestamps, source identity, and schema
  version; reject invalid records explicitly and meter accepted/rejected
  batches.
- Add bounded rate/abuse controls and clear client retry/idempotency behavior.

**Exit gate**

- Tests prove an unregistered, revoked, mismatched, or wrong-credential agent
  cannot ingest.
- Rotation and revocation work without sharing a global secret.
- Synthetic data cannot be represented as production data by changing an
  untrusted request field.
- Documentation and collector setup cover enrollment, failures, retries, and
  secret protection.

### Phase 2 — Telemetry MVP and source health

**Indicative effort:** 2–5 weeks

**Depends on:** Phase 1

**Outcome:** A small, explicit telemetry matrix is collected and normalized
end to end on actual disposable endpoints.

**Work**

- Start with Windows Security, PowerShell, and Sysmon; then add one isolated
  Linux profile for auth/syslog and auditd. Treat firewall and web-server logs
  as separate source integrations with their own schemas.
- For each source, define event IDs/types, normalized field mappings,
  timestamps, host/user/process/IP identity, parser version, and required
  fields.
- Deploy collectors to disposable lab endpoints and validate real benign
  administrative activity reaches PostgreSQL with expected normalized values.
- Add source health signals for last-seen time, event counts, missing required
  fields, collector errors, queue backlog, and sample limitations.
- Display source health and configuration state in the frontend, separating
  “configured”, “receiving”, “healthy”, and “unknown”.

**Exit gate**

- Repeatable per-source test demonstrates endpoint event → collector → API →
  queue/direct processor → PostgreSQL → UI/search.
- Malformed events, missing fields, stopped collectors, and recovery are
  tested and surfaced clearly.
- Every claimed telemetry alternative in the pilot matrix has observed
  evidence; all other techniques stay explicitly unassessed.

### Phase 3 — Reliable event operations and search

**Indicative effort:** 3–6 weeks

**Depends on:** Phases 1–2

**Outcome:** Operators can understand ingestion health, retention, search
behavior, queue recovery, and data durability.

**Work**

- Validate Redis Streams behavior against a live development Redis service:
  retries, pending-message recovery, dead letters, duplicate delivery, worker
  restart, and PostgreSQL transaction outcomes.
- Add/review database indexes, partitioning/retention strategy, and storage
  capacity alerts based on measured query and ingest patterns.
- Add database backup/restore and migration recovery drills.
- Improve event search for supported SOC workflows. Keep PostgreSQL as the
  source of truth; evaluate OpenSearch only if measured query scale or latency
  justifies operating it.
- Make frontend data provenance explicit so live backend data is not confused
  with sample/demo metrics.

**Exit gate**

- Operators can trace an event through accepted, queued, processed, stored,
  alerted, retried, or dead-lettered outcomes.
- A worker restart and a database restore drill have documented outcomes.
- Retention and search constraints are explicit and tested against the pilot
  dataset.

### Phase 4 — Detection efficacy and analyst tuning

**Indicative effort:** 3–6 weeks for the initial validation set; ongoing

**Depends on:** Phase 2

**Outcome:** A reviewed baseline of detection performance exists for a small,
  prioritized set of telemetry-backed behaviors.

**Work**

- Choose priority behaviors based on environment risk, available telemetry,
  and analyst needs—not an arbitrary ATT&CK coverage percentage.
- For each selected rule, maintain positive/negative fixtures and run benign,
  authorized, non-destructive emulations in isolated Windows/Linux endpoints.
- Replay approved public datasets only after documenting provenance,
  licensing/use constraints, transforms, synthetic designation, and expected
  detections.
- Run representative benign baselines and analyst review; record false
  positives, misses, event counts, rule versions, and environment.
- Publish per-rule/per-technique TP/FP/FN, precision, recall, false-positive
  rate, and time-to-detect only when sample thresholds are met.
- Add a tuning queue that requires analyst reasoning and approval; never
  silently disable a rule based on feedback.

**Exit gate**

- Each rule promoted from experimental/testing to a higher operational status
  has telemetry evidence, reviewed positive and negative outcomes, benign
  baseline review, and documented tuning guidance.
- Evaluation reports are reproducible and exclude synthetic data from
  production metrics.
- The frontend distinguishes untested, fixture-tested, lab-evaluated, and
  independently reviewed detections.

### Phase 5 — Expand prioritized detection coverage

**Indicative effort:** Iterative; deliver in reviewed rule-pack increments

**Depends on:** Phase 4 evidence and source-owner availability

**Outcome:** Coverage grows where deployed telemetry and evaluation show
  measurable value.

**Work**

- Refresh the current ATT&CK JSON/Navigator exports from the actual rule
  catalog; preserve the historical Phase 1 baseline.
- Resolve invalid/unmapped mappings and test-reference gaps with rule owners.
- Prioritize techniques by business risk, likely environment exposure,
  available fields, and validation cost.
- Write Sigma-first rules with metadata, required fields, expected false
  positives, tuning guidance, known limitations, and positive/negative tests.
- Validate source-specific compatibility; a rule that parses but lacks
  deployed telemetry is not production coverage.
- Release rules through versioned, per-environment state and change review.

**Exit gate**

- Each release includes a catalog diff, ATT&CK mapping validation, fixture
  results, collector compatibility, reviewer approval, rollback plan, and
  updated claimed/tested/validated coverage.
- No technique is counted as independently validated without a reviewed
  evaluation run.

### Phase 6 — Unified investigation and response experience

**Indicative effort:** 3–8 weeks, overlapping after Phase 2

**Depends on:** Phases 0–3

**Outcome:** Analysts can move from a real alert to a useful, auditable
  investigation in one frontend.

**Work**

- Standardize alert and incident identifiers, timelines, entity context,
  ATT&CK mapping, evidence references, ownership, and case transitions.
- Wire the MITRE and Operations views to current backend state; add the gap
  register and validation status to the interface with clear caveats.
- Ensure alerts, cases, feedback, and response records show source provenance,
  rule version, event IDs, matched fields, and synthetic status.
- Keep authorization and audit attribution consistent across frontend and
  APIs; clarify which demo/simulated screens are not live integrations.
- Establish an integration boundary for external case systems such as IRIS;
  choose one system of record rather than maintaining conflicting cases.

**Exit gate**

- Analyst role can trace alert → source events → entity context → incident/case
  → feedback, with audit history.
- UI values are live-backed or explicitly labeled as sample/demo data.
- Access-control tests cover both UI behavior and backend authorization.

### Phase 7 — Controlled SOAR and threat-intelligence operations

**Indicative effort:** 2–6 weeks per integration

**Depends on:** Phases 1 and 6

**Outcome:** Integrations enrich and orchestrate without bypassing privacy,
  approval, or audit controls.

**Work**

- Continue local-first TI matching; decide whether operators need scheduled
  feed refresh, provider health, and fleet-wide quotas.
- Keep private/internal indicators from external lookups unless a reviewed
  policy explicitly permits them.
- Keep alert-created SOAR disabled until each workflow is reviewed and
  explicitly approved. Default to dry-run and alert-only.
- Add approval-gated, idempotent external actions only for registered targets;
  capture request, approval, execution, result, and rollback/expiry evidence.
- Integrate Shuffle or another orchestrator through a documented connector
  contract rather than duplicating workflow state.

**Exit gate**

- Provider failures, duplicate requests, expiry, cancellation, and audit
  behavior are tested with mocked or explicitly approved non-production
  connectors.
- No detection alert can silently trigger destructive action.
- Analysts can distinguish requested, approved, executed, failed, and verified
  response outcomes.

### Phase 8 — Production readiness and scale certification

**Indicative effort:** 3–8 weeks after a stable pilot baseline

**Depends on:** Phases 1–7

**Outcome:** The service is either certified against agreed deployment targets
  or its limits are explicitly set before production rollout.

**Work**

- Run repeatable multi-worker load tests through the full collector/API/Redis/
  PostgreSQL/detection/alert path.
- Measure sustained EPS, rule evaluation and end-to-end p50/p95/p99 latency,
  worker RSS, queue lag, data loss/duplication, database growth, and alert
  delivery.
- Compare results to the requested targets: 5,000 EPS sustained, rule
  evaluation p99 under 50 ms, worker state under 2 GB, and alert delivery
  under 5 seconds. Fix bottlenecks or revise deployment limits with evidence.
- Test correlation under multiple workers, late/out-of-order events, restart,
  capacity eviction, and deduplication.
- Complete security review, secret management, network controls, least
  privilege, dependency updates, backups/restore, retention, incident response,
  and operational ownership.

**Exit gate**

- Repeated tests meet agreed SLOs with recorded configuration and statistically
  useful event volume, or production limits are documented and accepted.
- Security, identity, data recovery, access control, monitoring, and rollback
  reviews are signed off.
- No production readiness claim is based only on unit tests, synthetic
  fixtures, a single local probe, or configured-but-unobserved collectors.

## Suggested first increment

Start with **Phase 0 and Phase 1**, then one Windows telemetry path through
Phase 2. Do not begin by adding a large rule pack or enabling automated
response. The first demonstration should show an enrolled disposable endpoint
producing a correctly attributed, normalized, searchable event and—only when
an enabled rule matches—an alert that appears in the console with source
evidence and no automatic destructive action.

## Milestone review checklist

Before approving each next phase, review:

- What actually changed, and what remains a claim or assumption?
- Which tests and end-to-end evidence passed? Which were synthetic?
- Did the UI show authoritative backend data and meaningful failures?
- Were privacy, access control, source attribution, and synthetic separation
  preserved?
- Are migrations, configuration, rollback, and operator documentation ready?
- What new risks or blockers must be closed before advancing?
