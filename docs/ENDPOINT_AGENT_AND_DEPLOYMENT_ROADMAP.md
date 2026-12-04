# CyberCore Endpoint Agent and Deployment Roadmap

Status: **Proposed — planning document; not a claim of production readiness**

## Goal

Build CyberCore into a broad security platform with its own endpoint agent,
centralized telemetry and detection, investigations, security-posture
capabilities, and carefully controlled response. The goal is to provide an
integrated experience, not to reproduce every feature of Wazuh or other
individual products.

This roadmap ends at a production deployment gate. Completing the development
phases does not itself authorize a public launch: deployment requires the
operational, security, privacy, and validation evidence in the final section.

## Starting point

The repository already includes a web console, backend event ingestion,
detection rules, alert and case workflows, and collector configurations for
some sources. Fluent Bit is the current collector path; it is not a
CyberCore-owned endpoint agent. The existing [detection gap register](./detection/DETECTION_GAP_REGISTER.md)
records important validation, telemetry, identity, and operations gaps. The
[per-technique ATT&CK gap register](./detection/MITRE_TECHNIQUE_GAP_REGISTER.md)
maps each technique in the pinned catalog to its evidence state, gap, and
recommended defensive telemetry/tool profiles. The
[unified security platform roadmap](./UNIFIED_SECURITY_PLATFORM_ROADMAP.md)
tracks related platform milestones.

Treat the current system as a development prototype until the deployment gate
below is met. A rule in the catalog or a collector configuration in the
repository is not evidence that a deployed endpoint is reporting complete
telemetry or that the rule detects real-world activity reliably.

## Product principles

1. **Evidence before claims:** State which platforms, event sources, and
   detections are supported and tested. Keep unassessed coverage explicit.
2. **Read-only first:** Start with observation and alerting. Do not silently
   execute response actions on monitored systems.
3. **Least privilege:** Collect only required data and grant the agent only the
   operating-system permissions its configured features need.
4. **Secure identity:** Give each endpoint an attributable, revocable identity;
   do not rely on a fleet-wide shared ingestion secret as production identity.
5. **Safe failure:** Make agent, network, queue, storage, and upgrade failures
   visible. Buffer within defined bounds and never represent missing telemetry
   as healthy coverage.
6. **Privacy by design:** Document collection, access, retention, redaction,
   and deletion. Provide controls appropriate to the deployment and its users.
7. **Human accountability:** Require authorization, audit records, and
   recovery procedures for consequential changes and response actions.

## Scope checklist

### 1. Product and deployment boundaries

- [ ] Choose the first supported deployment model: self-hosted, managed, or
  both; define the trust boundaries and data-flow diagram.
- [ ] Choose an initial endpoint and server support matrix, including OS
  editions/versions and upgrade support windows.
- [ ] Define tenant boundaries, administrator and analyst roles, and the
  responsibilities of the customer versus the CyberCore operator.
- [ ] Classify each console feature as live-backed, partially integrated, or
  demo/sample data; make provenance visible to users.
- [ ] Define event and alert retention, data residency needs, privacy limits,
  deletion behavior, and incident-support procedures.
- [ ] Separate development, test, pilot, and production environments,
  credentials, datasets, and response permissions.

### 2. First-party endpoint agent

- [ ] Run as a managed operating-system service with a documented install,
  start, stop, upgrade, repair, and uninstall process.
- [ ] Support secure enrollment, per-device identity, credential rotation and
  revocation, and auditable re-enrollment.
- [ ] Authenticate the server and encrypt agent-to-server communication.
- [ ] Validate configuration and updates; provide signed releases, staged
  rollout, rollback, and compatibility checks.
- [ ] Buffer events during outages with bounded disk use, retry/backoff,
  duplicate handling, and clear behavior when the buffer is full.
- [ ] Report agent version, policy version, last contact, collection status,
  queue health, resource use, and errors.
- [ ] Provide administrator-controlled privacy, resource, source, and
  collection settings; protect local configuration and credentials.
- [ ] Detect and report unexpected service stoppage, outdated configuration,
  failed upgrades, and material changes to agent operation.
- [ ] Document least-privilege requirements, data handled locally, and the
  effect of disabling or removing the agent.

### 3. Telemetry and normalization

- [ ] Publish a per-platform telemetry matrix with source, prerequisites,
  event types, required fields, known gaps, and expected volume.
- [ ] Prioritize authentication, process execution, network activity, selected
  audit/security logs, file integrity, and software/system inventory.
- [ ] Normalize timestamps, host and user identity, process metadata, network
  endpoints, source identity, schema version, and event provenance.
- [ ] Version schemas and parsers; make malformed, unsupported, late, duplicate,
  and oversized events observable and testable.
- [ ] Add source-health signals for last-seen time, event volume, missing
  fields, parser failures, agent errors, and ingestion backlog.
- [ ] Bound collection and retention costs; document any sensitive fields such
  as command-line arguments and provide appropriate filtering or redaction.
- [ ] Validate event flow end to end on disposable endpoints:
  endpoint → agent → authenticated ingestion → queue/processor → storage →
  search/alert UI.

### 4. Detection and alert quality

- [ ] Map prioritized detections to the telemetry and fields they actually
  require on each supported platform.
- [ ] Version and test rules with representative positive cases, benign
  negative cases, and documented limitations.
- [ ] Measure false positives and misses on reviewed, appropriately labeled
  data; publish sample scope and provenance with the results.
- [ ] Preserve event evidence, rule version, severity, confidence, source
  identity, and timestamps for analyst review.
- [ ] Provide tuning, allowlisting, suppression, deduplication, and analyst
  feedback with audit history.
- [ ] Separate claimed coverage, runnable rules, test-referenced coverage, and
  independently validated detections in reports.
- [ ] Clearly distinguish test/replay data from live endpoint data; do not
  allow client-supplied labels alone to establish trusted provenance.

### 5. Broader security capabilities

Deliver these as separately scoped and validated capabilities; none should be
implied by installing the endpoint agent alone.

- [ ] **Inventory and posture:** Track devices, operating systems, installed
  software, versions, and selected security configuration.
- [ ] **Vulnerability context:** Identify relevant known exposures, show the
  affected asset and evidence, and track remediation status. Avoid presenting
  a version match as proof that a system is exploitable.
- [ ] **Compliance checks:** Assess documented configuration baselines,
  explain each result, and support exceptions and reassessment.
- [ ] **Threat intelligence:** Track source, confidence, freshness, expiry,
  matching evidence, and provider limits for each enrichment.
- [ ] **Investigation:** Support time-bounded event search, alert-to-event
  context, related assets, cases, evidence handling, and exports.
- [ ] **Integrations:** Document and test identity, cloud, ticketing, network
  security, and existing SIEM/SOAR integrations independently.
- [ ] **Response:** If introduced, use explicit permissions, human approval
  where appropriate, target validation, idempotency, audit trails, timeouts,
  and tested recovery/rollback. Keep alert-only behavior available.

### 6. Central platform and operations

- [ ] Secure authentication and authorization for users, agents, APIs, and
  administrative operations; support credential rotation and revocation.
- [ ] Enforce tenant and organization isolation if the service is multi-tenant.
- [ ] Protect secrets, TLS configuration, administrative interfaces, backups,
  and service-to-service traffic.
- [ ] Establish database and queue capacity, retention, backup/restore, schema
  migration, disaster recovery, and tested recovery objectives.
- [ ] Monitor ingestion volume, rejected events, processing delay, queue
  backlog, storage use, service health, agent staleness, and alert delivery.
- [ ] Define measured capacity and service objectives using representative
  workloads; document limits and overload behavior.
- [ ] Provide security updates, vulnerability handling, incident response,
  support escalation, and a published lifecycle for server and agent versions.
- [ ] Run dependency, configuration, access-control, and deployment reviews
  before exposing production services to untrusted networks.

## Current system gaps

This is a working list for prioritizing engineering work, not a new audit.
Detection figures below are copied from the [Detection Capability Gap
Register](./detection/DETECTION_GAP_REGISTER.md), whose evidence snapshot is
2026-11-27. Re-run its checks and update the evidence before treating the
counts as current. The repository has ongoing changes; confirm each item
against the current branch before implementation.

| Priority | Gap | Why it matters | First useful closure step |
|---|---|---|---|
| **P0** | No CyberCore-owned endpoint agent | Current collection uses external collectors such as Fluent Bit; there is no first-party agent lifecycle, enrollment, per-device identity, or agent health contract. | Choose one OS and a small source set; specify enrollment, identity, event schema, buffering, health, and uninstall behavior before building the agent. |
| **P0** | Endpoint telemetry is not proven end to end on real disposable hosts | Checked-in collector profiles and ingestion endpoints do not establish that deployed hosts send complete, correctly attributed data. The gap register does not claim endpoint-VM evaluation. | Run one benign event through an isolated endpoint, collector, ingestion, queue, storage, search, and alert path; save the event and test evidence. |
| **P0** | Detection efficacy has not been independently established | The gap-register snapshot reports 0/625 independently validated ATT&CK techniques; rule presence and synthetic fixtures do not establish real detection quality. | Select a small, telemetry-backed rule set and evaluate approved positive and benign cases through normal ingestion; record misses and false positives. |
| **P0** | Technique-specific telemetry feasibility is largely unknown | The current gap register reports 166 techniques as telemetry-unassessed. The JSON/Navigator exports are current catalog snapshots, but configured telemetry is not proof of deployed-host completeness. | Inventory sources and required fields for prioritized detections; validate actual events and field quality before promoting catalog-level coverage claims. |
| **P1** | Collector identity and event provenance are not strongly bound | The gap register describes ingestion using a shared `SIEM_KEY`, with agent ID, hostname, and synthetic indication supplied by the request. This is not sufficient production proof of endpoint identity. | Design registered per-agent credentials or mutual TLS, enrollment/revocation, hostname binding, and server-controlled test-data provenance. |
| **P1** | Multi-worker correlation and recovery are unproven | Correlation state is documented as process-local and lost on restart; routing and duplicate behavior can affect sequences. | Test multiple workers, restarts, late events, duplicate delivery, and bounded state; choose and document affinity or shared durable state. |
| **P1** | Capacity, latency, and data durability are unmeasured | The gap register says the production SLOs have not been verified. A service starting locally does not prove sustainable ingestion, alert latency, or recovery. | Agree on realistic pilot targets, then measure end-to-end throughput, latency, queue behavior, storage growth, and backup/restore. |
| **P1** | Collector compatibility is not deployment or rule maturity | The register distinguishes runnable Sigma rules from deployed telemetry and notes experimental/testing rules and Linux audit volume/privacy concerns. | Validate selected rules against actual source events and benign baselines; document required fields, noise, volume, and sensitive data. |
| **P1** | UI contains demo/reference data alongside live-backed features | The README says some dashboard metrics and reference content remain seeded demo data. Users could mistake illustrative values for live monitoring. | Inventory each screen and label its data source; prevent demo metrics from being presented as operational health or efficacy. |
| **P2** | Source health alerts are sampled, not collector heartbeats | A scheduled monitor now evaluates event freshness and required-field completeness; a truncated sample can still leave source status unknown, and it does not prove a collector process is alive. | Configure deployed sources and test missing, stale, degraded, unknown, and recovered states; add direct collector heartbeats if endpoint-level liveness is required. |
| **P2** | Threat-intelligence operations are not fully automated or fleet-wide | The gap register says feed refresh is operator-triggered, AbuseIPDB lookup is manual, and rate limits are process-local; provider interactions are mocked in tests. | Decide what refresh and quota guarantees the pilot needs; add shared limits and provider-contract tests only when justified. |
| **P2** | Production deployment and support readiness are not established | The Compose stack is documented as local development, while production network security, operational ownership, restore drills, and service limits require separate evidence. | Choose self-hosted or managed pilot topology; replace development settings and complete the production deployment gate below before public access. |

### A practical first work session

To make progress without starting several large projects at once:

1. Re-run the detection-gap checks and mark each gap **open**, **in progress**,
   or **closed with evidence**. Refresh stale counts instead of assuming the
   2026-11-27 snapshot is still exact.
2. Pick the first deployment profile and endpoint OS. Write down what the
   first pilot will collect and explicitly defer unsupported platforms.
3. Draw the event path and identify current credentials, trust boundaries,
   storage, and which UI panels are live versus demo-backed.
4. Choose one high-value event source and one existing detection that needs
   that source. Confirm the rule's expected fields and a benign test case.
5. Define the first end-to-end acceptance test: enroll a disposable endpoint,
   produce approved benign activity, verify attributable stored telemetry,
   and confirm the expected alert or explain why no alert should occur.
6. Create short implementation issues for the blockers exposed by that test.
   Keep response automation disabled while identity, telemetry, and alert
   quality are being established.

Do not treat this list as evidence that every item was freshly re-tested on
the current working tree. Close gaps by attaching repeatable test results,
configuration, and review—not by checking boxes based only on implementation.

## Recommended delivery phases

The phase order is a dependency order, not a feature-completion promise. Review
each exit gate before moving to the next phase.

### Phase 0 — Scope and threat model

Select one deployment profile and initial endpoint platform. Define users,
trust boundaries, privacy requirements, data flows, threat model, supported
sources, and alert-only operating mode.

**Exit gate:** Product and engineering review approve the system boundaries,
initial support matrix, data handling, and deferred capabilities.

### Phase 1 — Trusted agent identity and ingestion

Implement enrollment and revocation, per-agent identity, authenticated
transport, schema validation, bounded ingestion, server-controlled provenance,
and documented error/retry behavior.

**Exit gate:** Tests show that unknown, revoked, mismatched, or unauthorized
agents cannot submit attributable production telemetry; credentials can be
rotated and revoked without sharing a global secret.

### Phase 2 — Read-only endpoint MVP

Implement the first agent service on one selected platform. Collect a small,
documented set of security-relevant sources. Add offline buffering, resource
limits, health reporting, safe upgrades, and uninstall instructions.

**Exit gate:** Repeatable benign and approved test activity reaches storage and
the UI with correct identity and fields; outages, restart, full buffer,
invalid events, and recovery are surfaced and tested.

### Phase 3 — Validated detections and investigation

Connect the telemetry matrix to prioritized rules. Add evidence-rich alerts,
event search, source health, investigation workflows, and a repeatable rule
evaluation process.

**Exit gate:** Reviewed positive and benign test sets produce documented
results; false positives, misses, unsupported telemetry, and detection
limitations are reported rather than hidden.

### Phase 4 — Fleet operations and broader posture

Add endpoint groups and policy assignment, inventory, configuration checks,
and selected vulnerability context. Expand integrations only with explicit
ownership, data-flow, and testing plans.

**Exit gate:** Policy changes are authorized and audited; coverage and stale or
misconfigured agents are visible; posture results are reproducible and
explainable.

### Phase 5 — Controlled response

Design a small set of reversible, explicitly authorized response actions.
Define approver roles, safe target validation, audit evidence, duplicate
requests, timeouts, failure behavior, and recovery before implementation.

**Exit gate:** Actions are tested in isolated environments, unauthorized
requests are denied, approvals and outcomes are audited, and recovery is
verified. Otherwise, remain alert-only.

### Phase 6 — Pilot and deployment readiness

Run a limited pilot on authorized systems with named owners, support contacts,
measured capacity, tested backup/restore, security monitoring, and a rollback
plan. Validate actual endpoint-to-alert behavior and operational support.

**Exit gate:** Pilot findings are addressed or explicitly accepted by the
responsible owner; the final deployment checklist below is approved.

## Production deployment gate

Do not treat the platform as ready for general user deployment until each
applicable item has evidence, an owner, and approval:

- [ ] Supported deployment topology, network boundaries, TLS, domains, and
  inbound/outbound access are documented and reviewed.
- [ ] Production secrets and per-agent credentials are unique, protected,
  rotatable, revocable, and absent from browser bundles, logs, and source
  control.
- [ ] User authentication, role boundaries, tenant isolation, and privileged
  actions have been tested.
- [ ] Endpoint installation, enrollment, policy assignment, upgrade,
  rollback, revocation, and removal have been tested on every claimed platform.
- [ ] Collection, privacy, retention, deletion, and data-access policies are
  published and match deployed configuration.
- [ ] Event delivery, queue recovery, duplicate behavior, storage limits,
  backups, restore, and database migration recovery have been exercised.
- [ ] Detection and source-health claims are supported by reviewed evidence;
  synthetic data is excluded from production efficacy claims.
- [ ] Monitoring, alerting, incident response, vulnerability management, and
  customer support ownership are active.
- [ ] Load and failure testing establishes measured capacity and documented
  limits; overload and data-loss behavior are understood.
- [ ] Pilot results, unresolved risks, rollback procedures, and go/no-go
  approval are recorded.

## Out of scope for an initial release

- Claiming parity with Wazuh or comprehensive attack detection.
- Claiming that every ATT&CK technique is covered because a rule exists.
- Treating configured collectors, sample data, or synthetic tests as proof of
  production telemetry or detection efficacy.
- Enabling unattended destructive response by default.
- Expanding to additional platforms before the initial platform's collection,
  identity, health, upgrade, and detection path has passed its exit gate.
