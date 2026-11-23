# Phase 4: correlation, risk, and incidents

## Correlation behavior

The existing Sigma count aggregations and custom SSH / Windows logon
correlations remain in the detection path. Stateful correlation now handles
timestamps in sorted order and accepts events up to 120 seconds behind the
per-key watermark. Events later than that are evaluated by single-event rules
but do not change correlation state. Frequency windows include only matching
events at or before the current event time.

`app/rules/correlation_rules.yml` is a deliberately small, validated DSL:

- `sequence` correlates ordered rule IDs for one hostname within a bounded
  window. Rule 9201 joins Office script execution (4101), PowerShell
  download/execute (4102), and scheduled-task creation (4305) within ten
  minutes.
- `first_seen` raises a lower-severity signal the first time a selected rule
  matches a configured field value on a host. Rule 9202 tracks selected
  suspicious utility images. It means first **rule-matched** observation, not
  first process use: unmatched process events are not inserted into this
  state.

The DSL rejects unsupported types, fields, grouping scopes, and invalid window
sizes. Correlation alerts include the correlation ID, matched rule IDs, event
IDs, matched record references and context fields, time window, ATT&CK
techniques, and the original event evidence. Custom IDs 9201 and 9202 are
available in the existing detection-rule state API; environment-specific
enablement, allowlists, and `window_seconds` tuning apply. Changing the set of
enabled sequence rules clears partial in-memory sequence state to prevent
crossing an enable/disable boundary.

## State limits and deployment behavior

State is process-local and protected against concurrent calls within a worker.
It is bounded as follows:

- Up to 5,000 active host/synthetic contexts, with up to 100 rule-match
  observations per context.
- Up to 50,000 first-seen values and 25,000 emitted-sequence deduplication
  keys.
- Each built-in frequency key retains at most 100 timestamps; each of its
  three state maps has at most 5,000 keys.
- Older LRU entries are evicted when a limit is reached. Eviction can cause a
  missed correlation; it does not create an alert.

This state is **not shared across evaluator processes**. Multi-worker or
multi-instance deployments can split a sequence between workers and miss it.
Until correlation state is moved to a shared store, use one evaluator worker
for complete sequence continuity or route a host consistently to one worker.
PostgreSQL incident and risk records are shared and durable, but do not recover
missing in-memory sequence state after a restart.

## Entity risk and incident grouping

Every persisted alert updates risk for its host and, when present, user and
source IP. Synthetic and operational identities are stored separately. An
alert adds up to 30 points (`2 × severity level`); scores cap at 100 and decay
with a six-hour half-life. Late alerts contribute a decayed amount without
moving the entity's latest event time backwards. Exact duplicate alert
evidence does not add risk again.

An incident is grouped by hostname and synthetic flag. It starts when an alert
has severity level 10 or higher, the entity risk reaches 20, or there are at
least two distinct alert fingerprints within ten minutes. A 120-second forward
grace supports limited out-of-order arrival. Incident timelines are UTC
ordered and include rule, event, user, source IP, evidence, and extracted
ATT&CK technique context. Exact duplicate evidence is deduplicated. The stored
timeline is capped at 200 entries and retained event fingerprints at 2,000;
`alert_count` is exact only up to that fingerprint cap. Incidents are not
automatically merged across hosts.

Both direct alert persistence and the transactional queue persistence path
update risk and incidents in the same database transaction as their alerts.
Queue message idempotency remains in effect. Incident creation never invokes
destructive SOAR actions. Synthetic alerts retain their existing SOAR
dry-run-only behavior and are excluded from analyst incident/risk listings
unless `include_synthetic=true` is explicitly requested.

PostgreSQL schema changes are in Alembic revision
`f4c2b9d1e8a7_add_detection_incidents_and_risk.py`. Daily cleanup retains
entity-risk records for up to 30 days and trims the table to at most 100,000
entities, removing the least recently updated records first. Incident records
are retained for analyst workflows.

## Analyst API

The authenticated analyst API provides:

- `GET /api/incidents?limit=100&offset=0` — newest operational incidents.
- `GET /api/incidents/{id}` — one operational incident and its bounded
  timeline.
- `GET /api/incidents/entity-risk?limit=100` — current decayed operational
  entity scores.
- `POST /api/incidents/{id}/case` — create a case from an operational
  incident and link its alerts atomically. Repeated requests return the
  existing case; the operation returns HTTP 409 rather than replacing an
  alert's existing case assignment.

Add `include_synthetic=true` to incident or risk reads only for explicit lab
investigation. Synthetic incidents cannot be converted into cases through the
case-creation endpoint.

## Validation boundary

Tests cover sequence ordering, late arrival, bounded state, synthetic
isolation, rule matching, risk decay, duplicate suppression, database
transaction paths, incident timelines, and analyst APIs. These are unit and
synthetic integration tests. They do not prove that the correlations detect a
real attack or that they remain quiet on a representative benign baseline.
No ATT&CK technique is newly marked attack-validated by Phase 4; Phase 6
replay and lab results remain required.
