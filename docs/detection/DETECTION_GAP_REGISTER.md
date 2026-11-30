# Detection Capability Gap Register

Status: **Open — gaps documented; closure requires the evidence listed below**
Evidence snapshot: **2026-11-02**
ATT&CK reference: Enterprise v14.1, pinned to STIX revision
`a877bf5144c5188b102eb035a8959ff68feddd7b`

Post-snapshot update (2026-11-26): the runtime Navigator export now uses
ATT&CK major version 14 from the pinned v14.1 catalog. The current coverage
matrix, Navigator layer, and after-state CSV were regenerated; the Phase 1
baseline remains historical. The current Windows-profile counts are listed
below; operational evidence in the 2026-11-02 table remains a dated snapshot.

## Latest runtime coverage snapshot (2026-11-26)

The in-scope denominator excludes techniques marked not applicable. A mapped
rule is a claim; test-referenced coverage is not independent validation.

| Measure | Current result |
|---|---:|
| ATT&CK v14.1 catalog | 625 techniques |
| Not applicable / out of scope | 80 |
| In scope | 545 |
| Loaded runtime rule IDs | 617 (615 mapped to valid techniques; 2 unmapped) |
| Rule-mapped techniques (claimed) | 447 / 545 (82.0%) |
| Test-referenced (rule + named test + compatible configured telemetry) | 345 / 545 (63.3%) |
| Independently validated by reviewed evaluation | 0 / 545 |
| In-scope telemetry-unassessed techniques | 98 |
| Rule-bearing techniques without named tests | 2 |

The UI, API, and generated register use these evidence levels separately.
Legacy `summary.covered` and `summary.validated_covered` values are
backwards-compatible aliases for test-referenced coverage, not independently
validated detections.

## Executive summary

The detection capability has a working rule lifecycle, correlation, local
threat-intelligence matching, evaluation harness, and operations dashboard.
Those are implementation claims, not proof of production efficacy or SLO
attainment. The largest remaining gaps are independent detection validation,
telemetry feasibility/deployment evidence, and representative multi-worker
performance testing.

Prevalence cannot currently be used to rank gaps: no representative production
event baseline or technique prevalence measurement is available. The priorities
below are therefore ranked by risk to detection confidence and operational
readiness, not by observed attack frequency.

## Historical evidence and coverage status (2026-11-02)

The following values are retained as a historical snapshot; use the runtime
snapshot above for current ATT&CK coverage counts.

| Measure | Current evidence | What it does not establish |
|---|---:|---|
| Loaded runtime rule IDs | 100 | Rule efficacy |
| Runtime rules mapped to a valid ATT&CK v14.1 technique | 98; 2 unmapped | Whether the mapping is sufficiently specific for every alert |
| Techniques with a mapped rule (claimed) | 65 / 625 (10.4%) | A successful detection |
| Techniques with a rule, named test reference, and configured telemetry | 53 / 625 (8.5%) | Successful endpoint collection or detection quality |
| Techniques independently validated by a reviewed evaluation | 0 / 625 | Any production precision, recall, or detection-rate claim |
| Techniques marked telemetry-unassessed | 559 | That telemetry is absent; feasibility has not been established |
| Rule-bearing techniques without named test references | 12 | That no test exists outside the catalog |
| Sigma catalog validator | 108 rules; 22 pre-existing metadata/fixture findings | Operational deployment, test efficacy, or collector health |
| Rules runnable in checked-in profiles | Default 61; Windows lab 58; Linux 34 | That those profiles are deployed or receiving complete events |

These historical values use a different snapshot from the current runtime
summary. Sigma profile counts come from `backend/tools/validate_rules.py`;
they describe checked-in collector configurations and are separate from
runtime ATT&CK coverage.

The original Phase 1 JSON matrix and Navigator layer describe the historical
baseline, not the expanded catalog. Keep that baseline for comparison, but do
not present it as a current export. The Phase 1 report's baseline figures are
intentionally different from this current snapshot.

## Ranked gaps

| Priority | Gap | Evidence and impact | Closure evidence |
|---|---|---|---|
| **P0** | No independent detection efficacy evidence | Independently validated coverage is 0 / 545. No representative, labeled, non-synthetic evaluation has established TP/FP/FN, precision, recall, false-positive rate, or time-to-detect. Synthetic fixtures verify predicates only. | Reviewed Windows/Sysmon and Linux/auditd emulations plus representative benign data replayed through normal ingestion; publish per-rule and per-technique metrics, samples, provenance, and review sign-off. |
| **P0** | Technique-specific telemetry feasibility is largely unknown | 98 in-scope techniques are `telemetry_unassessed`. Configured collector profiles are not proof that sources are deployed, healthy, or complete. 345 / 545 techniques meet the catalog-level rule/test-reference/configured-telemetry condition. | Assess each prioritized technique against deployed sources, required fields, event IDs, and field quality; mark unsupported, feasible, or validated with evidence and environment scope. |
| **P1** | Production performance SLOs are unverified | No representative sustained 5,000 EPS, p99 <50 ms, <2 GB worker RSS, or <5-second end-to-end alert-delivery test has been run. Existing metrics are process-local; correlation-state memory is a shallow estimate. | Run a production-like multi-worker Redis Streams-to-alert load test; report throughput, p50/p95/p99 end-to-end latency, worker RSS, delivery time, loss/retry behavior, and test configuration. Gate SLO claims on repeatable results. |
| **P1** | Collector identity and synthetic provenance are not independently verified | Ingestion uses a shared `SIEM_KEY`; `agent-id`, hostname, and any supplied `synthetic` flag come from the request. They are not cryptographically bound to a specific endpoint identity. This is suitable only for controlled dev/test use with trusted network access, not strong production attribution. | Introduce per-agent credentials or mutual TLS and bind credentials to allowed agent/hostname identities. Make synthetic classification server-controlled or cryptographically attested; test that identity or classification cannot be spoofed. |
| **P1** | Correlation is not shared or durable across workers | Correlation state is process-local, requires consistent host-to-worker affinity, and is lost on restart. Bounded caches may evict deduplication signatures. Cross-worker or restart-spanning sequences are therefore not guaranteed. | Demonstrate correct host affinity or shared/durable state under multi-worker routing, restart, late-event, and capacity-pressure tests; document duplicate and recovery behavior. |
| **P1** | Collector coverage and rule maturity need deployment review | The validator finds 108 Sigma rules and reports 22 pre-existing metadata/fixture findings; 61/58/34 are runnable in the checked-in default/lab/Linux profiles. Runnable means profile compatibility, not deployment. The 77-rule 5000+ pack remains `experimental` or `testing`; Linux process auditing is high-volume and may record command arguments. | Map each production environment to installed collectors and required fields; validate representative events; promote rules only after reviewed positive/negative and benign-baseline results. |
| **P1** | No measured prevalence or false-positive tuning baseline | No production baseline supports data-driven ranking by source prevalence, alerts per host/day, or false-positive rate. Zero-hit rules may mean absent telemetry, unavailable fields, or quiet behavior. | Collect a reviewed baseline by environment and source; publish sample windows and denominators; investigate zero-hit and noisy rules before tuning. |
| **P2** | Source health alerts are based on bounded event samples, not collector heartbeats | Since this register's evidence snapshot, a scheduled monitor was added to evaluate up to 10,000 non-synthetic events from the preceding 24 hours and record stale, silent, degraded, and recovered transitions. It cannot prove collector process health or reliably classify a source absent from a truncated sample. | Configure only deployed sources; test stale, missing required fields, sample truncation, and recovery. Add direct collector heartbeats if endpoint-level liveness is required. |
| **P2** | Threat-intelligence refresh and quotas are not fleet-wide | Feed synchronization is operator-triggered. AbuseIPDB is manual; its in-memory per-analyst rate limit is per worker, not deployment-wide. Provider interactions are mocked in tests. | Add an explicitly operated schedule/health process if required, shared quotas across workers, and mocked plus controlled provider contract tests; preserve local-first matching, audit, and approval boundaries. |
| **P2** | Phase completion does not equal production readiness | The lab is an isolated API/PostgreSQL replay environment, not Windows/Linux endpoint VMs. The synthetic smoke-test result is not representative evidence. No public dataset replay or endpoint VM evaluation is claimed. | Run reviewed isolated endpoint collection and approved public-dataset replay; retain dataset/version/provenance, event transforms, expected detections, and safety review with each report. |

## Live-ingestion safety defaults

The authenticated Fluent Bit endpoint already accepts normalized real-collector
telemetry and can process it directly or through Redis Streams. Successful
Fluent Bit accepts now contribute to the ingestion counter in either mode.
This confirms receipt/processing-path instrumentation; it is not proof of
detection efficacy or a delivery SLO.

Alert-created SOAR workflow enqueueing is disabled by default through
`ALERT_CREATED_WORKFLOWS_ENABLED=false`. Leave it disabled for alert-only
testing. Enabling alert-triggered automation requires explicit approval and
workflow review. This switch does not disable manually initiated workflows or
replace existing response-action approval controls.

## Prioritized roadmap

1. **Establish evidence and refresh exports.** Generate current coverage JSON
   and Navigator output from the runtime catalog. Keep claimed, test-referenced,
   and independently evaluated coverage distinct. Resolve the 12
   rule-bearing techniques lacking named test references and review the 2
   intentionally unmapped rules.
2. **Prove telemetry before expanding claims.** Inventory deployed sources by
   environment; validate collection and required-field completeness for
   Windows/Sysmon, Windows Security/PowerShell, Linux auth/syslog/auditd,
   firewall, and web server inputs. Record unassessed techniques as unknown,
   not absent.
3. **Run controlled efficacy evaluations.** Use isolated benign emulations
   and representative benign baselines through normal ingestion. Publish
   per-rule and per-technique metrics with sample thresholds and provenance;
   do not count synthetic smoke tests as validated coverage.
4. **Validate scale and correlation behavior.** Test the full Redis
   Streams-to-alert path under multiple workers, including host routing,
   restart, event lateness, state caps, retries, and delivery latency. Do not
   claim SLO compliance before repeatable measurements.
5. **Operationalize health and tuning.** Configure scheduled source-health
   alerts for deployed sources, review noisy/zero-hit rules and analyst
   feedback on a cadence, and preserve human approval for suppression, rule
   changes, and response actions.
6. **Harden integrations where deployment requires it.** Decide whether
   scheduled TI refresh and fleet-wide quotas are required; implement with
   auditability and the existing privacy and SOAR safety controls.

## Interpretation and limitations

- `Claimed` means a catalog rule maps to an ATT&CK v14.1 technique.
- `Test-referenced` means the catalog names tests and has a configured
  telemetry alternative; it does not mean the test has validated efficacy.
- `Independently validated` requires a reviewed evaluation run and is
  currently zero.
- `Telemetry-unassessed` is unknown, not proof of missing collection.
- No production prevalence, precision, recall, false-positive-rate, or
  end-to-end performance figures are available. Do not infer these from unit
  tests, rule counts, dashboard instrumentation, or synthetic replay.

For phase-specific implementation boundaries, see
[Phase 2 lifecycle](./PHASE2_RULE_LIFECYCLE.md),
[Phase 3 rule pack](./PHASE3_RULE_PACK.md),
[Phase 4 correlation](./PHASE4_CORRELATION.md),
[Phase 5 threat intelligence](./PHASE5_THREAT_INTELLIGENCE.md),
[Phase 6 validation](./PHASE6_VALIDATION.md), and
[Phase 7 operations](./PHASE7_OPERATIONS.md).
