# Phase 7 — Operations and quality

Status: **Complete**

## Dashboard and health checks

`GET /api/detection/operations` provides production-only alert activity, enabled
rules with no hits in the selected window, noisy-rule ranking, source health,
evaluation status, analyst feedback, runtime metrics, and ATT&CK coverage.
Analyst access is required. The dashboard is computed when requested; a
separate scheduled monitor evaluates source health and persists alert
transitions for the Operations page.

Source health inspects the newest 10,000 non-synthetic events received in the
preceding 24 hours. It reports the latest receipt time, events in the last hour,
and completeness of each source's required fields. A source absent from a
truncated sample is `unverified_sample_limit`, not `silent`. A scheduled monitor
checks health every 60 seconds by default and stores active conditions and
transitions for the Operations page. Stale and silent sources raise alerts;
field completeness below the configured threshold raises a degraded-source
alert only after the minimum sample count is reached. Alerts resolve when a
subsequent check is healthy. An unverified sample does not open or resolve an
alert. Transition history is retained for 90 days.

`DETECTION_SOURCE_HEALTH_INTERVAL_SECONDS` accepts 15–3600 seconds.
`DETECTION_SOURCE_MIN_FIELD_COMPLETENESS` defaults to 0.95 and accepts values
in (0, 1]; `DETECTION_SOURCE_MIN_FIELD_SAMPLE_COUNT` defaults to 10 and accepts
1–10,000. The default stale threshold is 15 minutes and can be set with
`DETECTION_SOURCE_STALE_MINUTES` (1–1440). `DETECTION_EXPECTED_SOURCES` should
list only sources deployed in the environment; otherwise an intentionally
unused default source can appear silent.

The Operations page also estimates ingestion delay as backend receipt time
minus the event timestamp. `DETECTION_INGESTION_DELAY_WARNING_SECONDS` defaults
to 30 seconds and accepts values from 1 to 3600. A delayed status uses the
95th-percentile delay among events received in the preceding hour, so a resolved
backlog or clock correction is not masked by older events in the 24-hour sample.
The page also reports 24-hour delay percentiles for context. A delayed status is
a warning derived from sampled events, not a direct Fluent Bit process heartbeat;
negative delays are counted as clock-skew samples and excluded from the latency
percentiles.

The noisy-rule list includes only rules with production alerts or false-positive
feedback in the selected window. Feedback is ranked before alert volume. A
zero-hit rule is listed separately and is not classified as noisy merely
because it is enabled.

## Feedback, tuning, and audit

Analysts can submit true-positive or false-positive feedback with a required
reason. Synthetic alerts are rejected. False positives enter a review queue;
review and submission are audited, and feedback never automatically disables
or suppresses a rule. Rule state changes remain environment-scoped and use the
existing lifecycle audit/history.

## Coverage and validation status

The current runtime catalog is evaluated against the pinned ATT&CK Enterprise
v14.1 reference. The working-tree snapshot dated 2026-11-27 is:

| Measure | Current result |
|---|---:|
| Sigma YAML files in the validator catalog | 525 (473 curated + 52 converted) |
| Unique exported runtime coverage rules | 523 |
| Exported rules mapped to a valid v14.1 technique | 523 |
| Exported rules without a valid mapping | 0 |
| Techniques with any mapped rule | 384 / 625 |
| In-scope techniques with a mapped rule (claimed) | 378 / 625 |
| Techniques with a rule, named test reference, and configured telemetry | 321 / 625 |
| Partial catalog/test/telemetry coverage | 57 |
| In-scope gaps | 167 |
| Techniques explicitly out of telemetry scope | 80 |
| Techniques independently validated by a reviewed evaluation run | 0 / 625 |
| Techniques marked telemetry-unassessed | 166 |
| Rule-bearing techniques without named test references | 0 |
| Sigma validator errors | 0 |
| Rules runnable in checked-in profiles | Default 436; Windows lab 248; Linux 55 |

The 384 rule-bearing techniques include six explicitly out-of-scope mappings;
the in-scope claimed count is therefore 378. Two validator-only numeric IDs,
`9215` and `9301`, are not members of the exported 523-rule coverage inventory.

The 321 covered techniques are catalog-level evidence: every exported rule
has named positive and benign-negative fixture references and at least one
configured telemetry alternative is present. This does not establish detection
efficacy. No representative, labeled, non-synthetic dataset has produced
per-rule or per-technique precision, recall, false-positive rate, or
time-to-detect metrics. The Phase 6 synthetic ingestion smoke test is not
efficacy evidence. Coverage JSON, the Navigator layer, and the after-state CSV
are regenerated from the current runtime catalog and checked-in profiles; the
Phase 1 baseline remains the historical comparison. See the [Detection
Capability Gap Register](./DETECTION_GAP_REGISTER.md) for the ranked gap
inventory, evidence requirements, and roadmap.

## Supported source-health identifiers

`DETECTION_EXPECTED_SOURCES` accepts the source IDs registered by the
collectors and ingestion normalizers:

- `windows-events`, `windows-security`, `windows-sysmon`,
  `windows-powershell`, `windows-system`, `windows-silketw`, and
  `windows-defender`
- `linux-auth` and `linux-auditd`
- `ndr-suricata` and `ndr-zeek`
- `aws-cloudtrail` and `m365-audit`
- `yara`

Configure only identifiers deployed in the target environment.

## Runtime metrics and performance limits

Runtime measurements are process-local. Synthetic events are excluded. The
dashboard reports detection-evaluation EPS over the preceding 60 seconds,
latency percentiles over up to 10,000 retained production evaluation samples,
and a shallow estimate of in-memory correlation state. Metrics are neither
aggregated across workers nor persisted. The state estimate is not worker RSS,
and the latency measurement does not include ingestion, alert delivery, or
downstream SOAR processing.

| Performance target | Status |
|---|---|
| Sustained 5,000 events/sec | Not met; a 100,000-record synthetic API-ingress run reached 2,140 events/sec (99,999 accepted, 1 rejected). |
| Rule evaluation p99 below 50 ms | Instrumented, not certified under representative load |
| Worker state below 2 GB | Not measured as process memory; only bounded state counts and shallow estimate reported |
| Alert delivery below 5 seconds | Not measured end to end |
| Slow-query/lock audit | No lock waits; the cumulative post-run `pg_stat_statements` snapshot had 12 query patterns over 1 second max. Event inserts peaked at 40.6 seconds and retention deletes at 37.1 seconds. |
| Free-text event search | Selective `EXPLAIN` used the partition-local `pg_trgm` GIN index on populated partitions. |

The synthetic run's Redis event streams drained to zero pending and zero lag,
and Redis memory remained below 7 MB of the 350 MB limit. The run did not meet
the 5,000-events/sec target, and the slow-query results require follow-up.
Throughput, rule-evaluation latency, worker memory, and alert-delivery targets
remain unclaimed until a production-like test measures the full Redis
Streams-to-alert path. Current state caps and process-local metrics are
documented in [PHASE4_CORRELATION.md](./PHASE4_CORRELATION.md).

## Verified behavior

Focused operations tests cover synthetic-event exclusion, source-health
sampling and missing-field counts, dashboard noisy-rule ranking, feedback
handling, and evaluation verification. The backend test suite is the regression
gate. The latest workspace run completed with 1,279 passed and 2 skipped in
16m 51s. The Sigma catalog validator
checked 525 YAML files with zero errors. These are regression and
catalog-integrity results, not independent evidence of detection efficacy;
they do not change the validated-coverage count above.

## Next-quarter roadmap

1. Establish reviewed Windows/Sysmon and Linux/auditd collection baselines,
   configure expected sources per environment, and add alerts for stale sources
   and required-field degradation.
2. Run isolated, labeled benign and ATT&CK-aligned evaluations through the
   normal ingestion path; publish per-rule and per-technique TP/FP/FN,
   precision, recall, and time-to-detect with sample counts.
3. Add a representative multi-worker load test for Redis Streams, database
   persistence, rule evaluation, alert delivery, and worker RSS; gate releases
   against the stated SLOs only after baselines are reliable.
4. Refresh the coverage and Navigator exports from the current catalog while
   retaining the original Phase 1 baseline as a historical comparison.
5. Review the false-positive tuning queue and zero-hit rules on a scheduled
   cadence; preserve analyst approval and rule-change audit history.
