# Phase 7 — Operations and quality

Status: **Complete**

## Dashboard and health checks

`GET /api/detection/operations` provides production-only alert activity, enabled
rules with no hits in the selected window, noisy-rule ranking, source health,
evaluation status, analyst feedback, runtime metrics, and ATT&CK coverage.
Analyst access is required. The dashboard is computed when requested; a
separate scheduled monitor evaluates source health and persists alert
transitions for the Operations page.

Source health inspects up to 10,000 non-synthetic events received in the
preceding 24 hours, with recent events sampled separately per channel so a
high-volume source cannot crowd lower-volume channels out of the health sample.
It reports the latest receipt time, events in the last hour, and completeness
of each source's required fields. A source absent from a truncated sample is
`unverified_sample_limit`, not `silent`. A scheduled monitor checks health every
60 seconds by default and stores active conditions and transitions for the
Operations page. Stale and silent sources raise alerts; field completeness
below the configured threshold raises a degraded-source alert only after the
minimum sample count is reached. Alerts resolve when a subsequent check is
healthy. An unverified sample does not open or resolve an alert. Transition
history is retained for 90 days.

`DETECTION_SOURCE_HEALTH_INTERVAL_SECONDS` accepts 15–3600 seconds.
`DETECTION_SOURCE_MIN_FIELD_COMPLETENESS` defaults to 0.95 and accepts values
in (0, 1]; `DETECTION_SOURCE_MIN_FIELD_SAMPLE_COUNT` defaults to 10 and accepts
1–10,000. The default stale threshold is 15 minutes and can be set with
`DETECTION_SOURCE_STALE_MINUTES` (1–1440). `DETECTION_EXPECTED_SOURCES` should
list only sources deployed in the environment; otherwise an intentionally
unused default source can appear silent.

The Operations page also estimates ingestion delay as backend receipt time
minus the event timestamp. `DETECTION_INGESTION_DELAY_WARNING_SECONDS` defaults
to 30 seconds and accepts values from 1 to 3600. Per-source delay percentiles
and delayed status use valid event timestamps from the most recent hour of
backend receipts in the bounded sample; an old buffered backlog therefore
doesn't keep a recovered source delayed for the full 24-hour lookback. Host
counts and event volumes still use the full bounded 24-hour sample. A delayed
status is a warning derived from sampled events, not a direct Fluent Bit process
heartbeat; negative delays are counted as clock-skew samples and excluded from
the latency percentiles.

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

The merged runtime catalog was regenerated on **2026-12-04** against the
pinned ATT&CK Enterprise v14.1 reference. In-scope excludes techniques marked
not applicable.

| Measure | Current result |
|---|---:|
| ATT&CK catalog techniques | 625 |
| Not applicable / out of scope | 80 |
| In-scope techniques | 545 |
| Exported runtime rule IDs mapped to valid v14.1 techniques | 766 |
| Exported rules without a valid mapping | 0 |
| Rule-mapped techniques (claimed) | 540 / 545 |
| Test-referenced: rule + named test + compatible configured telemetry | 492 / 545 |
| Independently validated by a reviewed evaluation run | 0 / 545 |
| In-scope techniques marked telemetry-unassessed | 0 |
| Rule-bearing techniques without named test references | 0 |
| Validator inventory | 768 total: 716 curated Sigma YAML + 52 converted; 0 errors |
| Runnable checked-in profiles | Default 686; Windows lab 257; Linux 55; NDR 20; cloud 14; YARA 5; Windows ETW 3; threat intel 1 |

Rule-mapped means at least one valid ATT&CK rule mapping. Test-referenced means
the rule has named test references and at least one compatible telemetry
alternative is configured. Neither proves tests passed, live collection, or
detection efficacy. No representative, labeled, non-synthetic dataset has
produced per-rule or per-technique precision, recall, false-positive rate, or
time-to-detect metrics. The Phase 6 synthetic ingestion smoke test is not
efficacy evidence. The two validator-only numeric IDs `9215` and `9301` are
not included in the exported coverage inventory. For API compatibility,
`summary.covered` and `summary.validated_covered` alias the test-referenced
count; new consumers should use `summary.test_referenced_covered`. The Phase 1
baseline remains historical. See the [Detection Capability Gap Register](./DETECTION_GAP_REGISTER.md)
for evidence requirements and roadmap.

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
gate. Recorded validation runs include 1,177 and 1,279 passed tests, with 2
skipped; a frontend production build passed, and the rule/Sigma validators
reported zero errors in their respective catalogs (767 entries and 525 YAML
files). These are regression and catalog-integrity results, not independent
evidence of detection efficacy;
they do not change the independently validated count above.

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
