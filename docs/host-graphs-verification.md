# Host Graphs verification

## Phase 6b Step 0 status

- Live browser smoke: completed against the disposable `uigaps-verify` stack with a seeded host and demo analyst token. Host inventory returned one live host with 17,279 events in 24 hours and 500 seeded alerts.
- Disposable PostgreSQL 16: completed with PostgreSQL 16.16 and 50,000 synthetic events. Query plans and statement timeout behavior are recorded below.
- Browser PNG testing: NOT POSSIBLE in this pass. No browser automation package or desktop browser tool was available for export rendering.

Phase 6a does not add or apply a database migration. Do not run these checks against the retained 9.6 GB event database: use a disposable PostgreSQL database populated with representative data. All graph/event aggregations are scoped to one hostname and a selected time window (at most 30 days); host-list activity is scoped to the current page and the last 24 hours. Event payloads are aggregated in SQL and are not loaded into Python. Process chart values contain executable basenames only (no paths or command-line arguments); alert summaries are length-limited and passed through the existing Phase 5 text-redaction rules.

## Query-plan checks

Run the following against the disposable PostgreSQL database after loading the existing Phase 5 entity-timeline indexes. Replace the sample host and timestamps with values that have representative event volume. A small database may correctly choose a sequential scan, so validate against a representative data volume.

```sql
EXPLAIN (ANALYZE, BUFFERS)
SELECT source_type, count(*)
FROM ingested_events
WHERE lower(hostname) = 'web-01.example.test'
  AND event_time >= now() - interval '24 hours'
  AND event_time < now()
  AND synthetic = false
GROUP BY source_type;

EXPLAIN (ANALYZE, BUFFERS)
SELECT regexp_replace(
         regexp_replace(
           coalesce(normalized_event ->> 'process_name',
                    normalized_event -> 'fields' ->> 'Image',
                    ocsf_event -> 'process' ->> 'name'),
           '^.*[\\/]+', ''),
         '\s+.*$', '') AS process_name,
       count(*)
FROM ingested_events
WHERE lower(hostname) = 'web-01.example.test'
  AND event_time >= now() - interval '24 hours'
  AND event_time < now()
  AND synthetic = false
GROUP BY process_name
ORDER BY count(*) DESC
LIMIT 10;

EXPLAIN (ANALYZE, BUFFERS)
SELECT coalesce(normalized_event ->> 'source_ip',
                normalized_event -> 'fields' ->> 'SourceIp',
                ocsf_event -> 'src_endpoint' ->> 'ip') AS source_ip,
       count(*)
FROM ingested_events
WHERE lower(hostname) = 'web-01.example.test'
  AND event_time >= now() - interval '24 hours'
  AND event_time < now()
  AND synthetic = false
GROUP BY source_ip
ORDER BY count(*) DESC
LIMIT 10;

EXPLAIN (ANALYZE, BUFFERS)
SELECT coalesce(normalized_event ->> 'destination_port',
                normalized_event -> 'fields' ->> 'DestinationPort',
                ocsf_event -> 'dst_endpoint' ->> 'port') AS destination_port,
       count(*)
FROM ingested_events
WHERE lower(hostname) = 'web-01.example.test'
  AND event_time >= now() - interval '24 hours'
  AND event_time < now()
  AND synthetic = false
GROUP BY destination_port
ORDER BY count(*) DESC
LIMIT 10;
```

Confirm the event queries can use `ix_ingested_events_hostname_time_id` (an index scan or bitmap index scan), report actual rows and shared buffers, and check that work stays proportional to the host/time slice rather than the whole event table. Process/IP/port values are extracted from JSON after the hostname/time restriction and are not individually indexed by this phase. Alert aggregates use the alert table, not event payload rows.

## Statement-timeout check

The API sets PostgreSQL `statement_timeout` to 10 seconds for graph and host-list aggregate statements. On the disposable database, confirm the database behavior:

```sql
SET statement_timeout = '10s';
SELECT pg_sleep(11);
```

The statement should be cancelled with SQLSTATE `57014`. Then run the backend against the same disposable database and request a graph for a deliberately expensive, representative 30-day host query; the HTTP response should be `504`, not an empty or cached success. Do not add a production-only sleep hook to force this test.

## Lock and deployment notes

No new index is created by Phase 6a, so this phase has no index-build lock or concurrent-index migration to apply. Existing Phase 5 index builds must still follow their own documented concurrent-build procedure. The graph cache is bounded (256 entries), process-local, keyed by hostname/range/top-N and analyst identity/roles, and expires after `HOST_GRAPH_CACHE_TTL_SECONDS` (default 30, capped at 300 seconds). It is not shared across workers. Host graph and host inventory reads reuse the existing per-process entity-read rate limit (120 reads per principal per minute); this is not effective across multiple workers, so use a shared store such as Redis if deployment-level enforcement is needed.

The collector/agent and network-neighbor inventories are merged in application memory; large event volumes remain in SQL. Host inventory sparkline queries are limited to one paginated page (at most 100 host identities) and 24 hours. The port-scan hint is only an investigative cue based on distinct destination-port count for the top source IPs, not an alert or a verdict.

Record PostgreSQL version, dataset size, query plans, execution times, buffers, and whether the HTTP timeout returned `504` before treating performance as verified. No large-volume PostgreSQL benchmark is implied by the SQLite unit tests.

## Disposable verification results

PostgreSQL `16.16` was used in the `uigaps-verify` project with a fresh named
volume. The data set contained 50,000 ingested events and 500 alerts. The
`e982d7a4c631` downgrade removed report tables and entity indexes; re-upgrade
recreated `f0b8d2c4a916`, `ab84c7d2e610`, and `c2d7e8f4a631` successfully.

Observed plans:

- Host source aggregate: bitmap heap scan using `ix_ingested_events_event_time`,
  17,219 matching rows, 19.498 ms execution.
- Host timeline: index scan using `ix_ingested_events_hostname_time_id`,
  50 returned rows, 0.319 ms execution.
- Source-IP timeline: bitmap heap scan using `ix_ingested_events_event_time`,
  68 matching rows, 110.939 ms execution.
- Destination-IP timeline: bitmap heap scan using `ix_ingested_events_event_time`,
  68 matching rows, 31.610 ms execution.
- Bare-user timeline: bitmap heap scan using `ix_ingested_events_event_time`,
  5,736 matching rows, 100.310 ms execution.

Live host inventory returned one seeded host with a 24-hour event count of
17,279. The host graph returned `totalEvents=17279`, `totalAlerts=500`,
`hasTelemetry=true`, and `hostKnown=true`. These timings are disposable-fixture
results, not large-volume production benchmarks.

Database statement timeout was confirmed:

```text
SET statement_timeout = '10s';
SELECT pg_sleep(11);
ERROR: canceling statement due to statement timeout
```

A live HTTP lock test that proves 504 for host graphs/entity/search/audit was not
completed in this pass. Route-level mapping and mocked timeout tests remain the
available evidence for HTTP 504 behavior.

## Additional disposable aggregate plans

The following plans were captured in a fresh `uigaps-evidence` PostgreSQL
16.16 stack. It contained 50,000 non-synthetic events spread evenly over three
hosts (16,666 for `web-01.example.test`), 500 alerts (166 for that host), and
10,000 audit rows. All rows were generated for this disposable fixture. The
queries used a 24-hour window. No existing project database, and specifically
not the retained 9.6 GB database, was queried.

Plan summaries from `EXPLAIN (ANALYZE, BUFFERS)`:

| Aggregate | Plan shape | Rows examined/returned | Shared buffers | Execution |
|---|---|---:|---:|---:|
| Event severity/source buckets | `HashAggregate` over `Seq Scan ingested_events`; 33,334 rows filtered out | 16,666 input / 60 groups | 3,847 hits | 104.823 ms |
| Alert severity buckets | `GroupAggregate` over `Seq Scan alerts` + sort | 166 input / 4 groups | 24 hits | 0.679 ms |
| Top processes | `HashAggregate` + sort over `Seq Scan ingested_events` | 16,666 input / 5 groups | 3,853 hits | 64.319 ms |
| Top source IPs with distinct destination-port count | `GroupAggregate` over `Gather Merge` / `Parallel Seq Scan` | 16,666 input / 250 groups | 3,921 hits; no temp spill | 72.379 ms |
| Top destination ports | `HashAggregate` over `Bitmap Heap Scan`, using `ix_ingested_events_hostname_time_id` | 16,666 input / 10,000 groups | 2,285 hits; index scan read 361 blocks | 49.053 ms |
| Alert timeline | `Sort` + `Limit` over `Seq Scan alerts` | 166 rows | 18 hits | 0.358 ms |
| Host/source-type count (earlier query) | `HashAggregate` over `Seq Scan ingested_events` | 16,666 input / 4 groups | 3,847 hits | 28.056 ms |
| Owner-scoped audit listing | `Limit` + top-N heapsort over `Seq Scan audit_logs` | 5,000 matched / 100 returned | 189 hits | 3.950 ms |

These are query-plan measurements, not an API throughput benchmark. Several
aggregates intentionally scan the matching event payloads because their
grouping expressions are extracted from JSON and are not indexed. The alert
table has no host/time index, so its small-fixture queries use sequential scans.

An initial disposable trial placed all 50,000 events on one host. It chose
sequential scans for the event aggregates: severity/source buckets 246.680 ms,
processes 143.965 ms, top source IPs plus distinct ports 306.486 ms (external
sort, 9,656 KiB temporary disk, 1,207 blocks read/1,209 written), and top
destination ports 120.054 ms. Alert severity/timeline took 0.560/0.482 ms,
host/source-type count took 29.709 ms, and audit took 4.553 ms. The fixture was
then reshaped across three hosts; the table above is the selective-host result.
Both trials reinforce that these timings depend on data distribution and plan
selection.
