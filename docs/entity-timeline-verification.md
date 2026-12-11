# Entity timeline hardening

## Raw evidence redaction

Raw evidence redaction is always enabled. Default masks cover:

- `password`, `passwd`, `pwd`, `secret`, `token`, `api_key` / `api-key`,
  `authorization`, and `bearer` values in JSON, key/value, header, and command
  line forms, including `-p value` and `--password value`.
- AWS-style `AKIA...` and `ASIA...` access key identifiers.
- PEM private-key blocks.
- Long tokens following the configured secret keywords.

Add deployment-specific field names with the backend setting:

```dotenv
ENTITY_RAW_REDACTION_EXTRA_KEYS=client_secret,session_id,refresh_token
```

The setting accepts at most 32 comma-separated field names containing letters,
numbers, underscores, or hyphens. Restart the backend after changing it. The
service scans at most 1 MiB and returns at most 128 KiB per raw-evidence request.
Individual strings larger than 128 KiB are withheld instead of being fully
serialized; nested structures are capped at 64 levels.
Responses include `redacted`, `redacted_count`, and `truncated`; raw-access audit
records include the event ID and redaction metadata. There is no unredacted-view
mode.

Pattern-based redaction is best-effort, not a guarantee. Unknown encodings,
secrets split across unusual formats, or values that do not follow a recognized
key pattern may remain. Do not treat this as a substitute for access controls,
data minimization, or a formally reviewed redaction policy.

## Rate-limit deployment note

Entity timeline limits (120 event reads and 30 raw-evidence reads per minute)
are in-process. They do not coordinate across multiple API workers or replicas.
For multi-worker deployments, move these counters to a shared store such as
Redis before relying on them as a deployment-wide limit.

## PostgreSQL migration and query verification

Use a disposable PostgreSQL database or a restored test copy for downgrade
testing. The concurrent index migrations are designed not to take a table-wide
write lock, but they scan the event table and can consume substantial I/O,
memory, and CPU. Concurrent index creation can wait for old transactions and
performs validation scans; monitor `pg_stat_progress_create_index` and database
resources while it runs.

From `backend`, with `DATABASE_URL` set to a disposable PostgreSQL test
database. The first downgrade removes the entity timeline indexes created by
`f0b8d2c4a916` and its host-IP follow-up; do not run it against a shared or
production database:

```powershell
python -m alembic upgrade head
python -m alembic current
python -m alembic downgrade e982d7a4c631
python -m alembic upgrade head
```

Run representative plans against populated data, substituting realistic values
and timestamps:

```sql
EXPLAIN (ANALYZE, BUFFERS)
SELECT id
FROM ingested_events
WHERE lower(hostname) = lower('web-01.example.test')
  AND event_time >= now() - interval '24 hours'
  AND event_time < now()
ORDER BY event_time DESC, id DESC
LIMIT 50;
```

```sql
EXPLAIN (ANALYZE, BUFFERS)
SELECT id
FROM ingested_events
WHERE (
   lower(COALESCE(
    normalized_event ->> 'source_ip',
    normalized_event ->> 'src_ip',
    normalized_event ->> 'SourceIp',
    normalized_event ->> 'SourceAddress',
    normalized_event ->> 'SourceNetworkAddress',
    normalized_event ->> 'ClientIp',
    normalized_event ->> 'ip_address',
    normalized_event ->> 'IpAddress',
    normalized_event -> 'fields' ->> 'source_ip',
    normalized_event -> 'fields' ->> 'src_ip',
    normalized_event -> 'fields' ->> 'SourceIp',
    normalized_event -> 'fields' ->> 'SourceAddress',
    normalized_event -> 'fields' ->> 'SourceNetworkAddress',
    normalized_event -> 'fields' ->> 'ClientIp',
    normalized_event -> 'fields' ->> 'IpAddress'
)) = lower('192.0.2.10')
   OR lower(COALESCE(
    normalized_event ->> 'dest_ip',
    normalized_event ->> 'dst_ip',
    normalized_event ->> 'destination_ip',
    normalized_event ->> 'DestinationIp',
    normalized_event ->> 'DestinationAddress',
    normalized_event ->> 'DestinationNetworkAddress',
    normalized_event ->> 'TargetIp',
    normalized_event -> 'fields' ->> 'dest_ip',
    normalized_event -> 'fields' ->> 'dst_ip',
    normalized_event -> 'fields' ->> 'destination_ip',
    normalized_event -> 'fields' ->> 'DestinationIp',
    normalized_event -> 'fields' ->> 'DestinationAddress',
    normalized_event -> 'fields' ->> 'DestinationNetworkAddress',
    normalized_event -> 'fields' ->> 'TargetIp'
)) = lower('192.0.2.10')
   OR lower(COALESCE(
    normalized_event ->> 'host_ip',
    normalized_event ->> 'host_ip_address',
    normalized_event ->> 'id.orig_h',
    normalized_event ->> 'id.resp_h',
    normalized_event -> 'fields' ->> 'host_ip',
    normalized_event -> 'fields' ->> 'host_ip_address',
    normalized_event -> 'fields' ->> 'id.orig_h',
    normalized_event -> 'fields' ->> 'id.resp_h'
)) = lower('192.0.2.10')
)
  AND event_time >= now() - interval '24 hours'
  AND event_time < now()
ORDER BY event_time DESC, id DESC
LIMIT 50;
```

The route also searches each individual source/destination/host-IP field for
compatibility with events that populate multiple aliases; the expression above
checks the three indexed `COALESCE` expressions used for index planning.

```sql
EXPLAIN (ANALYZE, BUFFERS)
SELECT id
FROM ingested_events
WHERE lower(COALESCE(
    normalized_event ->> 'user',
    normalized_event ->> 'user_name',
    normalized_event ->> 'username',
    normalized_event ->> 'User',
    normalized_event ->> 'UserName',
    normalized_event -> 'fields' ->> 'user',
    normalized_event -> 'fields' ->> 'user_name',
    normalized_event -> 'fields' ->> 'username',
    normalized_event -> 'fields' ->> 'User',
    normalized_event -> 'fields' ->> 'UserName',
    normalized_event -> 'fields' ->> 'TargetUserName',
    normalized_event -> 'fields' ->> 'SubjectUserName',
    normalized_event -> 'fields' ->> 'AccountName',
    normalized_event -> 'fields' ->> 'Account Name',
    normalized_event -> 'fields' ->> 'MemberName'
)) IN ('alice', 'corp\alice', 'alice@corp')
  AND event_time >= now() - interval '24 hours'
  AND event_time < now()
ORDER BY event_time DESC, id DESC
LIMIT 50;
```

The route's full user predicate also ORs these normalized fields individually
and, for a bare username, checks domain-qualified `DOMAIN\\user` and
`user@domain` forms. The query above isolates the expression covered by the
user index. Inspect the full route plan as well; suffix matching for a bare
username may not use a B-tree expression index efficiently.

Confirm the plan uses the applicable `ix_ingested_events_*_time_id` index on a
representative data volume. A sequential scan on an empty or tiny test table is
not evidence of an index mismatch. The full IP predicate is an OR across three
indexed expressions, so PostgreSQL may choose the general event-time index
instead when the requested time range is broad and `LIMIT 50` can stop early.
Check both the full route plan and the isolated source, destination, and host-IP
expressions before deciding an index is unused.

For a real timeout check, run the API against the disposable database and hold
an exclusive lock only on that test database. In one terminal:

```powershell
docker compose exec -T postgres psql -U matekk -d cybercore_entity_verify -c "BEGIN; LOCK TABLE ingested_events IN ACCESS EXCLUSIVE MODE; SELECT pg_sleep(15); COMMIT;"
```

While that command is sleeping, send a request to the test API instance in a
second terminal (replace the token and port with the test instance values):

```powershell
curl.exe -i -H "Authorization: Bearer $env:ANALYST_TOKEN" "http://localhost:8002/api/entities/host/host-0001.example.test/events"
```

Expect HTTP 504 after approximately 10 seconds. Never use this lock test on a
shared or production database.

## Disposable verification results

PostgreSQL `16.16` was used in the `uigaps-verify` project with a fresh volume
and 50,000 seeded events.

- Downgrade to `e982d7a4c631` removed the report tables and entity indexes.
- Re-upgrade recreated `f0b8d2c4a916`, `ab84c7d2e610`, and
  `c2d7e8f4a631` successfully.
- Host timeline query used `ix_ingested_events_hostname_time_id`; execution was
  0.319 ms and 50 rows were returned.
- Bare-user lookup used a bitmap event-time scan in this fixture and returned
  5,736 matching rows in 100.310 ms.
- Source-IP lookup used the event-time bitmap index and returned 68 matches in
  110.939 ms.
- Destination-IP lookup used the event-time bitmap index and returned 68 matches
  in 31.610 ms.
- `SET statement_timeout = '10s'; SELECT pg_sleep(11);` was cancelled by
  PostgreSQL with SQLSTATE `57014`.

A live API HTTP lock test was NOT completed because the disposable HTTP timeout
exercise was not wired to hold an exclusive table lock while an endpoint was
requested. Route-level mocked timeout tests cover the HTTP 504 mapping, but
there is no live claim that host graph, entity, search, and audit HTTP requests
each returned 504 in this pass.

## Disposable audit plan and scale risk

The owner-scoped audit listing was also checked in the fresh disposable
PostgreSQL 16.16 `uigaps-evidence` database. It held 10,000 generated audit
rows; the analyst predicate matched 5,000. `EXPLAIN (ANALYZE, BUFFERS)` showed
`Limit -> top-N Sort -> Seq Scan on audit_logs`, with 189 shared-buffer hits,
5,000 rows matched, 5,000 removed by the owner filter, 100 returned, and
3.950 ms execution. The current schema has no timestamp/owner composite index;
this is a small-fixture result, not a scale guarantee. The Phase 6a host graph
document records the other graph aggregate plans from the same disposable
stack.

### Scale risk

On the earlier 50,000-event fixture, source-IP timeline lookup took about
111 ms and bare-user lookup about 100 ms. These are already material costs on a
small test data set and may be slow on the retained 9.6 GB event table. Do not
benchmark against that table as part of this verification. Apply the timeline
indexes only in a monitored maintenance window, then re-check
`EXPLAIN (ANALYZE, BUFFERS)` on a representative restored/production-sized copy
before relying on the plans or expected latency. Concurrent index creation
avoids a table-wide write lock but still scans the table and can consume
substantial I/O, CPU, and temporary storage.

The focused timeout tests added in `test_statement_timeout_mapping.py` inject
SQLSTATE `57014` at each query boundary and assert the standard HTTP 504 body
shape. They are mapping tests, not live lock tests. A live 10-second lock
timeout was previously observed for entity events in a disposable Phase 6
stack; live graph, audit, and search lock-to-504 behavior remains unverified.
