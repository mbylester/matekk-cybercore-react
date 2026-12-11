# Ingest pipeline hardening

This log tracks the fixes for the 2026-12-11 audit of the Fluent Bit → API →
Redis Streams → worker → PostgreSQL pipeline. Each batch ships as its own PR
into `bry`. Item numbers refer to the audit list.

| Batch | PR | Items | Status |
|---|---|---|---|
| 0. Redis memory backpressure | #3 | 1, 21 | open |
| 1. Redis queue reliability | this PR | 3, 11, 17, 18, 19, 20 | open |

---

## Batch 0: Redis memory backpressure (PR #3)

**Problem.** Redis had no `maxmemory`, and ingest only reported the queue as
full at 4,000 messages, which can be many GB of data. Redis was OOM-killed and
lost events that Fluent Bit had already sent.

**Changes**
- Redis runs with `--maxmemory 350mb --maxmemory-policy noeviction`.
- `_event_queue_is_full` gates on `used_memory / maxmemory >= 0.8`
  (`REDIS_QUEUE_FULL_MEMORY_RATIO`). When Redis reports no limit, it falls back
  to the message count.
- Event batches over 1 KiB are stored zlib-compressed
  (`REDIS_EVENT_PAYLOAD_COMPRESSION=true`). `raw_event` is kept.

**Rollout.** `docker compose up -d redis api`. Messages queued before the
deploy have no `payload_encoding` field and are read as before.

**Verify.** `redis-cli CONFIG GET maxmemory` returns `367001600`. Under load,
`/api/events/fluent-bit` returns 503 `Redis queue is full` before
`used_memory` reaches the limit, and Fluent Bit logs retries instead of
dropping records.

---

## Batch 1: Redis queue reliability

**Problems (audit items)**
- 3: A failed message was re-added at once with no delay, so a 5-second
  database restart burned through every retry and sent healthy events to the DLQ.
- 11: Each ingest request made several Redis round trips (ping with retries,
  consumer-group trim scan, XLEN, and a ping before every chunk). A hung Redis
  held request threads for 30s or more (10s socket timeout × retries).
- 17: Dead-letter streams were never trimmed.
- 18: Pending-message recovery reclaimed entries idle for only 1s, so a slow
  batch could be processed twice. Recovery errors were swallowed with no log.
- 19: Heartbeat writes. Already fixed on `bry`: the heartbeat runs on its own
  15s thread, not once per message. No change needed.
- 20: An AOF rewrite forks Redis, and copy-on-write can double memory inside
  the 512 MB container.

**Changes**
- Worker (`run_event_queue_worker`): transient errors (database or Redis
  connection lost, pool timeout) are retried in place with backoff
  `0.5, 1, 2, 4, 8` s (`REDIS_TRANSIENT_RETRY_DELAYS`). If the error persists,
  the message stays pending: it is not acked, it is not counted as an attempt,
  and it never reaches the DLQ. The worker stops pulling new work until
  recovery succeeds. Data errors keep the old retry-then-DLQ path.
- Recovery reclaims entries idle for 60s (`REDIS_RECOVERY_MIN_IDLE_MS`), and
  its failures are logged with a stack trace.
- DLQ is trimmed to `REDIS_DLQ_MAXLEN` (default 10,000) on every dead-letter write.
- Redis client: socket timeout 5s (`REDIS_SOCKET_TIMEOUT`, always above
  `REDIS_BLOCK_MS`), no retry on timeout. `ping_redis` stops after a timeout
  instead of retrying.
- Ingest path: one ping per request, no ping per chunk, two publish attempts
  instead of three. The consumer-group trim scan runs only for the
  message-count fallback (the worker trims anyway).
- Redis container: `mem_limit` 768m (350mb data plus rewrite headroom),
  `auto-aof-rewrite-min-size 64mb`.

**Rollout.** `docker compose up -d redis api`. No data migration. The new env
vars are optional; the defaults are shown above.

**Verify.**
- Stop Postgres for about 10s while ingesting. The API logs
  `Transient error ... retrying`, and `redis-cli XLEN matekk:events:dlq` does
  not grow. After Postgres returns, the backlog drains.
- `docker stats` for redis stays under 768m during `BGREWRITEAOF`.
- New tests: `tests/test_redis_stream.py` (backoff, pending on outage, DLQ cap,
  error classification).
