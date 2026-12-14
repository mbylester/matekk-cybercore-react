import time

import fakeredis
import pytest

from app.queue.redis_stream import (
    EventQueue,
    RedisStreamQueue,
    StreamMessage,
    event_queue_shard_index,
    get_event_queue_for_host,
    get_event_queue,
    process_event_batch,
    run_event_queue_worker,
)


@pytest.fixture
def fake_client():
    return fakeredis.FakeRedis(decode_responses=True)


def test_host_shard_assignment_is_stable_and_case_insensitive(monkeypatch, fake_client):
    import app.queue.redis_stream as redis_stream

    monkeypatch.setattr(redis_stream, "EVENT_QUEUE_SHARD_COUNT", 4)

    first = event_queue_shard_index("Windows-Host", 4)
    assert first == event_queue_shard_index(" windows-host ", 4)
    queue = get_event_queue_for_host("Windows-Host", client=fake_client)

    assert queue.name == f"{redis_stream.STREAM_PREFIX}:events:shard:{first}"


def test_publish_and_consume_round_trip(fake_client):
    queue = RedisStreamQueue("events", client=fake_client, group="g", consumer="c1")
    queue.ensure_group("g")

    message_id = queue.publish({"hello": "world", "count": 3}, priority="high")

    messages = queue.consume(group="g", consumer="c1", count=10, block_ms=0)

    assert len(messages) == 1
    assert messages[0].id == message_id
    assert messages[0].payload == {"hello": "world", "count": 3}
    assert messages[0].fields["priority"] == "high"
    assert messages[0]["payload"]["hello"] == "world"

    assert queue.ack("g", messages[0].id) == 1


def test_large_payload_is_compressed_and_decoded_compatibly(fake_client):
    queue = RedisStreamQueue("events", client=fake_client, group="g", consumer="c1")
    queue.ensure_group("g")
    payload = {"events": [{"raw_event": {"message": "x" * 10000}}]}

    message_id = queue.publish(payload)
    stored = fake_client.xrange(queue.stream.name, min=message_id, max=message_id)[0][1]
    message = queue.consume(group="g", consumer="c1", count=1, block_ms=0)[0]

    assert stored["payload"].startswith("__MATEKK_ZLIB1__:")
    assert len(stored["payload"]) < 200
    assert message.payload == payload


def test_consumer_group_distributes_messages(fake_client):
    queue = RedisStreamQueue("tasks", client=fake_client, group="workers", consumer="c1")
    queue.ensure_group("workers")

    ids = [queue.publish({"task": i}) for i in range(3)]

    first = queue.consume(group="workers", consumer="worker-a", count=2, block_ms=0)
    second = queue.consume(group="workers", consumer="worker-b", count=2, block_ms=0)

    assert {m.id for m in first + second} == set(ids)
    assert len(first) + len(second) == 3


def test_plain_stream_read_updates_cursor(fake_client):
    stream_name = "plain-stream"
    queue = RedisStreamQueue(stream_name, client=fake_client)

    queue.publish("first")
    queue.publish("second")

    first_read = queue.consume(count=1, block_ms=0)
    second_read = queue.consume(count=1, block_ms=0)

    assert len(first_read) == 1
    assert len(second_read) == 1
    assert first_read[0].id != second_read[0].id
    assert first_read[0].payload == "first"
    assert second_read[0].payload == "second"


def test_dead_letter_handling(fake_client):
    queue = RedisStreamQueue("tasks", client=fake_client, group="g", consumer="c1", max_retries=0)
    queue.ensure_group("g")

    queue.publish({"task": "fail"})
    messages = queue.consume(group="g", consumer="c1", count=10, block_ms=0)
    assert len(messages) == 1

    result = queue.handle_failure(messages[0], RuntimeError("boom"), group="g", max_attempts=0)
    assert result == "dead_lettered"
    assert queue.dlq_length() == 1

    dlq_messages = queue.dlq_stream.read(count=10, block=0)
    assert len(dlq_messages) == 1
    assert dlq_messages[0].fields["dead_letter_reason"] == "boom"


def test_retry_requeues_message(fake_client):
    queue = RedisStreamQueue("tasks", client=fake_client, group="g", consumer="c1", max_retries=2)
    queue.ensure_group("g")

    queue.publish({"task": "retry"})
    messages = queue.consume(group="g", consumer="c1", count=10, block_ms=0)
    assert len(messages) == 1
    job_id = messages[0].fields["_queue_job_id"]

    result = queue.handle_failure(messages[0], ValueError("temporary"), group="g", max_attempts=2)
    assert result == "retried"
    assert queue.length() == 1
    assert fake_client.xpending(queue.stream.name, "g")["pending"] == 1


def test_transient_retry_waits_for_backoff_deadline(fake_client):
    queue = RedisStreamQueue("tasks", client=fake_client, group="g", consumer="c1")
    queue.ensure_group("g")
    queue.publish({"task": "retry"})
    message = queue.consume(group="g", consumer="c1", count=1, block_ms=0)[0]

    assert queue.handle_failure(
        message, TimeoutError("database temporarily unavailable"), group="g"
    ) == "retried"
    assert queue.retry_is_ready(message) is False

    retry_key = f"{message.stream}:retry-at:{message.id}"
    fake_client.set(retry_key, "0")
    assert queue.retry_is_ready(message) is True
    assert fake_client.get(retry_key) is None


def test_safe_trim_preserves_unread_and_pending_messages(fake_client):
    queue = RedisStreamQueue("events", client=fake_client, group="g", consumer="c1", maxlen=2)
    queue.ensure_group("g", start_id="0-0")

    ids = [queue.publish({"i": i}) for i in range(5)]
    assert queue.length() == 5

    # No pending records yet: the consumer has not read the backlog. Trimming
    # must leave those unread records intact.
    queue.stream.safe_trim(maxlen=2, group="g")
    assert [message.id for message in queue.stream.read(count=10, block=0)] == ids

    consumed = queue.consume(group="g", consumer="c1", count=1, block_ms=0)
    assert len(consumed) == 1
    queue.stream.safe_trim(maxlen=2, group="g")
    pending_ids = [entry["message_id"] for entry in queue.stream.pending_range("g", count=10)]
    assert consumed[0].id in pending_ids
    assert queue.length() == 5


def test_safe_trim_respects_the_slowest_consumer_group(fake_client):
    queue = RedisStreamQueue("events", client=fake_client, group="fast", maxlen=2)
    queue.ensure_group("fast", start_id="0-0")
    ids = [queue.publish({"i": i}) for i in range(5)]
    queue.ensure_group("slow", start_id="0-0")

    fast_batch = queue.consume(group="fast", consumer="fast-1", count=5, block_ms=0)
    assert [message.id for message in fast_batch] == ids
    queue.ack("fast", *(message.id for message in fast_batch))

    queue.stream.safe_trim(maxlen=2)

    assert [message.id for message in queue.stream.read(count=10, block=0)] == ids


def test_safe_trim_keeps_entries_when_no_consumer_group_exists(fake_client):
    queue = RedisStreamQueue("events", client=fake_client, maxlen=2)
    ids = [queue.publish({"i": i}) for i in range(5)]

    queue.stream.safe_trim(maxlen=2)

    assert [message.id for message in queue.stream.read(count=10, block=0)] == ids


def test_pending_recovery_reclaims_idle_message(fake_client):
    queue = RedisStreamQueue("events", client=fake_client, group="g", consumer="c1")
    queue.ensure_group("g")

    queue.publish({"hello": "world"})
    consumed = queue.consume(group="g", consumer="c1", count=10, block_ms=0)
    assert len(consumed) == 1

    time.sleep(0.02)
    start, recovered = queue.recover_pending(
        group="g", consumer="c2", min_idle_time=0, count=10, start_id="0-0"
    )

    assert len(recovered) == 1
    assert recovered[0].id == consumed[0].id


def test_claim_reclaims_message_with_redis_message_id_list(fake_client):
    queue = RedisStreamQueue("events", client=fake_client, group="g", consumer="c1")
    queue.ensure_group("g")

    queue.publish({"hello": "world"})
    consumed = queue.consume(group="g", consumer="c1", count=1, block_ms=0)

    claimed = queue.stream.claim("g", "c2", 0, consumed[0].id)

    assert len(claimed) == 1
    assert claimed[0].id == consumed[0].id
    assert claimed[0].payload == {"hello": "world"}


def test_evidence_retention_worker_reclaims_pending_task(monkeypatch):
    import app.main as main

    message = type(
        "Message",
        (),
        {"id": "1-0", "payload": {"job_type": "purge_expired_evidence"}},
    )()

    class StopAfterOneIteration:
        calls = 0

        def is_set(self):
            self.calls += 1
            return self.calls > 1

        def wait(self, _timeout):
            return False

    class FakeQueue:
        recoveries = 0
        acknowledgements = []

        def ensure_group(self, **_kwargs):
            pass

        def recover_pending(self, **_kwargs):
            self.recoveries += 1
            if self.recoveries == 1:
                return "0-0", [message]
            return "0-0", []

        def retry_is_ready(self, _message):
            return True

        def consume(self, **_kwargs):
            return []

        def ack(self, group, message_id):
            self.acknowledgements.append((group, message_id))

        def handle_failure(self, *_args, **_kwargs):
            raise AssertionError("valid pending maintenance task should succeed")

    queue = FakeQueue()
    purged = []
    monkeypatch.setattr(main, "get_event_queue", lambda **_kwargs: queue)
    monkeypatch.setattr(main, "purge_expired_evidence", lambda: purged.append(True))
    monkeypatch.setattr(main, "record_job", lambda *_args: None)

    main._run_evidence_retention_worker(StopAfterOneIteration())

    assert queue.acknowledgements == [("matekk-maintenance", "1-0")]
    assert purged == [True]


def test_event_queue_enqueue_and_process(fake_client, monkeypatch):
    import app.repositories.database as database
    from app.services import detection_engine

    persisted = []
    monkeypatch.setattr(detection_engine, "match_event_indicators", lambda _event: [])
    monkeypatch.setattr(detection_engine.rule_repository, "get_states", lambda *_args: {})
    monkeypatch.setattr(detection_engine, "is_alert_suppressed", lambda *_args: False)
    monkeypatch.setattr(
        database,
        "persist_queue_message",
        lambda *args: persisted.append(args) or True,
    )

    queue = get_event_queue(client=fake_client, group="g", consumer="c1")
    queue.ensure_group("g")

    message_id = queue.enqueue_batch(
        "agent-1", "host-1", [{"source": "log", "platform": "linux", "log": "Failed password for root from 192.0.2.1"}]
    )
    assert message_id

    messages = queue.consume(group="g", consumer="c1", count=10, block_ms=0)
    assert len(messages) == 1

    result = process_event_batch(messages[0])
    assert result["received"] == 1
    assert result["alerts"] == 1
    assert result["agent_id"] == "agent-1"
    assert len(persisted) == 1
    assert len(persisted[0][3]) == 1
    assert len(persisted[0][4]) == 1
    assert persisted[0][4][0]["threat_intel_matches"] == []

    assert queue.ack("g", messages[0].id) == 1


def test_redelivered_queue_message_reuses_per_event_idempotency_tokens(monkeypatch):
    import app.repositories.database as database
    from app.services import detection_engine

    tokens = []
    monkeypatch.setattr(
        detection_engine,
        "analyze",
        lambda _batch, _event, **kwargs: tokens.append(kwargs["idempotency_key"]) or 0,
    )
    monkeypatch.setattr(database, "persist_queue_message", lambda *_args: True)
    message = StreamMessage(
        id="1710000000000-0",
        stream="matekk:events",
        fields={"_queue_job_id": "stable-job-id"},
        payload={
            "agent_id": "agent-1",
            "hostname": "host-1",
            "events": [{"source": "log", "log": "one"}, {"source": "log", "log": "two"}],
        },
    )

    process_event_batch(message, save_events=False, touch_agent=False)
    process_event_batch(message, save_events=False, touch_agent=False)

    assert tokens == [
        "stable-job-id:0",
        "stable-job-id:1",
        "stable-job-id:0",
        "stable-job-id:1",
    ]


def test_queue_processing_persists_event_id_and_synthetic_flag(fake_client, monkeypatch):
    import app.repositories.database as database
    from app.services import detection_engine

    monkeypatch.setattr(detection_engine, "match_event_indicators", lambda _event: [])
    monkeypatch.setattr(detection_engine.rule_repository, "get_states", lambda *_args: {})
    monkeypatch.setattr(detection_engine, "is_alert_suppressed", lambda *_args: False)
    persisted = []
    monkeypatch.setattr(
        database,
        "persist_queue_message",
        lambda *args: persisted.append(args) or True,
    )

    queue = EventQueue(client=fake_client, group="g", consumer="c1")
    queue.ensure_group("g")
    queue.enqueue_batch(
        "agent-1",
        "host-1",
        [{
            "source": "log",
            "EventID": "4688",
            "Channel": "Security",
            "Message": "Process Create",
            "event_time": 1_700_000_000.0,
        }],
    )
    message = queue.consume(group="g", consumer="c1", count=1, block_ms=0)[0]

    process_event_batch(message)

    records = persisted[0][3]
    assert len(records) == 1
    assert records[0]["event_id"] == "4688"
    assert records[0]["synthetic"] is False


def test_event_queue_records_keep_windows_event_id(fake_client, monkeypatch):
    import app.repositories.database as database
    from app.services import detection_engine

    persisted = []
    monkeypatch.setattr(detection_engine, "match_event_indicators", lambda _event: [])
    monkeypatch.setattr(detection_engine.rule_repository, "get_states", lambda *_args: {})
    monkeypatch.setattr(detection_engine, "is_alert_suppressed", lambda *_args: False)
    monkeypatch.setattr(
        database,
        "persist_queue_message",
        lambda *args: persisted.append(args) or True,
    )

    queue = get_event_queue(client=fake_client, group="g", consumer="c1")
    queue.ensure_group("g")
    queue.enqueue_batch(
        "agent-1",
        "host-1",
        [{
            "source": "log",
            "platform": "windows",
            "channel": "Security",
            "fields": {"EventID": "4625"},
            "log": "An account failed to log on",
        }],
    )
    message = queue.consume(group="g", consumer="c1", count=1, block_ms=0)[0]

    process_event_batch(message)

    record = persisted[0][3][0]
    assert record["event_id"] == "4625"
    assert str(record["normalized_event"]["event_id"]) == "4625"
    assert record["synthetic"] is False


def test_run_event_queue_worker_processes_max_messages(fake_client, monkeypatch):
    import app.repositories.database as database
    from app.services import detection_engine

    monkeypatch.setattr(detection_engine, "match_event_indicators", lambda _event: [])
    monkeypatch.setattr(detection_engine.rule_repository, "get_states", lambda *_args: {})
    monkeypatch.setattr(detection_engine, "is_alert_suppressed", lambda *_args: False)
    monkeypatch.setattr(database, "persist_queue_message", lambda *_args: True)

    queue = EventQueue(client=fake_client, group="g", consumer="c1")
    queue.ensure_group("g")
    queue.enqueue_batch("agent-1", "host-1", [{"source": "log", "log": "ordinary event"}])

    processed = run_event_queue_worker(
        client=fake_client,
        group="g",
        consumer="c1",
        count=10,
        block_ms=0,
        max_messages=1,
    )

    assert processed == 1
    assert queue.length() == 1
    assert queue.stream.pending_range("g", count=10) == []


def test_worker_heartbeat_refreshes_while_processing(fake_client, monkeypatch):
    import threading

    import app.queue.redis_stream as redis_stream

    monkeypatch.setattr(
        redis_stream, "WORKER_HEARTBEAT_REFRESH_INTERVAL_SECONDS", 0.01
    )
    heartbeat_key = f"{redis_stream.STREAM_PREFIX}:worker:heartbeat"
    heartbeat_writes = []
    original_set = fake_client.set

    def track_heartbeat(key, *args, **kwargs):
        if key == heartbeat_key:
            heartbeat_writes.append(True)
        return original_set(key, *args, **kwargs)

    monkeypatch.setattr(fake_client, "set", track_heartbeat)
    processing_started = threading.Event()
    finish_processing = threading.Event()
    stop_worker = threading.Event()

    def block_processing(_message):
        processing_started.set()
        assert finish_processing.wait(timeout=2)

    monkeypatch.setattr(redis_stream, "process_event_batch", block_processing)
    queue = EventQueue(client=fake_client, group="g", consumer="heartbeat-test")
    queue.ensure_group("g")
    queue.enqueue_batch("agent-1", "host-1", [{"source": "log", "log": "queued"}])
    worker = threading.Thread(
        target=run_event_queue_worker,
        kwargs={
            "client": fake_client,
            "group": "g",
            "consumer": "heartbeat-test",
            "block_ms": 0,
            "max_messages": 1,
            "stop_event": stop_worker,
        },
    )

    worker.start()
    try:
        assert processing_started.wait(timeout=2)
        time.sleep(0.05)
        assert len(heartbeat_writes) >= 2
    finally:
        finish_processing.set()
        worker.join(timeout=2)

    assert not worker.is_alive()


def test_worker_heartbeat_refreshes_during_slow_message(fake_client, monkeypatch):
    import app.queue.redis_stream as redis_stream

    monkeypatch.setattr(
        redis_stream, "WORKER_HEARTBEAT_REFRESH_INTERVAL_SECONDS", 0.01
    )
    queue = EventQueue(client=fake_client, group="g", consumer="c1")
    queue.ensure_group("g")
    queue.enqueue_batch("agent-1", "host-1", [{"source": "log", "log": "slow event"}])
    heartbeat_during_processing = []

    def slow_process(_message):
        heartbeat_key = f"{redis_stream.STREAM_PREFIX}:worker:heartbeat"
        fake_client.delete(heartbeat_key)
        deadline = time.monotonic() + 1
        while fake_client.get(heartbeat_key) is None and time.monotonic() < deadline:
            time.sleep(0.01)
        heartbeat_during_processing.append(
            fake_client.get(heartbeat_key)
        )

    monkeypatch.setattr(redis_stream, "process_event_batch", slow_process)

    processed = redis_stream.run_event_queue_worker(
        client=fake_client,
        group="g",
        consumer="c1",
        count=1,
        block_ms=0,
        max_messages=1,
    )

    assert processed == 1
    assert len(heartbeat_during_processing) == 1
    assert heartbeat_during_processing[0] is not None
    assert fake_client.get(f"{redis_stream.STREAM_PREFIX}:worker:heartbeat") is None


def test_event_batch_processing_propagates_database_failure(fake_client, monkeypatch):
    import app.repositories.database as database
    from app.services import detection_engine

    monkeypatch.setattr(detection_engine, "match_event_indicators", lambda _event: [])
    monkeypatch.setattr(detection_engine.rule_repository, "get_states", lambda *_args: {})
    monkeypatch.setattr(detection_engine, "is_alert_suppressed", lambda *_args: False)
    monkeypatch.setattr(
        database,
        "persist_queue_message",
        lambda *_args: (_ for _ in ()).throw(RuntimeError("database unavailable")),
    )
    queue = EventQueue(client=fake_client, group="g", consumer="c1")
    queue.ensure_group("g", start_id="0-0")
    queue.enqueue_batch("agent-1", "host-1", [{"source": "log", "log": "ordinary event"}])
    message = queue.consume(group="g", consumer="c1", count=1, block_ms=0)[0]

    with pytest.raises(RuntimeError, match="database unavailable"):
        process_event_batch(message)

    assert [entry["message_id"] for entry in queue.stream.pending_range("g")] == [message.id]


def test_bytes_mode_decodes_messages():
    client = fakeredis.FakeRedis()  # bytes mode
    queue = RedisStreamQueue("events", client=client, group="g", consumer="c1")
    queue.ensure_group("g")

    queue.publish({"hello": "bytes"})
    messages = queue.consume(group="g", consumer="c1", count=10, block_ms=0)

    assert len(messages) == 1
    assert messages[0].payload == {"hello": "bytes"}
    assert queue.ack("g", messages[0].id) == 1
