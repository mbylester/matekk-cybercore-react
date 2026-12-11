import time

import fakeredis
import pytest

from app.queue.redis_stream import (
    EventQueue,
    RedisStreamQueue,
    get_event_queue,
    process_event_batch,
    run_event_queue_worker,
)


@pytest.fixture
def fake_client():
    return fakeredis.FakeRedis(decode_responses=True)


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
    assert queue.length() == 2

    retried = queue.consume(group="g", consumer="c1", count=10, block_ms=0)
    assert len(retried) == 1
    assert retried[0].fields["attempts"] == "1"
    assert retried[0].fields["last_error"] == "temporary"
    assert retried[0].fields["_queue_job_id"] == job_id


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
        time.sleep(0.05)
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


def test_event_queue_compresses_large_payloads_and_round_trips(fake_client):
    from app.queue import redis_stream

    queue = EventQueue(client=fake_client, group="g", consumer="c1")
    queue.ensure_group("g", start_id="0-0")
    events = [
        {"source": "log", "log": f"event {i}", "raw_event": {"message": "x" * 200, "i": i}}
        for i in range(500)
    ]
    queue.enqueue_batch("agent-1", "host-1", events)

    raw = fake_client.xrange(queue.name)
    _entry_id, stored = raw[0]
    assert stored["payload_encoding"] == redis_stream.PAYLOAD_ENCODING_ZLIB
    plain_size = len(redis_stream._serialize_payload({"events": events}))
    assert len(stored["payload"]) < plain_size / 3

    message = queue.consume(group="g", consumer="c1", count=1, block_ms=0)[0]
    assert message.payload["events"] == events
    assert message.payload["agent_id"] == "agent-1"


def test_compressed_payload_survives_retry_and_dead_letter(fake_client):
    queue = EventQueue(client=fake_client, group="g", consumer="c1", max_retries=1)
    queue.ensure_group("g", start_id="0-0")
    events = [{"source": "log", "log": "y" * 100} for _ in range(50)]
    queue.enqueue_batch("agent-1", "host-1", events)

    first = queue.consume(group="g", consumer="c1", count=1, block_ms=0)[0]
    assert queue.handle_failure(first, RuntimeError("boom")) == "retried"
    retried = queue.consume(group="g", consumer="c1", count=1, block_ms=0)[0]
    assert retried.payload["events"] == events

    assert queue.handle_failure(retried, RuntimeError("boom")) == "dead_lettered"
    dead = queue.dlq_stream.read(count=1)[0]
    assert dead.payload["events"] == events


def test_small_payloads_and_plain_queues_are_not_compressed(fake_client):
    queue = EventQueue(client=fake_client, group="g", consumer="c1")
    queue.enqueue_batch("agent-1", "host-1", [{"source": "log", "log": "tiny"}])
    plain = RedisStreamQueue("tasks", client=fake_client)
    plain.publish({"blob": "z" * 5000})

    for stream in (queue.name, plain.name):
        _entry_id, stored = fake_client.xrange(stream)[0]
        assert "payload_encoding" not in stored


def _operational_error():
    from sqlalchemy.exc import OperationalError

    return OperationalError("SELECT 1", {}, Exception("connection refused"))


def test_transient_errors_are_classified():
    import redis as redis_lib
    from app.queue.redis_stream import is_transient_error

    assert is_transient_error(_operational_error())
    assert is_transient_error(redis_lib.exceptions.ConnectionError("down"))
    assert is_transient_error(redis_lib.exceptions.TimeoutError("slow"))
    assert not is_transient_error(ValueError("bad payload"))
    assert not is_transient_error(RuntimeError("boom"))


def test_worker_retries_transient_errors_in_place_with_backoff(fake_client, monkeypatch):
    import app.queue.redis_stream as redis_stream

    monkeypatch.setattr(redis_stream, "DEFAULT_TRANSIENT_RETRY_DELAYS", (0.0, 0.0, 0.0))
    queue = EventQueue(client=fake_client, group="g", consumer="c1")
    queue.ensure_group("g")
    queue.enqueue_batch("agent-1", "host-1", [{"source": "log", "log": "event"}])
    calls = []

    def flaky(_message):
        calls.append(1)
        if len(calls) < 3:
            raise _operational_error()

    monkeypatch.setattr(redis_stream, "process_event_batch", flaky)
    processed = redis_stream.run_event_queue_worker(
        client=fake_client, group="g", consumer="c1", count=1, block_ms=0, max_messages=1,
    )

    assert processed == 1
    assert len(calls) == 3
    assert queue.dlq_length() == 0
    assert queue.stream.pending_range("g", count=10) == []
    assert queue.length() == 1  # no retry copy was appended


def test_worker_leaves_message_pending_when_database_stays_down(fake_client, monkeypatch):
    import threading

    import app.queue.redis_stream as redis_stream

    monkeypatch.setattr(redis_stream, "DEFAULT_TRANSIENT_RETRY_DELAYS", (0.0, 0.0))
    queue = EventQueue(client=fake_client, group="g", consumer="c1")
    queue.ensure_group("g")
    queue.enqueue_batch("agent-1", "host-1", [{"source": "log", "log": "event"}])
    stop = threading.Event()
    calls = []

    def down(_message):
        calls.append(1)
        if len(calls) >= 3:
            stop.set()
        raise _operational_error()

    monkeypatch.setattr(redis_stream, "process_event_batch", down)
    redis_stream.run_event_queue_worker(
        client=fake_client, group="g", consumer="c1", count=1, block_ms=0, stop_event=stop,
    )

    pending = queue.stream.pending_range("g", count=10)
    assert len(pending) == 1  # still owned by the group, will be recovered
    assert queue.dlq_length() == 0
    assert queue.length() == 1


def test_dead_letter_stream_is_capped(fake_client, monkeypatch):
    import app.queue.redis_stream as redis_stream

    monkeypatch.setattr(redis_stream, "DEFAULT_DLQ_MAXLEN", 5)
    queue = RedisStreamQueue("events", client=fake_client, group="g", consumer="c1")
    queue.ensure_group("g", start_id="0-0")
    for index in range(20):
        queue.publish({"n": index})
    for message in queue.consume(group="g", consumer="c1", count=20, block_ms=0):
        queue.move_to_dlq(message, reason="bad", group="g")

    assert queue.dlq_length() == 5
    newest = fake_client.xrevrange(queue.dlq_name, count=1)[0][1]
    assert '"n": 19' in newest["payload"]
