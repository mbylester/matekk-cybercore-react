"""Saving many alerts at once: fewer statements and commits, with the same result."""
import random
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.database_models import (
    Base, DetectionAlert, DetectionIncident, EntityRiskState, IngestedEvent,
)
from app.queue import redis_stream
from app.repositories import database

START = datetime(2027, 1, 15, 8, 0, tzinfo=timezone.utc).timestamp()


@pytest.fixture
def new_store(monkeypatch):
    """Switch the repository to an empty database, and count its statements and commits."""
    engines = []

    def create():
        engine = create_engine(
            "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
        )
        engines.append(engine)
        Base.metadata.create_all(engine)
        factory = sessionmaker(bind=engine, autoflush=False)
        factory.statements, factory.commits = [], []
        event.listen(engine, "before_cursor_execute",
                     lambda _c, _cur, statement, *_a: factory.statements.append(statement))
        event.listen(engine, "commit", lambda _c: factory.commits.append(1))
        monkeypatch.setattr(database, "SessionLocal", factory)
        return factory

    yield create
    for engine in engines:
        engine.dispose()


def _alert(offset=0.0, *, source_ip="203.0.113.1", level=5, rule_id=1001, index=0, log="x"):
    return {
        "ts": START + offset, "rule_id": rule_id, "level": level, "source_ip": source_ip,
        "description": f"Rule {rule_id}", "log": log, "event_id": "4625", "user_name": "root",
        "matched_events": [{"log": log}], "event_index": index,
    }


def _record(agent="agent-1", host="host-1"):
    return {
        "agent_id": agent, "hostname": host, "event_time": datetime.now(timezone.utc),
        "source_type": "log", "normalized_event": {"log": "x"}, "ocsf_event": {},
    }


def _state(factory):
    with factory() as session:
        alerts = {
            (a.hostname, a.rule_id, a.source_ip, a.aggregation_bucket): (
                a.occurrence_count, a.ts, a.first_seen, a.level, a.log, a.matched_events,
                a.incident_id is not None,
            )
            for a in session.query(DetectionAlert)
        }
        incidents = sorted(
            (i.hostname, i.level, i.alert_count, i.started_at, i.last_seen, i.status,
             str(sorted(i.entities.items())), len(i.event_timeline))
            for i in session.query(DetectionIncident)
        )
        risk = {(r.entity_type, r.entity_value): r.risk_score for r in session.query(EntityRiskState)}
        return alerts, incidents, risk


def test_repeat_firings_in_one_batch_are_saved_with_one_write(new_store):
    store = new_store()
    alerts = [_alert(n / 10, index=n, log=f"attempt {n}") for n in range(60)]
    assert database.persist_queue_message("m1", "agent-1", "host-1", [], alerts)
    with store() as session:
        alert = session.query(DetectionAlert).one()
        assert alert.occurrence_count == 60
        assert alert.log == "attempt 59"
        assert alert.first_seen.replace(tzinfo=timezone.utc).timestamp() == START
    assert sum(s.startswith("INSERT INTO alerts") for s in store.statements) == 1
    assert len(store.statements) < 40


@pytest.mark.parametrize("seed", range(6))
def test_saving_alerts_together_gives_the_same_result_as_one_at_a_time(new_store, seed):
    rng = random.Random(seed)
    alerts = [
        _alert(
            rng.uniform(0, 580), index=n, log=f"attempt {n}", level=rng.choice([3, 6, 6, 12]),
            rule_id=rng.choice([1001, 1100]), source_ip=f"203.0.113.{rng.randint(1, 4)}",
        )
        for n in range(80)
    ]
    # Collectors read a log in order.
    alerts.sort(key=lambda alert: alert["ts"])

    one_at_a_time = new_store()
    for number, alert in enumerate(alerts):
        database.persist_queue_message(f"m{number}", "agent-1", "host-1", [], [alert])
    together = new_store()
    database.persist_queue_message("m", "agent-1", "host-1", [], alerts)

    expected, actual = _state(one_at_a_time), _state(together)
    assert actual[0] == expected[0]
    assert actual[1] == expected[1]
    # Scores decay with time and stop at 100, so order can move them slightly.
    assert actual[2] == pytest.approx(expected[2], abs=1.5)


def _enqueue(redis_client, *payloads):
    queue = redis_stream.get_event_queue(client=redis_client)
    queue.ensure_group(start_id="0")
    for host, events in payloads:
        queue.enqueue_batch(f"agent-{host}", host, events)
    return queue


def _login_failure(number=0, **extra):
    return {
        "source": "log", "source_type": "syslog", "platform": "linux", "ts": START + number,
        "log": "Failed password for root from 192.0.2.1 port 22 ssh2", **extra,
    }


def _drain(redis_client):
    redis_stream.run_event_queue_worker(client=redis_client, block_ms=1, max_messages=100)


def _totals(factory):
    with factory() as session:
        counts = [a.occurrence_count for a in session.query(DetectionAlert).filter_by(rule_id=1001)]
        return session.query(IngestedEvent).count(), sum(counts)


def test_worker_commits_waiting_batches_together(new_store, correlation_redis):
    store = new_store()
    database.list_suppressions()  # Saves the default settings on first use.
    store.commits.clear()
    queue = _enqueue(correlation_redis, *[
        (f"host-{n % 2}", [_login_failure(n), _login_failure(n)]) for n in range(10)
    ])
    _drain(correlation_redis)
    assert _totals(store) == (20, 20)
    assert len(store.commits) == 1
    assert queue.stream.pending_range(queue.group) == []


def test_a_bad_batch_does_not_affect_the_batches_saved_with_it(new_store, correlation_redis):
    store = new_store()
    queue = _enqueue(
        correlation_redis,
        ("host-1", [_login_failure(1)]),
        ("host-2", [{"source": "not-a-source", "log": "x"}]),
        ("host-3", [_login_failure(2)]),
    )
    _drain(correlation_redis)
    assert _totals(store) == (2, 2)
    [(_id, waiting)] = correlation_redis.xrange(queue.name)
    assert waiting["hostname"] == "host-2"


def test_a_failed_combined_save_is_repeated_one_batch_at_a_time(
    new_store, correlation_redis, monkeypatch
):
    store = new_store()
    save = database._save_queue_messages

    def reject_host_2(session, messages):
        saved = save(session, messages)
        if any(message.hostname == "host-2" for message in messages):
            raise ValueError("cannot save host-2")
        return saved

    monkeypatch.setattr(database, "_save_queue_messages", reject_host_2)
    queue = _enqueue(correlation_redis, *[
        (f"host-{n}", [_login_failure(n)]) for n in range(1, 5)
    ])
    _drain(correlation_redis)
    assert _totals(store) == (3, 3)
    assert queue.dlq_length() == 1


def test_an_event_or_batch_repeated_in_one_save_is_counted_once(new_store, correlation_redis):
    store = new_store()
    first = _login_failure(1, matekk_event_uid="uid-1")
    queue = _enqueue(
        correlation_redis,
        ("host-1", [first]),
        ("host-1", [first, _login_failure(1, matekk_event_uid="uid-2")]),
    )
    # Redis can apply a write and lose the reply, so the same job is queued twice.
    for _ in range(2):
        queue.publish(
            {"agent_id": "agent-host-1", "hostname": "host-1", "events": [_login_failure(3)]},
            _queue_job_id="same-job",
        )
    _drain(correlation_redis)
    assert _totals(store) == (3, 3)
