"""Clean ingest failures, event deduplication, retry backoff and dead-letter replay."""
import importlib.util
from datetime import datetime, timedelta, timezone
from pathlib import Path

import fakeredis
import pytest
import redis
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.exc import DataError, OperationalError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import main as main_module
from app.api.routes import admin as admin_routes
from app.core import oidc, security
from app.main import app
from app.models.database_models import Base, DetectionAlert, IngestedEvent
from app.queue import redis_stream
from app.repositories import database
from app.services import redis_correlation_state
from app.services.collector_profile import load_collector_config

routes = importlib.import_module("app.api.routes.router")
client = TestClient(app, raise_server_exceptions=False)
ROOT = Path(__file__).resolve().parents[2]
HEADERS = {"X-API-Key": "test-key", "agent-id": "agent-1", "hostname": "host-1"}
SSH_FAILURE = "Failed password for root from 192.0.2.1 port 22 ssh2"
SSH_RULE = 1001


@pytest.fixture
def store(monkeypatch):
    """An empty database for each test."""
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False)
    monkeypatch.setattr(database, "SessionLocal", factory)
    monkeypatch.setattr(security, "API_KEY", "test-key")
    monkeypatch.setattr(security, "ALLOW_LEGACY_AGENT_KEY", True)
    yield factory
    engine.dispose()


@pytest.fixture
def direct(monkeypatch, store):
    """The API processes events itself, without the queue."""
    monkeypatch.setattr(routes, "REDIS_EVENT_QUEUE_ENABLED", False)
    monkeypatch.setattr(main_module, "REDIS_EVENT_QUEUE_ENABLED", False)
    return store


@pytest.fixture
def queued(monkeypatch, store, correlation_redis):
    monkeypatch.setattr(routes, "REDIS_EVENT_QUEUE_ENABLED", True)
    # fakeredis has no INFO memory section.
    monkeypatch.setattr(routes, "_event_queue_is_full", lambda _queue: False)
    monkeypatch.setattr(redis_stream, "_sync_client", correlation_redis)
    return correlation_redis


def _redis_down():
    return redis.Redis(host="127.0.0.1", port=1, socket_connect_timeout=0.2)


def _record(**extra):
    return {
        "source": "log", "source_type": "syslog", "platform": "linux",
        "timestamp": 1_800_000_000.25, "message": SSH_FAILURE, **extra,
    }


def _send(*records):
    return client.post("/api/events/fluent-bit", headers=HEADERS, json=list(records))


def _drain(redis_client):
    return redis_stream.run_event_queue_worker(
        client=redis_client, block_ms=1, max_messages=1000
    )


def _counts(factory):
    """Return stored events and how many events the SSH alert counts."""
    with factory() as session:
        alerts = session.query(DetectionAlert).filter_by(rule_id=SSH_RULE).all()
        return session.query(IngestedEvent).count(), sum(a.occurrence_count for a in alerts)


# --- 1. Clean failures and readiness ---------------------------------------


@pytest.mark.parametrize("path", ["/api/events", "/api/events/fluent-bit"])
def test_direct_ingest_saves_nothing_when_redis_is_down(direct, monkeypatch, path):
    body = (
        [_record()]
        if path.endswith("fluent-bit")
        else {"agent_id": "agent-1", "hostname": "host-1", "events": [
            {"source": "log", "source_type": "syslog", "platform": "linux",
             "ts": 1_800_000_000, "log": SSH_FAILURE}]}
    )
    working = redis_correlation_state.get_redis_client
    monkeypatch.setattr(redis_correlation_state, "get_redis_client", _redis_down)
    for _ in range(2):
        assert client.post(path, headers=HEADERS, json=body).status_code == 503
    assert _counts(direct) == (0, 0)

    monkeypatch.setattr(redis_correlation_state, "get_redis_client", working)
    response = client.post(path, headers=HEADERS, json=body)
    assert response.status_code == 200
    assert response.json()["alerts"] >= 1
    assert _counts(direct) == (1, 1)


def test_direct_event_batch_with_a_bad_record_is_not_partly_saved(direct, monkeypatch):
    # This route has no "rejected" count, so dropping one event would go unseen.
    def reject(*_args):
        raise DataError("INSERT", {}, Exception("value too long"))

    monkeypatch.setattr(database, "insert", reject)
    body = {"agent_id": "agent-1", "hostname": "host-1",
            "events": [{"source": "log", "log": SSH_FAILURE}]}
    assert client.post("/api/events", headers=HEADERS, json=body).status_code == 500
    assert _counts(direct) == (0, 0)


def test_direct_ingest_returns_503_when_the_database_is_down(direct, monkeypatch):
    def refuse(*_args, **_kwargs):
        raise OperationalError("INSERT", {}, Exception("connection refused"))

    monkeypatch.setattr(database, "touch_agent", refuse)
    assert _send(_record()).status_code == 503


def test_readiness_reports_redis_when_the_queue_is_disabled(direct, monkeypatch):
    monkeypatch.setattr(redis_stream, "_sync_client", _redis_down())
    response = client.get("/ready")
    assert response.status_code == 503
    assert response.json()["database_available"] is True
    assert response.json()["redis_available"] is False

    monkeypatch.setattr(
        redis_stream, "_sync_client", fakeredis.FakeRedis(decode_responses=True)
    )
    response = client.get("/ready")
    assert response.status_code == 200
    assert response.json()["redis_available"] is True


def test_a_large_request_is_queued_completely_or_not_at_all(queued, monkeypatch):
    add = queued.xadd
    calls = []

    def fail_second(*args, **kwargs):
        calls.append(args)
        if len(calls) > 1:
            raise redis.ConnectionError("Connection lost")
        return add(*args, **kwargs)

    monkeypatch.setattr(queued, "xadd", fail_second)
    response = _send(*[_record() for _ in range(501)])
    queued_batches = queued.xlen(redis_stream.STREAMS["events"])
    assert (response.status_code, queued_batches) in {(200, 2), (503, 0)}


def test_queue_write_that_times_out_after_being_applied_counts_once(queued, store, monkeypatch):
    add = queued.xadd
    calls = []

    def lose_first_reply(*args, **kwargs):
        result = add(*args, **kwargs)
        calls.append(args)
        if len(calls) == 1:
            raise redis.TimeoutError("Timeout reading from socket")
        return result

    monkeypatch.setattr(queued, "xadd", lose_first_reply)
    assert _send(_record()).status_code == 200
    _drain(queued)
    assert _counts(store) == (1, 1)


# --- 3. Deduplication --------------------------------------------------------


def _windows(record_number, created="2026-12-23 04:00:00 +0000", **extra):
    # The Linux platform stays, so that the SSH rule still counts these records.
    return _record(
        Channel="Security", Computer="PC-1",
        EventRecordID=record_number, TimeCreated=created, **extra,
    )


REPEATS = {
    "collector id": (_record(matekk_event_uid="a" * 36), _record(matekk_event_uid="a" * 36)),
    # Fluent Bit stamped a new ID because it read the same Windows record again.
    "windows record": (
        _windows(7, matekk_event_uid="a" * 36),
        _windows(7, matekk_event_uid="b" * 36, timestamp=1_800_000_002),
    ),
}
DISTINCT = {
    "no id": (_record(), _record()),
    "different collector ids": (
        _record(matekk_event_uid="a" * 36), _record(matekk_event_uid="b" * 36),
    ),
    "different windows records": (_windows(7), _windows(8)),
    "record number reused after the log was cleared": (
        _windows(7), _windows(7, "2026-12-23 04:00:01 +0000"),
    ),
    "record number without a time": (
        _windows(7, None, matekk_event_uid="a" * 36),
        _windows(7, None, matekk_event_uid="b" * 36),
    ),
}


@pytest.fixture(params=["direct", "queued"])
def ingest(request, correlation_redis):
    """Send requests through either ingestion mode and finish processing them."""
    factory = (
        request.getfixturevalue("direct")
        if request.param == "direct"
        else (request.getfixturevalue("queued"), request.getfixturevalue("store"))[1]
    )

    def run(*requests):
        for records in requests:
            assert _send(*records).status_code == 200
        if request.param == "queued":
            _drain(correlation_redis)
        return _counts(factory)

    return run


@pytest.mark.parametrize("pair", REPEATS.values(), ids=REPEATS)
def test_a_repeated_event_is_counted_once(ingest, pair):
    assert ingest(list(pair)) == (1, 1), "in one request"
    assert ingest([pair[0]], [pair[1]]) == (1, 1), "in later requests"


@pytest.mark.parametrize("pair", DISTINCT.values(), ids=DISTINCT)
@pytest.mark.parametrize("together", [True, False])
def test_real_events_that_look_alike_are_all_counted(ingest, pair, together):
    assert (ingest(pair) if together else ingest([pair[0]], [pair[1]])) == (2, 2)


def test_the_same_event_id_from_two_agents_is_two_events(direct):
    record = _record(matekk_event_uid="a" * 36)
    assert _send(record).status_code == 200
    other = {**HEADERS, "agent-id": "agent-2"}
    assert client.post(
        "/api/events/fluent-bit", headers=other, json=[record]
    ).status_code == 200
    assert _counts(direct)[0] == 2


def test_look_alike_events_each_count_towards_a_correlation(direct):
    # Rule 1100 needs five failures from one source.
    assert _send(*[_record() for _ in range(5)]).status_code == 200
    with direct() as session:
        fired = {alert.rule_id for alert in session.query(DetectionAlert)}
    assert fired > {SSH_RULE}


def test_collector_id_is_not_stored_as_event_content(direct):
    assert _send(_record(matekk_event_uid="a" * 36)).status_code == 200
    with direct() as session:
        row = session.query(IngestedEvent).one()
    assert "matekk_event_uid" not in str(row.normalized_event)
    assert row.raw_event["matekk_event_uid"] == "a" * 36


def test_event_keys_are_removed_after_the_redelivery_window(direct):
    from app.models.database_models import ProcessedEventKey

    now = datetime.now(timezone.utc)
    with direct() as session:
        session.add_all([
            ProcessedEventKey(event_key=bytes([age]) * 32, processed_at=now - timedelta(days=age))
            for age in (1, 8, 9)
        ])
        session.commit()
    assert database.cleanup_processed_event_keys(batch_size=1) == 1
    assert database.cleanup_processed_event_keys() == 1
    with direct() as session:
        assert [key.event_key for key in session.query(ProcessedEventKey)] == [b"\x01" * 32]


@pytest.mark.parametrize("filename", [
    "fluent-bit.yaml", "fluent-bit.no-security.yaml", "fluent-bit.tails-only.yaml",
    "fluent-bit-windows-lab.yaml", "fluent-bit-windows-etw.yaml", "fluent-bit-linux.yaml",
    "fluent-bit-linux-docker.yaml", "fluent-bit-ndr.yaml", "fluent-bit-validation.yaml",
])
def test_every_collector_profile_stamps_an_event_id(filename):
    config = load_collector_config(ROOT / "collector" / filename)
    stamps = [
        item for item in config["pipeline"]["filters"]
        if item.get("uuid_key") == "matekk_event_uid"
    ]
    assert [(item["name"], item["match"]) for item in stamps] == [("record_modifier", "*")]


def test_collector_filter_keeps_windows_events_that_reuse_a_record_number():
    # Fluent Bit runs its Lua filters on LuaJIT.
    lupa = pytest.importorskip("lupa.luajit21")
    lua = lupa.LuaRuntime()
    lua.execute((ROOT / "collector/lua/dedupe_windows_events.lua").read_text(encoding="utf-8"))
    dedupe = lua.globals().dedupe_windows_events

    def kept(number, created):
        record = lua.table(Channel="Security", EventRecordID=number, TimeCreated=created)
        return dedupe("windows.security", 0, record)[0] != -1

    assert kept(1, "2026-12-23 04:00:00 +0000")
    assert not kept(1, "2026-12-23 04:00:00 +0000")
    # Clearing the Windows log restarts its record numbers.
    assert kept(1, "2026-12-23 05:00:00 +0000")


def test_cloud_pollers_send_the_provider_event_id(monkeypatch):
    def load(name):
        spec = importlib.util.spec_from_file_location(name, ROOT / "collector" / f"{name}.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    monkeypatch.syspath_prepend(str(ROOT / "collector"))
    cloudtrail, m365 = load("poll_aws_cloudtrail"), load("poll_m365_audit")
    assert cloudtrail._to_cybercore_event({"eventID": "e-1"})["matekk_event_uid"] == "cloudtrail:e-1"
    assert m365._to_cybercore_event({"Id": "r-1"})["matekk_event_uid"] == "m365:r-1"
    assert "matekk_event_uid" not in cloudtrail._to_cybercore_event({})
    assert "matekk_event_uid" not in m365._to_cybercore_event({})


# --- 2. Retries, dead letters and replay --------------------------------------


@pytest.mark.parametrize("error", [
    OperationalError("INSERT", {}, Exception("server closed")),
    redis.ConnectionError("down"),
    redis.TimeoutError("slow"),
], ids=["database", "redis connection", "redis timeout"])
def test_temporary_errors_are_retried_for_an_hour(queued, error):
    queue = redis_stream.get_event_queue()
    queue.ensure_group(start_id="0")
    queue.enqueue_batch("agent-1", "host-1", [{"source": "log", "log": "x"}])
    message = queue.consume(count=1, block_ms=1)[0]
    delays = []
    while queue.handle_failure(message, error) == "retried":
        retry_at = float(queued.get(f"{message.stream}:retry-at:{message.id}"))
        delays.append(retry_at - datetime.now(timezone.utc).timestamp())
    assert sum(delays) == pytest.approx(3600, abs=5)
    assert delays == pytest.approx(sorted(delays), abs=1)
    assert max(delays) <= 901
    assert queue.dlq_length() == 1


def test_a_message_waiting_for_retry_does_not_fill_the_queue(queued, monkeypatch):
    process = redis_stream.process_event_batch

    def fail_first(message):
        if message.payload["agent_id"] == "stuck":
            raise TimeoutError("statement timeout")
        return process(message)

    monkeypatch.setattr(redis_stream, "process_event_batch", fail_first)
    monkeypatch.setattr(redis_stream, "_dependencies_available", lambda _client: True, raising=False)
    queue = redis_stream.get_event_queue()
    for agent in ("stuck", "a", "b", "c"):
        queue.enqueue_batch(agent, "host-1", [{"source": "log", "log": "x"}])
    _drain(queued)
    assert queue.length() == 1


def _dead_letter(queued, *records):
    assert _send(*records).status_code == 200
    queue = redis_stream.get_event_queue()
    queue.ensure_group(start_id="0")
    for message in queue.consume(count=100, block_ms=1):
        queue.move_to_dlq(message, reason="database down")
    return queue


@pytest.fixture
def as_role(monkeypatch):
    def claims(token):
        return {"sub": f"{token}-1", "preferred_username": token, "realm_access": {"roles": [token]}}

    monkeypatch.setattr(app, "dependency_overrides", {})
    monkeypatch.setattr(oidc, "DEMO_AUTH", False)
    monkeypatch.setattr(oidc, "verify_access_token", claims)
    monkeypatch.setattr(main_module, "verify_access_token", claims)
    monkeypatch.setattr(admin_routes, "REDIS_EVENT_QUEUE_ENABLED", True, raising=False)
    return lambda role, method, path, **kwargs: client.request(
        method, path, headers={"Authorization": f"Bearer {role}"}, **kwargs
    )


def test_dead_letter_count_is_in_readiness_and_metrics(queued, monkeypatch):
    _dead_letter(queued, _record())
    monkeypatch.setattr(main_module, "REDIS_EVENT_QUEUE_ENABLED", True)
    monkeypatch.setattr(main_module, "METRICS_TOKEN", "metrics-token")
    assert client.get("/ready").json()["queue"]["dead_letter_count"] == 1
    metrics = client.get("/metrics", headers={"Authorization": "Bearer metrics-token"}).text
    assert "matekk_redis_dead_letter_messages 1.0" in metrics


def test_only_admins_can_see_and_replay_dead_letters(queued, store, as_role):
    _dead_letter(queued, _record())
    for role in ("viewer", "analyst", "approver"):
        assert as_role(role, "GET", "/api/admin/dead-letters").status_code == 403
        assert as_role(role, "POST", "/api/admin/dead-letters/replay").status_code == 403
    response = as_role("admin", "GET", "/api/admin/dead-letters")
    assert response.json()["count"] == 1
    assert queued.xlen(f"{redis_stream.STREAMS['events']}:dlq") == 1


def test_replayed_dead_letters_are_processed_once(queued, store, as_role):
    queue = _dead_letter(queued, _record())
    # The same batch dead-lettered twice, as after a crash between the two steps.
    fields = queued.xrange(queue.dlq_name)[0][1]
    queued.xadd(queue.dlq_name, fields)

    response = as_role("admin", "POST", "/api/admin/dead-letters/replay", json={"limit": 10})
    assert response.status_code == 200
    assert response.json() == {"replayed": 2, "remaining": 0}
    _drain(queued)
    assert _counts(store) == (1, 1)
    assert queue.dlq_length() == 0
    audit = database.get_audit_history("admin", "events")
    assert [entry["action"] for entry in audit] == ["dead_letters_replayed"]


def test_replay_stops_at_the_limit_and_gives_fresh_attempts(queued, as_role):
    queue = _dead_letter(queued, *[_record() for _ in range(1001)])
    response = as_role("admin", "POST", "/api/admin/dead-letters/replay", json={"limit": 2})
    assert response.json() == {"replayed": 2, "remaining": 1}
    replayed = queue.consume(count=10, block_ms=1)
    assert [message.fields["attempts"] for message in replayed] == ["0", "0"]
    assert not any("dead_letter_reason" in message.fields for message in replayed)


def test_replay_reports_unavailable_redis(queued, as_role, monkeypatch):
    monkeypatch.setattr(redis_stream, "_sync_client", _redis_down())
    assert as_role("admin", "GET", "/api/admin/dead-letters").status_code == 503
    assert as_role("admin", "POST", "/api/admin/dead-letters/replay").status_code == 503
