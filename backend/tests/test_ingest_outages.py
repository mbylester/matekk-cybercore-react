"""Stop and restore a real Redis and PostgreSQL while events are being ingested.

The servers are private to this file: temporary data, random local ports. They need
the `redis-server` and PostgreSQL programs, and the tests are skipped without them.
"""
import getpass
import importlib
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from contextlib import contextmanager
from pathlib import Path

import pytest
import redis
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.orm import sessionmaker

from app import main as main_module
from app.core import security
from app.main import app
from app.models.database_models import DetectionAlert, IngestedEvent
from app.queue import redis_stream
from app.repositories import database
from app.services import metrics, redis_correlation_state

routes = importlib.import_module("app.api.routes.router")
BACKEND = Path(__file__).resolve().parents[1]
SSH_RULE = 1001
BATCHES = 24
BATCH_SIZE = 5


def _postgres_bin() -> Path | None:
    found = sorted(Path("/usr/lib/postgresql").glob("*/bin/postgres"))
    if found:
        return found[-1].parent
    path = shutil.which("postgres")
    return Path(path).parent if path else None


POSTGRES_BIN = _postgres_bin()
REDIS_SERVER = shutil.which("redis-server")
pytestmark = pytest.mark.skipif(
    os.name == "nt" or not POSTGRES_BIN or not REDIS_SERVER,
    reason="redis-server and PostgreSQL programs are required",
)


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def _until(check, timeout: float, what: str) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.05)
    raise AssertionError(f"timed out waiting for {what}")


class RedisServer:
    def __init__(self, directory: Path) -> None:
        self.port = _free_port()
        self.directory = directory
        self.process = None

    def client(self) -> redis.Redis:
        return redis_stream.get_redis_client(f"redis://127.0.0.1:{self.port}/0")

    def start(self) -> None:
        self.process = subprocess.Popen(
            [REDIS_SERVER, "--port", str(self.port), "--bind", "127.0.0.1",
             "--dir", str(self.directory), "--appendonly", "yes", "--save", ""],
            stdout=subprocess.DEVNULL,
        )
        _until(lambda: redis_stream.queue_status(self.client())["redis_available"], 15, "Redis")

    def stop(self) -> None:
        self.process.terminate()
        self.process.wait(15)


class PostgresServer:
    def __init__(self, directory: Path) -> None:
        self.port = _free_port()
        self.data = directory / "data"
        # PostgreSQL refuses to run as root.
        self.as_user = []
        user = getpass.getuser()
        if os.geteuid() == 0:
            user = "postgres"
            shutil.chown(directory, user)
            self.as_user = ["runuser", "-u", user, "--"]
        self.url = f"postgresql+psycopg://{user}@127.0.0.1:{self.port}/postgres"
        self._run("initdb", "-D", str(self.data), "-A", "trust", "-U", user, "-E", "UTF8",
                  "--locale=C.UTF-8", "-N")

    def _run(self, program: str, *arguments: str) -> None:
        subprocess.run(
            [*self.as_user, str(POSTGRES_BIN / program), *arguments],
            check=True, stdout=subprocess.DEVNULL, cwd="/", timeout=60,
        )

    def start(self) -> None:
        options = f"-p {self.port} -c listen_addresses=127.0.0.1 -c unix_socket_directories="
        self._run("pg_ctl", "-D", str(self.data), "-w", "-o", options,
                  "-l", str(self.data / "server.log"), "start")

    def stop(self) -> None:
        self._run("pg_ctl", "-D", str(self.data), "-w", "-m", "fast", "stop")


@pytest.fixture(scope="module")
def servers():
    with tempfile.TemporaryDirectory() as redis_dir, tempfile.TemporaryDirectory() as pg_dir:
        redis_server = RedisServer(Path(redis_dir))
        postgres = PostgresServer(Path(pg_dir))
        postgres.start()
        redis_server.start()
        try:
            engine = create_engine(postgres.url)
            with engine.begin() as connection:
                connection.execute(text("CREATE ROLE cybercore_app"))
                connection.execute(text("CREATE EXTENSION pg_trgm"))
            engine.dispose()
            subprocess.run(
                [sys.executable, "-m", "alembic", "-c", "alembic.ini", "upgrade", "heads"],
                cwd=BACKEND, check=True, capture_output=True, timeout=120,
                env={**os.environ, "DATABASE_URL": postgres.url,
                     "MIGRATOR_DATABASE_URL": postgres.url, "APP_DB_USER": "cybercore_app"},
            )
            yield redis_server, postgres
        finally:
            redis_server.stop()
            postgres.stop()


@pytest.fixture
def pipeline(servers, monkeypatch):
    """The API and the queue worker, connected to the private servers."""
    redis_server, postgres = servers
    engine = create_engine(postgres.url, pool_pre_ping=True)
    monkeypatch.setattr(database, "engine", engine)
    monkeypatch.setattr(database, "SessionLocal", sessionmaker(bind=engine, autoflush=False))
    shared = redis_server.client()
    shared.flushall()
    monkeypatch.setattr(redis_stream, "_sync_client", shared)
    monkeypatch.setattr(redis_correlation_state, "get_redis_client", lambda: shared)
    monkeypatch.setattr(routes, "REDIS_EVENT_QUEUE_ENABLED", True)
    monkeypatch.setattr(main_module, "REDIS_EVENT_QUEUE_ENABLED", True)
    monkeypatch.setattr(security, "API_KEY", "test-key")
    monkeypatch.setattr(security, "ALLOW_LEGACY_AGENT_KEY", True)
    # Real waits are up to 30 s after an outage, and 60 s before a claim or first retry.
    monkeypatch.setattr(redis_stream, "OUTAGE_RETRY_MAX_SECONDS", 0.2, raising=False)
    monkeypatch.setattr(redis_stream, "PENDING_RECOVERY_IDLE_MS", 500, raising=False)
    monkeypatch.setattr(redis_stream, "TRANSIENT_RETRY_BASE_SECONDS", 0.2, raising=False)
    with engine.begin() as connection:
        connection.execute(text(
            "TRUNCATE ingested_events, alerts, agents, processed_queue_messages, "
            "processed_event_keys CASCADE"
        ))
    yield redis_server, postgres
    engine.dispose()


@contextmanager
def _running_worker():
    stop = threading.Event()
    thread = threading.Thread(
        target=redis_stream.run_event_queue_worker,
        kwargs={"stop_event": stop, "block_ms": 100}, daemon=True,
    )
    thread.start()
    try:
        yield thread
    finally:
        stop.set()
        thread.join(20)
    assert not thread.is_alive()


@pytest.fixture
def worker(pipeline):
    with _running_worker() as thread:
        yield thread


def _batch(agent: str, number: int) -> list[dict]:
    """Look-alike login failures; only the collector's ID and time tell them apart."""
    return [
        {
            "source": "log", "source_type": "syslog", "platform": "linux",
            "timestamp": 1_800_000_000 + number,
            "message": "Failed password for root from 192.0.2.1 port 22 ssh2",
            "matekk_event_uid": f"{agent}-{number}-{index}-{'x' * 20}",
        }
        for index in range(BATCH_SIZE)
    ]


def _post(client: TestClient, agent: str, records: list[dict]) -> int:
    return client.post(
        "/api/events/fluent-bit",
        headers={"X-API-Key": "test-key", "agent-id": agent, "hostname": agent},
        json=records,
    ).status_code


def _deliver(agent: str, on_batch=lambda number: None) -> Counter:
    """Deliver like Fluent Bit: repeat the same request until it succeeds.

    Every third batch is sent again after success, as when the reply is lost.
    """
    client = TestClient(app, raise_server_exceptions=False)
    statuses: Counter = Counter()
    for number in range(BATCHES):
        on_batch(number)
        records = _batch(agent, number)
        deadline = time.monotonic() + 40
        while (status := _post(client, agent, records)) != 200:
            statuses[status] += 1
            assert time.monotonic() < deadline, f"batch {number} was never accepted"
            time.sleep(0.05)
        if number % 3 == 0:
            _post(client, agent, records)
    return statuses


def _stored(agent: str) -> int:
    with database.SessionLocal() as session:
        return session.scalar(
            select(func.count()).select_from(IngestedEvent).where(IngestedEvent.agent_id == agent)
        )


def _alert_counts(agent: str) -> dict[int, int]:
    with database.SessionLocal() as session:
        return dict(session.execute(
            select(DetectionAlert.rule_id, func.sum(DetectionAlert.occurrence_count))
            .where(DetectionAlert.agent_id == agent)
            .group_by(DetectionAlert.rule_id)
        ).all())


def _outstanding() -> int:
    stream = redis_stream.get_event_queue()
    group = redis_stream.DEFAULT_CONSUMER_GROUP
    groups = stream.client.xinfo_groups(stream.name)
    if not groups:  # Redis was wiped and the worker has not recreated its group yet.
        return stream.client.xlen(stream.name)
    info = groups[0]
    assert info["name"] == group
    # Redis cannot report "lag" once entries have been deleted, so count them.
    unread = stream.client.xrange(stream.name, min=f"({info['last-delivered-id']}")
    return info["pending"] + len(unread)


def _assert_exactly_once(agent: str) -> None:
    _until(lambda: _outstanding() == 0, 40, "the queue to drain")
    assert _stored(agent) == BATCHES * BATCH_SIZE
    assert _alert_counts(agent)[SSH_RULE] == BATCHES * BATCH_SIZE
    assert redis_stream.get_event_queue().dlq_length() == 0


def _outage(server, start_at: int, length: float):
    """Stop ``server`` just before one batch, and restore it ``length`` seconds later."""
    restarts: list[threading.Thread] = []

    def restore():
        time.sleep(length)
        server.start()

    def on_batch(number: int) -> None:
        if number == start_at:
            server.stop()
            restarts.append(threading.Thread(target=restore))
            restarts[0].start()

    return on_batch, lambda: [thread.join(30) for thread in restarts]


@pytest.mark.parametrize("stopped", ["redis", "database", "both"])
def test_every_event_is_counted_once_across_an_outage(pipeline, worker, stopped):
    redis_server, postgres = pipeline
    outages = []
    if stopped in {"redis", "both"}:
        outages.append(_outage(redis_server, 6, 1.5))
    if stopped in {"database", "both"}:
        outages.append(_outage(postgres, 8, 2.5))

    _deliver("steady")
    statuses = _deliver("outage", lambda number: [on_batch(number) for on_batch, _ in outages])
    for _, finish in outages:
        finish()

    assert worker.is_alive()
    _assert_exactly_once("steady")
    _assert_exactly_once("outage")
    # Correlated alerts match a run without an outage too.
    assert _alert_counts("outage") == _alert_counts("steady")
    assert set(statuses) <= {503}


def test_an_outage_longer_than_every_retry_loses_nothing(pipeline, monkeypatch):
    # Without the outage check, two attempts would run out during this stop.
    monkeypatch.setattr(redis_stream, "DEFAULT_TRANSIENT_MAX_RETRIES", 2, raising=False)
    monkeypatch.setattr(redis_stream, "DEFAULT_MAX_RETRIES", 2)
    _, postgres = pipeline
    with _running_worker():
        postgres.stop()
        try:
            client = redis_stream.get_event_queue()
            for number in range(BATCHES):
                client.publish({
                    "agent_id": "long", "hostname": "long",
                    "events": [
                        {"source": "log", "source_type": "syslog", "platform": "linux",
                         "ts": record["timestamp"], "log": record["message"]}
                        for record in _batch("long", number)
                    ],
                })
            time.sleep(4)
        finally:
            postgres.start()
        _assert_exactly_once("long")


def test_worker_recovers_when_redis_comes_back_empty(pipeline, worker):
    redis_server, _ = pipeline
    _deliver("before")
    _assert_exactly_once("before")
    redis_server.client().flushall()
    _deliver("after")
    _assert_exactly_once("after")


def test_backlog_metric_counts_unread_messages_behind_a_waiting_one(pipeline):
    queue = redis_stream.get_event_queue()
    queue.ensure_group(start_id="0")
    for number in range(4):
        queue.publish({"agent_id": "a", "hostname": "h", "events": [{"log": str(number)}]})
    _waiting, done = queue.consume(count=2, block_ms=1)
    queue.ack(queue.group, done.id)
    queue.stream.delete_consumed(queue.group, [done.id])
    metrics.refresh_queue_metrics(queue)
    assert metrics.QUEUE_BACKLOG._value.get() == 3


def test_worker_that_starts_without_redis_begins_when_it_returns(pipeline):
    redis_server, _ = pipeline
    redis_server.stop()
    with _running_worker():
        try:
            time.sleep(0.5)
        finally:
            redis_server.start()
        _deliver("late")
        _assert_exactly_once("late")


def test_direct_processing_counts_once_across_a_redis_outage(pipeline, monkeypatch):
    monkeypatch.setattr(routes, "REDIS_EVENT_QUEUE_ENABLED", False)
    monkeypatch.setattr(main_module, "REDIS_EVENT_QUEUE_ENABLED", False)
    redis_server, postgres = pipeline
    ready = TestClient(app)
    during = []

    on_batch, finish = _outage(redis_server, 6, 1.5)

    def check(number: int) -> None:
        on_batch(number)
        if number == 6:
            during.append(ready.get("/ready"))

    _deliver("steady")
    statuses = _deliver("outage", check)
    finish()
    assert during[0].status_code == 503
    assert during[0].json()["redis_available"] is False
    assert ready.get("/ready").status_code == 200
    assert set(statuses) == {503}
    assert _stored("outage") == BATCHES * BATCH_SIZE
    assert _alert_counts("outage")[SSH_RULE] == BATCHES * BATCH_SIZE
    assert _alert_counts("outage") == _alert_counts("steady")
