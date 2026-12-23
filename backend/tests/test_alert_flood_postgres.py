"""Alert floods on a private PostgreSQL server, migrated the way a deployment is."""
import os
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker
from test_ingest_outages import BACKEND, POSTGRES_BIN, PostgresServer

from app.models.database_models import Agent, DetectionAlert, EntityRiskState
from app.repositories import database

pytestmark = pytest.mark.skipif(
    os.name == "nt" or not POSTGRES_BIN, reason="PostgreSQL programs are required"
)
START = 1_800_000_000


@pytest.fixture(scope="module")
def postgres_engine():
    with tempfile.TemporaryDirectory() as directory:
        server = PostgresServer(Path(directory))
        server.start()
        engine = create_engine(server.url, pool_size=10)
        try:
            with engine.begin() as connection:
                connection.execute(text("CREATE ROLE cybercore_app"))
                connection.execute(text("CREATE EXTENSION pg_trgm"))
            subprocess.run(
                [sys.executable, "-m", "alembic", "-c", "alembic.ini", "upgrade", "heads"],
                cwd=BACKEND, check=True, capture_output=True, timeout=120,
                env={**os.environ, "DATABASE_URL": server.url, "MIGRATOR_DATABASE_URL": server.url},
            )
            yield engine
        finally:
            engine.dispose()
            server.stop()


@pytest.fixture
def store(postgres_engine, monkeypatch):
    factory = sessionmaker(bind=postgres_engine, autoflush=False)
    monkeypatch.setattr(database, "SessionLocal", factory)
    with factory() as session:
        for model in (DetectionAlert, EntityRiskState, Agent):
            session.query(model).delete()
        session.add(Agent(agent_id="agent-1", hostname="host-1", owner_user_id="user-1"))
        session.commit()
    return factory


def _new_alert(name):
    return DetectionAlert(
        agent_id="agent-1", hostname="host-1", rule_id=1001, level=5, description=name, log="x"
    )


def _changes(cursor):
    cursor, changes = database.get_alert_changes(cursor)
    return cursor, [(alert["description"], is_new) for _owner, is_new, alert in changes]


def test_an_alert_committed_after_a_later_one_is_still_reported_once(store):
    cursor = database.alert_change_cursor()
    slow, fast = store(), store()
    try:
        slow.add(_new_alert("slow"))
        slow.flush()
        fast.add(_new_alert("fast"))
        fast.commit()
        cursor, changes = _changes(cursor)
        assert changes == [("fast", True)]
        assert _changes(cursor)[1] == []
        slow.commit()
        cursor, changes = _changes(cursor)
        assert changes == [("slow", True)]
        assert _changes(cursor)[1] == []
    finally:
        slow.close()
        fast.close()


def test_a_repeat_firing_or_status_change_is_reported_as_an_update(store):
    save = lambda ts: database.save_alert(  # noqa: E731
        "agent-1", "host-1", ts, 1001, 5, "ssh", "192.0.2.1", "x")
    save(START)
    cursor = database.alert_change_cursor()
    save(START + 1)
    cursor, changes = database.get_alert_changes(cursor)
    [(owner, is_new, alert)] = changes
    assert (owner, is_new, alert["occurrence_count"]) == ("user-1", False, 2)
    database.update_alert_status(str(alert["id"]), "closed", {"sub": "a"})
    assert _changes(cursor)[1] == [("ssh", False)]


def test_marks_restored_from_another_server_are_not_reported(store):
    cursor = database.alert_change_cursor()
    with store() as session:
        session.add(_new_alert("restored"))
        session.flush()
        session.execute(text("UPDATE alerts SET change_xid = 900000000000"))
        session.commit()
    assert _changes(cursor)[1] == []


def test_an_idle_read_uses_the_change_index(store):
    with store() as session:
        plan = "\n".join(session.scalars(text(
            "EXPLAIN SELECT * FROM alerts WHERE change_xid >= 5 AND change_xid < 9"
        )))
    assert "ix_alerts_change_xid" in plan


def test_workers_saving_the_same_attackers_do_not_deadlock(store):
    """Two workers see the same sources in opposite order, as in a password spray."""
    rounds, errors = 12, []
    barrier = threading.Barrier(2)

    def work(host, ips):
        for number in range(rounds):
            alerts = [
                {"ts": START + number, "rule_id": 1001, "level": 5, "description": "ssh",
                 "source_ip": ip, "log": "x", "event_index": index}
                for index, ip in enumerate(ips)
            ]
            barrier.wait(30)
            try:
                database.persist_queue_message(f"{host}-{number}", host, host, [], alerts)
            except Exception as exc:  # noqa: BLE001
                errors.append(type(exc.__cause__ or exc).__name__)

    ips = [f"203.0.113.{n}" for n in range(1, 41)]
    threads = [
        threading.Thread(target=work, args=("host-a", ips)),
        threading.Thread(target=work, args=("host-b", ips[::-1])),
    ]
    [thread.start() for thread in threads]
    [thread.join(60) for thread in threads]
    assert errors == []
    with store() as session:
        assert session.scalar(text("SELECT sum(occurrence_count) FROM alerts")) == 2 * rounds * 40
