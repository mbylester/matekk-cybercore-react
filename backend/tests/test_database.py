from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from sqlalchemy import create_engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.database_models import (
    Agent,
    Base,
    DetectionAlert,
    IngestedEvent,
    ProcessedQueueMessage,
)
from app.repositories import database


def test_touch_agent_recovers_from_concurrent_insert(monkeypatch):
    existing_agent = SimpleNamespace()

    class Session:
        def __init__(self):
            self.get_calls = 0
            self.commit_calls = 0
            self.rollback_calls = 0

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, traceback):
            return False

        def get(self, model, agent_id):
            self.get_calls += 1
            return None if self.get_calls == 1 else existing_agent

        def add(self, agent):
            pass

        def commit(self):
            self.commit_calls += 1
            if self.commit_calls == 1:
                raise IntegrityError("insert agent", {}, Exception("duplicate key"))

        def rollback(self):
            self.rollback_calls += 1

    session = Session()
    monkeypatch.setattr(database, "SessionLocal", lambda: session)

    database.touch_agent("agent-1", "host-1")

    assert session.rollback_calls == 1
    assert session.commit_calls == 2
    assert existing_agent.hostname == "host-1"
    assert existing_agent.last_seen is not None


def test_cleanup_ingested_events_deletes_records_past_retention(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine)
    now = datetime.now(timezone.utc)
    with session_factory() as session:
        session.add(Agent(agent_id="retention-agent", hostname="host-1"))
        session.flush()
        session.add_all(
            [
                IngestedEvent(
                    agent_id="retention-agent",
                    hostname="host-1",
                    event_time=now - timedelta(days=40),
                    source_type="log",
                    normalized_event={"log": "old"},
                    received_at=now - timedelta(days=40),
                ),
                IngestedEvent(
                    agent_id="retention-agent",
                    hostname="host-1",
                    event_time=now,
                    source_type="log",
                    normalized_event={"log": "recent"},
                    received_at=now,
                ),
            ]
        )
        session.commit()
    monkeypatch.setattr(database, "SessionLocal", session_factory)

    try:
        assert database.cleanup_ingested_events(retention_days=30) == 1
        with session_factory() as session:
            remaining = session.query(IngestedEvent).all()
            assert len(remaining) == 1
            assert remaining[0].normalized_event == {"log": "recent"}
    finally:
        engine.dispose()


def test_persist_queue_message_is_atomic_and_idempotent(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine)
    monkeypatch.setattr(database, "SessionLocal", session_factory)

    event_time = datetime.now(timezone.utc)
    records = [
        {
            "agent_id": "queue-agent",
            "hostname": "queue-host",
            "event_time": event_time,
            "source_type": "log",
            "normalized_event": {"log": "Failed password"},
            "ocsf_event": {"class_uid": 0},
        }
    ]
    alerts = [
        {
            "ts": event_time.timestamp(),
            "rule_id": 1001,
            "level": 3,
            "description": "SSH authentication failed",
            "source_ip": "192.0.2.10",
            "log": "Failed password",
        }
    ]

    try:
        assert database.persist_queue_message(
            "1700000000000-0", "queue-agent", "queue-host", records, alerts
        ) is True
        assert database.persist_queue_message(
            "1700000000000-0", "queue-agent", "queue-host", records, alerts
        ) is False

        with session_factory() as session:
            assert session.query(ProcessedQueueMessage).count() == 1
            assert session.query(IngestedEvent).count() == 1
            assert session.query(DetectionAlert).count() == 1
            assert session.query(Agent).count() == 1
    finally:
        engine.dispose()
