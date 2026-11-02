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
    DetectionIncident,
    EntityRiskState,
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
            "threat_intel_matches": [
                {
                    "type": "ip",
                    "value": "192.0.2.10",
                    "source": "test-feed",
                    "confidence": 95,
                }
            ],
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
            assert session.query(DetectionAlert).one().threat_intel_matches == alerts[0][
                "threat_intel_matches"
            ]
            assert session.query(Agent).count() == 1
    finally:
        engine.dispose()


def test_alert_persistence_builds_deduplicated_incident_and_decay_risk(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine)
    monkeypatch.setattr(database, "SessionLocal", session_factory)
    start = datetime(2026, 11, 2, tzinfo=timezone.utc)

    with session_factory() as session:
        session.add(Agent(agent_id="risk-agent", hostname="risk-host"))
        session.commit()

    try:
        database.save_alert(
            "risk-agent", "risk-host", start.timestamp(), 1001, 6,
            "SSH authentication failed", "192.0.2.10", "MITRE=T1110.001; first event",
            "auth-1", False, "analyst",
            [{"type": "ip", "value": "192.0.2.10", "source": "test-feed", "confidence": 90}],
        )
        with session_factory() as session:
            assert session.query(DetectionAlert).first().threat_intel_matches[0][
                "source"
            ] == "test-feed"
        assert database.get_detection_incidents() == []
        assert database.get_entity_risk_scores()[0]["risk_score"] == 12

        database.save_alert(
            "risk-agent", "risk-host", (start + timedelta(seconds=10)).timestamp(),
            1001, 6, "SSH authentication failed", "192.0.2.10",
            "MITRE=T1110.001; second event", "auth-2", False, "analyst",
        )
        incidents = database.get_detection_incidents()
        assert len(incidents) == 1
        incident = incidents[0]
        assert incident["alert_count"] == 2
        assert [entry["event_id"] for entry in incident["timeline"]] == [
            "auth-1", "auth-2"
        ]
        assert incident["mitre_techniques"] == ["T1110.001"]
        assert incident["risk_score"] > 20

        database.save_alert(
            "risk-agent", "risk-host", start.timestamp(), 1001, 6,
            "SSH authentication failed", "192.0.2.10", "MITRE=T1110.001; first event",
            "auth-1", False, "analyst",
        )
        assert database.get_detection_incidents()[0]["alert_count"] == 2

        database.save_alert(
            "risk-agent", "risk-host", (start + timedelta(hours=6, seconds=10)).timestamp(),
            1001, 6, "SSH authentication failed", "192.0.2.10",
            "MITRE=T1110.001; later event", "auth-3", False, "analyst",
        )
        with session_factory() as session:
            host_state = session.query(EntityRiskState).filter_by(
                entity_type="host", entity_value="risk-host", synthetic=False
            ).one()
            operational_incidents = session.query(DetectionIncident).filter_by(
                synthetic=False
            ).all()
            assert 23.9 < host_state.risk_score < 24.1
            assert sorted(row.alert_count for row in operational_incidents) == [1, 2]

        grouped_incident = next(
            item for item in database.get_detection_incidents()
            if item["alert_count"] == 2
        )
        case = database.create_case_from_incident(
            grouped_incident["id"],
            {"sub": "analyst-1", "preferred_username": "analyst"},
        )
        assert case is not None
        assert len(case["alerts"]) == 2
        assert database.create_case_from_incident(
            grouped_incident["id"],
            {"sub": "analyst-1", "preferred_username": "analyst"},
        )["id"] == case["id"]

        database.save_alert(
            "risk-agent", "risk-host", (start + timedelta(seconds=20)).timestamp(),
            9201, 13, "Synthetic correlated sequence", "192.0.2.10",
            "Synthetic; MITRE=T1059.001,T1053.005", "synthetic-1", True, "analyst",
        )
        assert len(database.get_detection_incidents()) == 2
        synthetic_incidents = [
            item for item in database.get_detection_incidents(include_synthetic=True)
            if item["synthetic"]
        ]
        assert len(synthetic_incidents) == 1
        assert synthetic_incidents[0]["synthetic"] is True
        operational_host_risk = next(
            item for item in database.get_entity_risk_scores()
            if item["entity_type"] == "host"
        )["risk_score"]
        synthetic_host_risk = next(
            item for item in database.get_entity_risk_scores(include_synthetic=True)
            if item["entity_type"] == "host" and item["synthetic"]
        )["risk_score"]
        assert operational_host_risk == 24
        assert synthetic_host_risk == 26
    finally:
        engine.dispose()


def test_entity_risk_cleanup_enforces_retention_and_state_cap(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine)
    monkeypatch.setattr(database, "SessionLocal", session_factory)
    now = datetime.now(timezone.utc)

    with session_factory() as session:
        session.add_all(
            [
                EntityRiskState(
                    entity_type="host",
                    entity_value="old-host",
                    risk_score=5,
                    last_seen=now - timedelta(days=31),
                    updated_at=now - timedelta(days=31),
                ),
                EntityRiskState(
                    entity_type="host",
                    entity_value="older-current",
                    risk_score=6,
                    last_seen=now,
                    updated_at=now - timedelta(hours=2),
                ),
                EntityRiskState(
                    entity_type="host",
                    entity_value="newest-current",
                    risk_score=7,
                    last_seen=now,
                    updated_at=now,
                ),
            ]
        )
        session.commit()

    try:
        assert database.cleanup_entity_risk_states(
            retention_days=30,
            max_states=1,
        ) == 2
        with session_factory() as session:
            remaining = session.query(EntityRiskState).all()
            assert [row.entity_value for row in remaining] == ["newest-current"]
    finally:
        engine.dispose()
