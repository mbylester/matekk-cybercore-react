import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.database_models import (
    Agent,
    Base,
    DetectionAlert,
    DetectionIncident,
    DetectionRuleState,
    DetectionRuleStateHistory,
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


def test_touch_agent_skips_recent_unchanged_agent(monkeypatch):
    now = datetime.now(timezone.utc)
    agent = SimpleNamespace(hostname="host-1", last_seen=now - timedelta(seconds=5))

    class Session:
        committed = False

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, traceback):
            return False

        def get(self, _model, _agent_id):
            return agent

        def commit(self):
            self.committed = True

    session = Session()
    monkeypatch.setattr(database, "SessionLocal", lambda: session)

    database.touch_agent("agent-1", "host-1")

    assert session.committed is False
    assert agent.last_seen == now - timedelta(seconds=5)


def test_suppression_list_uses_short_ttl_cache(monkeypatch):
    calls = []
    records = [{"id": 1, "active": True}]
    monkeypatch.setattr(
        database, "get_application_state", lambda: calls.append(1) or {
            "detection_suppressions": records
        }
    )
    database._invalidate_suppression_cache()

    try:
        first = database.list_suppressions()
        first[0]["active"] = False
        second = database.list_suppressions()

        assert len(calls) == 1
        assert second[0]["active"] is True
    finally:
        database._invalidate_suppression_cache()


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

def test_ordinary_logs_are_kept_for_seven_days_by_default(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine)
    now = datetime.now(timezone.utc)
    ages = {
        ("quiet", "6 days"): timedelta(days=6),
        ("quiet", "8 days"): timedelta(days=8),
        ("alerting", "8 days"): timedelta(days=8),
        ("alerting", "31 days"): timedelta(days=31),
    }
    with session_factory() as session:
        for agent in ("quiet", "alerting"):
            session.add(Agent(agent_id=agent, hostname=agent))
        session.flush()
        session.add(
            DetectionAlert(
                agent_id="alerting",
                hostname="alerting",
                ts=now - timedelta(days=2),
                rule_id=1001,
                level=5,
                description="Failed login",
            )
        )
        for (agent, label), age in ages.items():
            session.add(
                IngestedEvent(
                    agent_id=agent,
                    hostname=agent,
                    event_time=now - age,
                    source_type="log",
                    normalized_event={"log": f"{agent} {label}"},
                    received_at=now - age,
                )
            )
        session.commit()
    monkeypatch.setattr(database, "SessionLocal", session_factory)

    try:
        assert database.cleanup_ingested_events(retention_days=30) == 2
        with session_factory() as session:
            kept = {row.normalized_event["log"] for row in session.query(IngestedEvent)}
        assert kept == {"quiet 6 days", "alerting 8 days"}

        assert database.cleanup_ingested_events(
            retention_days=30, non_alert_retention_days=5
        ) == 1
        with pytest.raises(ValueError, match="non_alert_retention_days"):
            database.cleanup_ingested_events(non_alert_retention_days=0)
    finally:
        engine.dispose()


@pytest.mark.parametrize(
    ("value", "expected"), [(None, "7"), ("14", "14"), ("0", None)]
)
def test_ordinary_log_retention_is_configured_in_days(value, expected):
    env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1])}
    env.pop("NON_ALERT_EVENT_RETENTION_DAYS", None)
    if value is not None:
        env["NON_ALERT_EVENT_RETENTION_DAYS"] = value
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "from app.core.config import NON_ALERT_EVENT_RETENTION_DAYS as d; print(d)",
        ],
        env=env,
        capture_output=True,
        text=True,
    )
    if expected is None:
        assert result.returncode != 0
        assert "NON_ALERT_EVENT_RETENTION_DAYS must be at least 1" in result.stderr
    else:
        assert result.stdout.strip() == expected


def test_save_ingested_events_bulk_inserts_records(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine)
    now = datetime.now(timezone.utc)
    with session_factory() as session:
        session.add(Agent(agent_id="bulk-agent", hostname="host-1"))
        session.commit()
    monkeypatch.setattr(database, "SessionLocal", session_factory)

    try:
        database.save_ingested_events(
            [
                {
                    "agent_id": "bulk-agent",
                    "hostname": "host-1",
                    "event_time": now,
                    "source_type": "log",
                    "normalized_event": {"log": f"event-{index}"},
                    "ocsf_event": None,
                }
                for index in range(3)
            ]
        )
        with session_factory() as session:
            assert session.query(IngestedEvent).count() == 3
    finally:
        engine.dispose()


def test_ingested_event_generated_search_columns_normalize_fields():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine)
    now = datetime.now(timezone.utc)
    with session_factory() as session:
        session.add(Agent(agent_id="generated-agent", hostname="host-1"))
        session.flush()
        row = IngestedEvent(
            agent_id="generated-agent",
            hostname="host-1",
            event_time=now,
            source_type="process",
            normalized_event={
                "fields": {
                    "SourceIp": "192.0.2.25",
                    "DestinationIp": "198.51.100.8",
                    "ComputerName": "LAB-01",
                    "TargetUserName": "Lab\\Administrator",
                    "Channel": "Microsoft-Windows-Sysmon/Operational",
                    "ProcessGuid": "{ABCDEF00-0000-0000-0000-000000000001}",
                }
            },
            raw_event={"EventID": "1", "Message": "raw process event"},
        )
        session.add(row)
        session.commit()
        stored = session.get(IngestedEvent, row.id)

    try:
        assert stored.src_ip == "192.0.2.25"
        assert stored.dst_ip == "198.51.100.8"
        assert stored.user_norm == "lab\\administrator"
        assert stored.channel_norm == "microsoft-windows-sysmon/operational"
        assert stored.process_guid_norm == "abcdef00-0000-0000-0000-000000000001"
        assert stored.raw_event == {"EventID": "1", "Message": "raw process event"}
        assert "raw_event" not in stored.normalized_event
        serialized = database._serialize_ingested_event(stored)
        assert serialized["normalized_event"]["raw_event"] == stored.raw_event
    finally:
        engine.dispose()


def test_cleanup_processed_queue_messages_prunes_a_bounded_batch(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine)
    now = datetime.now(timezone.utc)
    with session_factory() as session:
        session.add_all(
            [
                ProcessedQueueMessage(
                    message_id=f"old-{index}",
                    processed_at=now - timedelta(days=10),
                )
                for index in range(3)
            ]
            + [ProcessedQueueMessage(message_id="recent", processed_at=now)]
        )
        session.commit()
    monkeypatch.setattr(database, "SessionLocal", session_factory)

    try:
        assert database.cleanup_processed_queue_messages(batch_size=2) == 2
        assert database.cleanup_processed_queue_messages(batch_size=2) == 1
        with session_factory() as session:
            remaining = {
                row.message_id for row in session.query(ProcessedQueueMessage).all()
            }
        assert remaining == {"recent"}
    finally:
        engine.dispose()


def test_get_ingested_events_filters_multiple_source_types(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine)
    now = datetime.now(timezone.utc)
    with session_factory() as session:
        session.add(Agent(agent_id="recon-agent", hostname="host-1"))
        session.flush()
        session.add_all(
            [
                IngestedEvent(
                    agent_id="recon-agent",
                    hostname="host-1",
                    event_time=now,
                    source_type=source_type,
                    normalized_event={"id": event_id},
                    received_at=now,
                )
                for event_id, source_type in (
                    (1, "firewall"),
                    (2, "web_server"),
                    (3, "dns"),
                )
            ]
        )
        session.commit()
    monkeypatch.setattr(database, "SessionLocal", session_factory)

    try:
        records = database.get_ingested_events(
            source_types=("firewall", "web_server"),
            after_id=0,
            limit=10,
        )
        assert [record["source_type"] for record in records] == ["firewall", "web_server"]
        assert database.get_ingested_events(source_types=[], limit=10) == []
        assert [
            record["source_type"]
            for record in database.get_ingested_events(source_type="dns", limit=10)
        ] == ["dns"]
    finally:
        engine.dispose()


def test_correlation_coverage_event_query_is_recent_and_source_bounded(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine)
    now = datetime.now(timezone.utc)
    with session_factory() as session:
        session.add(Agent(agent_id="coverage-agent", hostname="host-1"))
        session.flush()
        session.add_all(
            [
                IngestedEvent(
                    id=901,
                    agent_id="coverage-agent",
                    hostname="host-1",
                    event_time=now,
                    source_type="log",
                    event_id="3",
                    synthetic=False,
                    normalized_event={"fields": {"EventID": "3"}},
                    received_at=now,
                ),
                IngestedEvent(
                    id=902,
                    agent_id="coverage-agent",
                    hostname="host-1",
                    event_time=now - timedelta(minutes=1),
                    source_type="process",
                    event_id="1",
                    synthetic=False,
                    normalized_event={"fields": {"EventID": "1"}},
                    received_at=now,
                ),
                IngestedEvent(
                    id=903,
                    agent_id="coverage-agent",
                    hostname="host-1",
                    event_time=now,
                    source_type="firewall",
                    event_id="3",
                    synthetic=False,
                    normalized_event={"fields": {"EventID": "3"}},
                    received_at=now,
                ),
                IngestedEvent(
                    id=904,
                    agent_id="coverage-agent",
                    hostname="host-1",
                    event_time=now - timedelta(days=2),
                    source_type="log",
                    event_id="3",
                    synthetic=False,
                    normalized_event={"fields": {"EventID": "3"}},
                    received_at=now,
                ),
                IngestedEvent(
                    id=905,
                    agent_id="coverage-agent",
                    hostname="host-1",
                    event_time=now,
                    source_type="log",
                    event_id="4625",
                    synthetic=False,
                    normalized_event={"fields": {"EventID": "4625"}},
                    received_at=now,
                ),
                IngestedEvent(
                    id=906,
                    agent_id="coverage-agent",
                    hostname="host-1",
                    event_time=now,
                    source_type="log",
                    event_id="3",
                    synthetic=True,
                    normalized_event={"fields": {"EventID": "3"}, "synthetic": True},
                    received_at=now,
                ),
            ]
        )
        session.commit()
    monkeypatch.setattr(database, "SessionLocal", session_factory)

    try:
        records = database.get_recent_correlation_coverage_events(
            start_time=now - timedelta(hours=24),
            limit=10,
        )
        assert [(record["id"], record["source_type"]) for record in records] == [
            (901, "log"),
            (902, "process"),
        ]
    finally:
        engine.dispose()


def test_correlation_coverage_query_exceeds_legacy_sample_limit(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine)
    now = datetime.now(timezone.utc)
    with session_factory() as session:
        session.add(Agent(agent_id="coverage-agent", hostname="host-1"))
        session.flush()
        session.add_all(
            [
                IngestedEvent(
                    id=event_id,
                    agent_id="coverage-agent",
                    hostname="host-1",
                    event_time=now,
                    source_type="log",
                    event_id="3",
                    synthetic=False,
                    normalized_event={"fields": {"EventID": "3"}},
                    received_at=now,
                )
                for event_id in range(1, 2002)
            ]
        )
        session.commit()
    monkeypatch.setattr(database, "SessionLocal", session_factory)

    try:
        records = database.get_recent_correlation_coverage_events(
            start_time=now - timedelta(hours=24),
        )
        assert len(records) == 2001
        assert all(record["source_type"] == "log" for record in records)
    finally:
        engine.dispose()


def test_process_correlation_queries_are_endpoint_and_time_bounded(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine)
    now = datetime.now(timezone.utc)
    process_guid = "{11111111-1111-1111-1111-111111111111}"
    with session_factory() as session:
        session.add(Agent(agent_id="correlation-agent", hostname="LAB-WEB-01"))
        session.flush()
        session.add_all(
            [
                IngestedEvent(
                    id=801,
                    agent_id="correlation-agent",
                    hostname="LAB-WEB-01",
                    event_time=now,
                    source_type="log",
                    normalized_event={
                        "event_id": "3",
                        "fields": {"EventID": "3", "SourceIp": "192.0.2.25"},
                    },
                    received_at=now,
                ),
                IngestedEvent(
                    id=802,
                    agent_id="correlation-agent",
                    hostname="LAB-WEB-01",
                    event_time=now - timedelta(minutes=5),
                    source_type="process",
                    normalized_event={
                        "event_id": "1",
                        "fields": {"EventID": "1", "ProcessGuid": process_guid},
                    },
                    received_at=now,
                ),
                IngestedEvent(
                    id=803,
                    agent_id="correlation-agent",
                    hostname="OTHER-HOST",
                    event_time=now,
                    source_type="process",
                    normalized_event={
                        "event_id": "1",
                        "fields": {"EventID": "1", "ProcessGuid": process_guid},
                    },
                    received_at=now,
                ),
                IngestedEvent(
                    id=804,
                    agent_id="correlation-agent",
                    hostname="LAB-WEB-01",
                    event_time=now,
                    source_type="log",
                    synthetic=True,
                    normalized_event={
                        "event_id": "3",
                        "fields": {"EventID": "3", "SourceIp": "192.0.2.25"},
                        "synthetic": True,
                    },
                    received_at=now,
                ),
                IngestedEvent(
                    id=805,
                    agent_id="correlation-agent",
                    hostname="LAB-WEB-01",
                    event_time=now - timedelta(minutes=5),
                    source_type="process",
                    synthetic=True,
                    normalized_event={
                        "event_id": "1",
                        "fields": {"EventID": "1", "ProcessGuid": process_guid},
                        "synthetic": True,
                    },
                    received_at=now,
                ),
            ]
        )
        session.commit()
    monkeypatch.setattr(database, "SessionLocal", session_factory)

    try:
        window = database.get_ingested_events_in_window(
            agent_id="correlation-agent",
            hostname="LAB-WEB-01",
            start_time=now - timedelta(seconds=30),
            end_time=now + timedelta(seconds=30),
        )
        process_events = database.get_process_creation_events_by_guid(
            agent_id="correlation-agent",
            hostname="LAB-WEB-01",
            process_guids=[process_guid.strip("{}").casefold()],
            start_time=now - timedelta(hours=1),
            end_time=now,
        )

        assert [record["id"] for record in window] == [801]
        assert [record["id"] for record in process_events] == [802]
    finally:
        engine.dispose()


def test_detection_rule_state_and_alert_explainability_persist_per_environment(
    monkeypatch,
):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine)
    monkeypatch.setattr(database, "SessionLocal", session_factory)
    actor = {"sub": "admin-1", "preferred_username": "Detection Admin"}

    try:
        with session_factory() as session:
            session.add(Agent(agent_id="lifecycle-agent", hostname="lifecycle-host"))
            session.commit()

        database.set_detection_rule_state(
            1001, "dev", True, {"allowlist": {"user": ["backup"]}},
            "Enable for development testing", actor,
        )
        database.set_detection_rule_state(
            1001, "dev", False, {}, "Disable after validation", actor,
        )
        dev_states = database.get_detection_rule_states("dev")
        assert dev_states["1001"]["enabled"] is False
        assert database.get_detection_rule_states("prod") == {}
        history = database.get_detection_rule_state_history(1001, "dev")
        assert len(history) == 2
        assert history[0]["reason"] == "Disable after validation"

        database.save_alert(
            "lifecycle-agent",
            "lifecycle-host",
            datetime.now(timezone.utc).timestamp(),
            1001,
            6,
            "SSH authentication failed",
            "192.0.2.10",
            "Failed password for alice from 192.0.2.10",
            "auth-1",
            False,
            "alice",
            None,
            "T1110.001",
            {"log": "Failed password for alice from 192.0.2.10"},
            [{"event_id": "auth-1", "hostname": "lifecycle-host"}],
            "low",
        )
        with session_factory() as session:
            alert = session.query(DetectionAlert).one()
            assert alert.mitre_technique == "T1110.001"
            assert alert.matched_fields == {
                "log": "Failed password for alice from 192.0.2.10"
            }
            assert alert.matched_events == [
                {"event_id": "auth-1", "hostname": "lifecycle-host"}
            ]
            assert alert.confidence == "low"
            assert session.query(DetectionRuleState).count() == 1
            assert session.query(DetectionRuleStateHistory).count() == 2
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
        second_records = [{
            **records[0],
            "event_time": event_time + timedelta(seconds=1),
            "normalized_event": {"log": "Another failed password"},
        }]
        second_alerts = [{
            **alerts[0],
            "ts": (event_time + timedelta(seconds=1)).timestamp(),
            "log": "Another failed password",
        }]
        assert database.persist_queue_message(
            "1700000000001-0",
            "queue-agent",
            "queue-host",
            second_records,
            second_alerts,
        ) is True
        assert database.persist_queue_message(
            "1700000000000-0", "queue-agent", "queue-host", records, alerts
        ) is False

        with session_factory() as session:
            assert session.query(ProcessedQueueMessage).count() == 2
            assert session.query(IngestedEvent).count() == 2
            assert session.query(DetectionAlert).count() == 1
            aggregate = session.query(DetectionAlert).one()
            assert aggregate.occurrence_count == 2
            assert aggregate.threat_intel_matches == alerts[0]["threat_intel_matches"]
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
    # Keep both alerts in one aggregation bucket without making the first one
    # old enough to trigger measurable risk decay.
    start = datetime.now(timezone.utc)
    if int(start.timestamp()) % 300 >= 285:
        start -= timedelta(seconds=20)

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
        assert abs(database.get_entity_risk_scores()[0]["risk_score"] - 12) < 0.05

        database.save_alert(
            "risk-agent", "risk-host", (start + timedelta(seconds=10)).timestamp(),
            1001, 6, "SSH authentication failed", "192.0.2.10",
            "MITRE=T1110.001; second event", "auth-2", False, "analyst",
        )
        incidents = database.get_detection_incidents()
        assert len(incidents) == 1
        incident = incidents[0]
        assert incident["alert_count"] == 2
        assert [entry["event_id"] for entry in incident["timeline"]] == ["auth-2"]
        assert incident["timeline"][0]["occurrence_count"] == 2
        assert incident["mitre_techniques"] == ["T1110.001"]
        assert [entry["technique_id"] for entry in incident["mitre_chain"]] == [
            "T1110.001",
        ]
        assert all(
            entry["tactics"] == ["credential-access"]
            for entry in incident["mitre_chain"]
        )
        assert [
            entry["id"] for entry in incident["alerts"]
        ] == [entry["alert_id"] for entry in incident["timeline"]]
        assert incident["risk_score"] > 20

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
        assert len(case["alerts"]) == 1
        assert case["alerts"][0]["occurrence_count"] == 2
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


def test_alert_persistence_aggregates_firings_in_five_minute_buckets(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine)
    monkeypatch.setattr(database, "SessionLocal", session_factory)
    start = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)

    with session_factory() as session:
        session.add(Agent(agent_id="aggregate-agent", hostname="aggregate-host"))
        session.commit()

    try:
        for offset, event_id in ((0, "event-1"), (60, "event-2")):
            database.save_alert(
                "aggregate-agent",
                "aggregate-host",
                (start + timedelta(seconds=offset)).timestamp(),
                1001,
                8,
                "Repeated detection",
                "192.0.2.20",
                f"evidence-{event_id}",
                event_id,
                user_name="analyst",
                matched_events=[{"event_id": event_id}],
            )

        with session_factory() as session:
            aggregates = session.query(DetectionAlert).order_by(
                DetectionAlert.id
            ).all()
            assert len(aggregates) == 1
            assert aggregates[0].occurrence_count == 2
            assert aggregates[0].first_seen.replace(tzinfo=timezone.utc) == start
            assert aggregates[0].ts.replace(tzinfo=timezone.utc) == (
                start + timedelta(seconds=60)
            )
            assert aggregates[0].event_id == "event-2"
            assert aggregates[0].matched_events == [{"event_id": "event-2"}]

        database.save_alert(
            "aggregate-agent",
            "aggregate-host",
            (start + timedelta(seconds=300)).timestamp(),
            1001,
            8,
            "Repeated detection",
            "192.0.2.20",
            "evidence-event-3",
            "event-3",
            user_name="analyst",
        )

        with session_factory() as session:
            aggregates = session.query(DetectionAlert).order_by(
                DetectionAlert.id
            ).all()
            assert [alert.occurrence_count for alert in aggregates] == [2, 1]

        pages = database.get_alerts(limit=1)
        assert pages[0]["occurrence_count"] == 1
        older_page = database.get_alerts(
            limit=1,
            before_id=pages[0]["id"],
            before_ts=pages[0]["last_seen"],
        )
        assert older_page[0]["occurrence_count"] == 2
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
