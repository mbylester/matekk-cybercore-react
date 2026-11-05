from copy import deepcopy
from datetime import datetime, timezone

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.oidc import require_approver
from app.main import app
from app.models.database_models import Base
from app.repositories import database
from app.services import attacker_detection


client = TestClient(app)


def test_alert_severity_uses_detection_level_thresholds():
    alerts = [
        {"id": index, "level": level, "synthetic": False}
        for index, level in enumerate((4, 5, 8, 11, 12, 15), start=1)
    ]

    attacks = attacker_detection._attacks_from_alerts(alerts)

    assert [attack["severity"] for attack in attacks] == [
        "low",
        "medium",
        "high",
        "high",
        "critical",
        "critical",
    ]


def test_attacker_response_state_persists_in_application_state(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine)
    monkeypatch.setattr(database, "SessionLocal", session_factory)

    try:
        saved = database.update_attacker_detection_state(
            lambda state: state["mitigations"].setdefault(
                "192.0.2.20",
                {"preserve-evidence": {"status": "done"}},
            )
        )

        assert saved == {
            "preserve-evidence": {"status": "done"},
        }
        assert database.get_attacker_detection_state()["mitigations"] == {
            "192.0.2.20": {"preserve-evidence": {"status": "done"}},
        }
    finally:
        engine.dispose()


def test_detection_scan_uses_alerts_and_excludes_synthetic_records(monkeypatch):
    alerts = [
        {
            "id": 12,
            "agent_id": "collector-1",
            "hostname": "workstation-1",
            "level": 10,
            "description": "Suspicious login activity",
            "source_ip": "192.0.2.12",
            "log": "Synthetic-free test evidence",
            "ts": datetime(2026, 11, 2, tzinfo=timezone.utc),
            "synthetic": False,
        },
        {
            "id": 11,
            "agent_id": "collector-2",
            "hostname": "workstation-2",
            "level": 6,
            "description": "Source IP unavailable",
            "source_ip": "not-an-ip",
            "log": "Evidence",
            "ts": datetime(2026, 11, 1, tzinfo=timezone.utc),
            "synthetic": False,
        },
        {
            "id": 10,
            "agent_id": "synthetic-agent",
            "hostname": "test-host",
            "level": 13,
            "description": "Synthetic finding",
            "source_ip": "192.0.2.10",
            "log": "Synthetic",
            "ts": datetime(2026, 11, 1, tzinfo=timezone.utc),
            "synthetic": True,
        },
    ]
    state = {
        "mitigations": {},
        "approvals": {},
        "events": [],
        "seenAlertIds": [],
    }
    calls = []

    def get_alerts(**kwargs):
        calls.append(kwargs)
        return [
            alert
            for alert in alerts
            if alert["synthetic"] is kwargs["synthetic"]
        ]

    def update_state(update):
        update(state)
        return deepcopy(state)

    monkeypatch.setattr(attacker_detection.database, "get_alerts", get_alerts)
    monkeypatch.setattr(
        attacker_detection.database, "get_attacker_detection_state", lambda: deepcopy(state)
    )
    monkeypatch.setattr(
        attacker_detection.database, "update_attacker_detection_state", update_state
    )

    response = client.post("/api/detection-agent/run")

    assert response.status_code == 200
    result = response.json()
    assert result["alertsScanned"] == 2
    assert result["history"]["attackers"] == 1
    assert [attack["alertId"] for attack in result["history"]["attacks"]] == ["12", "11"]
    assert result["history"]["attacks"][0]["sourceIp"] == "192.0.2.12"
    assert result["history"]["attacks"][0]["severity"] == "high"
    assert result["history"]["attacks"][1]["sourceIp"] is None
    assert len(result["history"]["events"]) == 2

    synthetic_response = client.post(
        "/api/detection-agent/run?include_synthetic=true"
    )
    assert synthetic_response.status_code == 200
    assert [
        attack["alertId"]
        for attack in synthetic_response.json()["history"]["attacks"]
    ] == ["10"]
    assert synthetic_response.json()["history"]["attacks"][0]["synthetic"] is True
    assert len(synthetic_response.json()["history"]["events"]) == 1

    history = client.get("/api/detection-agent/history")
    assert history.status_code == 200
    assert len(history.json()["attacks"]) == 2
    assert len(history.json()["events"]) == 2
    assert calls == [
        {"limit": 1000, "synthetic": False},
        {"limit": 1000, "synthetic": True},
        {"limit": 1000, "synthetic": False},
    ]


def test_mitigations_and_approval_gate_are_persisted_and_authenticated(monkeypatch):
    state = {
        "mitigations": {},
        "approvals": {},
        "events": [],
        "seenAlertIds": [],
    }
    actor = {
        "sub": "test-analyst",
        "preferred_username": "test-analyst",
        "realm_access": {"roles": ["analyst"]},
    }
    monkeypatch.setattr(attacker_detection.database, "get_alerts", lambda **_kwargs: [])

    def update_state(update):
        update(state)
        return deepcopy(state)

    monkeypatch.setattr(
        attacker_detection.database, "get_attacker_detection_state", lambda: deepcopy(state)
    )
    monkeypatch.setattr(
        attacker_detection.database, "update_attacker_detection_state", update_state
    )
    monkeypatch.setitem(
        app.dependency_overrides, require_approver, lambda: actor
    )

    mitigation = client.patch(
        "/api/detection-agent/mitigations/192.0.2.12",
        json={"stepId": "preserve-evidence", "status": "in_progress"},
    )
    assert mitigation.status_code == 200
    saved_step = mitigation.json()["mitigations"]["192.0.2.12"]["preserve-evidence"]
    assert saved_step["status"] == "in_progress"
    assert saved_step["updatedBy"] == "test-analyst"

    invalid_ip = client.patch(
        "/api/detection-agent/mitigations/not-an-ip",
        json={"stepId": "preserve-evidence", "status": "done"},
    )
    assert invalid_ip.status_code == 422

    request = client.post(
        "/api/detection-agent/approvals/192.0.2.12",
        json={
            "action": "block_ip",
            "reason": "Request review of this source address",
            "requestedBy": "spoofed-requester",
        },
    )
    assert request.status_code == 200
    approval = request.json()["approvals"]["192.0.2.12"][0]
    assert approval["requestedBy"] == "test-analyst"
    assert approval["status"] == "pending"

    duplicate = client.post(
        "/api/detection-agent/approvals/192.0.2.12",
        json={"action": "block_ip", "reason": "Another review request for this IP"},
    )
    assert duplicate.status_code == 409

    approval_id = approval["id"]
    self_review = client.patch(
        f"/api/detection-agent/approvals/192.0.2.12/{approval_id}",
        json={"decision": "approved"},
    )
    assert self_review.status_code == 403

    actor.update(
        {
            "sub": "reviewer-sub",
            "preferred_username": "reviewer",
            "realm_access": {"roles": ["approver"]},
        }
    )
    reviewed = client.patch(
        f"/api/detection-agent/approvals/192.0.2.12/{approval_id}",
        json={"decision": "approved", "reviewNote": "Validated and approved"},
    )
    assert reviewed.status_code == 200
    saved_approval = reviewed.json()["approvals"]["192.0.2.12"][0]
    assert saved_approval["status"] == "approved"
    assert saved_approval["reviewedBy"] == "reviewer"
    assert saved_approval["reviewNote"] == "Validated and approved"
    assert not any(event["kind"] == "response_action_executed" for event in state["events"])

    actor.update(
        {
            "sub": "test-analyst",
            "preferred_username": "test-analyst",
            "realm_access": {"roles": ["analyst"]},
        }
    )
    assert client.patch(
        f"/api/detection-agent/approvals/192.0.2.12/{approval_id}",
        json={"decision": "declined"},
    ).status_code == 409
