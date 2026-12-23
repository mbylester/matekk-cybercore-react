import csv
from io import StringIO
from urllib.parse import quote
from datetime import datetime, timedelta, timezone

import asyncio
import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from fastapi.testclient import TestClient

from app.data.mock_store import reset_state
from app.core import security
from app.core import oidc
from app.models.database_models import (
    Agent,
    AuditLog,
    Base,
    Case,
    CaseDetectionActionBaseline,
    CaseDetectionFeedback,
    CaseDetectionFeedbackAction,
    CaseTask,
    DetectionAlert,
    DetectionEvaluationRun,
    DetectionIncident,
    EntityRiskState,
    IngestedEvent,
)
from app.repositories import database
from app.repositories import operations_repository
from app.main import app
from app.api.routes import router as api_router
from app.api.routes.dashboard import _can_deliver_sse_event, _stream_clients, broadcast

client = TestClient(app)


def setup_function():
    reset_state()


@pytest.fixture
def supabase_test_database(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    monkeypatch.setattr(database, "SessionLocal", sessionmaker(bind=engine))
    monkeypatch.setattr(database, "get_keycloak_assignment_directory", lambda: None)
    yield
    engine.dispose()


def seed_detection_alert(alert_id=1159):
    with database.SessionLocal() as session:
        session.add(Agent(agent_id="test-agent", hostname="host-1"))
        session.add(
            DetectionAlert(
                id=alert_id,
                agent_id="test-agent",
                hostname="host-1",
                rule_id=1001,
                level=10,
                description="SSH authentication failed",
                source_ip="192.0.2.1",
                log="Failed password for root",
            )
        )
        session.commit()


def test_agent_owner_queries_are_limited_to_owned_agents(supabase_test_database, monkeypatch):
    with database.SessionLocal() as session:
        session.add_all([
            Agent(agent_id="owned-agent", hostname="owned-host", owner_user_id="owner-1"),
            Agent(agent_id="other-agent", hostname="other-host", owner_user_id="owner-2"),
        ])
        session.commit()
    assert database.get_agent_ids_for_owner("owner-1") == {"owned-agent"}
    monkeypatch.setattr(oidc, "_demo_auth_enabled", lambda: False)
    monkeypatch.setattr(oidc, "verify_access_token", lambda _token: {
        "sub": "owner-1", "realm_access": {"roles": ["agent-owner"]}
    })
    monkeypatch.setattr("app.main.verify_access_token", lambda _token: {
        "sub": "owner-1", "realm_access": {"roles": ["agent-owner"]}
    })

    response = client.get("/api/detection/agents", headers={"Authorization": "Bearer owner-token"})

    assert response.status_code == 200
    assert [agent["agent_id"] for agent in response.json()] == ["owned-agent"]


def test_admin_queries_cover_agents_owned_by_other_users(supabase_test_database, monkeypatch):
    with database.SessionLocal() as session:
        session.add_all([
            Agent(agent_id="owned-agent", hostname="owned-host", owner_user_id="owner-1"),
            Agent(agent_id="other-agent", hostname="other-host", owner_user_id="owner-2"),
        ])
        session.commit()
    monkeypatch.setattr(oidc, "_demo_auth_enabled", lambda: False)
    monkeypatch.setattr(oidc, "verify_access_token", lambda _token: {
        "sub": "owner-1", "realm_access": {"roles": ["admin"]}
    })
    monkeypatch.setattr("app.main.verify_access_token", lambda _token: {
        "sub": "owner-1", "realm_access": {"roles": ["admin"]}
    })

    response = client.get("/api/detection/agents", headers={"Authorization": "Bearer admin-token"})

    assert response.status_code == 200
    assert {agent["agent_id"] for agent in response.json()} == {"owned-agent", "other-agent"}


def allow_suppression_admin(monkeypatch):
    def require_viewer(credentials):
        if credentials is None or credentials.credentials != "admin-test-token":
            raise HTTPException(status_code=401, detail="Bearer access token required")
        return {
            "sub": "test-admin",
            "preferred_username": "test-admin",
            "realm_access": {"roles": ["admin"]},
        }

    monkeypatch.setattr(api_router, "require_viewer", require_viewer)
    return {"Authorization": "Bearer admin-test-token"}


def test_dashboard_read_routes_keep_frontend_shapes(supabase_test_database):
    seed_detection_alert()
    with database.SessionLocal() as session:
        session.add(Case(title="Persisted case", status="open", level=10, owner="Tier 1 Analyst"))
        session.commit()

    routes = {
        "/api/stats": "threatLevel",
        "/api/alerts": "title",
        "/api/cases": "title",
        "/api/volume": "day",
        "/api/csf": "key",
        "/api/mitre": "tactic",
        "/api/iocs": "value",
        "/api/assets": "hostname",
        "/api/playbooks": "steps",
        "/api/analysts": "role",
        "/api/geo": "origins",
        "/api/overview": "bySource",
        "/api/integrations": "latencyMs",
    }
    for path, expected_key in routes.items():
        response = client.get(path)
        assert response.status_code == 200, path
        payload = response.json()
        if isinstance(payload, list):
            assert expected_key in payload[0], path
        else:
            assert expected_key in payload, path

    overview = client.get("/api/overview").json()
    assert overview["record_limit"] == 100
    assert overview["topAttackers"] == [{"ip": "192.0.2.1", "count": 1}]
    assert overview["topTargets"] == [{"hostname": "host-1", "ip": None, "count": 1}]
    assert overview["bySource"] == [{"name": "Unspecified", "value": 1}]
    assert not {"posture", "mini", "killChain", "heatmap"} & overview.keys()

    network = client.get("/api/network").json()
    assert set(network) == {"nodes", "links"}
    assert {node["label"].casefold() for node in network["nodes"]}.isdisjoint({"splunk", "iris"})
    assert all(
        node_id in {node["id"] for node in network["nodes"]}
        for link in network["links"]
        for node_id in link
    )
    assert client.get("/api/health").json()["ok"] is True


def test_synthetic_alert_is_separate_from_operational_dashboard(supabase_test_database):
    with database.SessionLocal() as session:
        session.add(Agent(agent_id="lab-agent", hostname="lab-host"))
        session.add(
            DetectionAlert(
                agent_id="lab-agent",
                hostname="lab-host",
                rule_id=1001,
                level=6,
                description="Operational detection",
                source_ip="192.0.2.10",
                log="Operational event",
            )
        )
        session.add(
            DetectionAlert(
                agent_id="lab-agent",
                hostname="lab-host",
                rule_id=4101,
                level=6,
                description="Synthetic lab detection",
                source_ip=None,
                event_id="1",
                synthetic=True,
                log="Synthetic process event",
            )
        )
        session.commit()

    operational = client.get("/api/detection/alerts").json()
    assert len(operational) == 1
    assert operational[0]["synthetic"] is False
    synthetic = client.get("/api/detection/alerts?synthetic=true").json()
    assert len(synthetic) == 1
    assert synthetic[0]["synthetic"] is True
    assert "event_id" not in synthetic[0]
    all_alerts = client.get("/api/detection/alerts?include_synthetic=true").json()
    assert len(all_alerts) == 2
    overview = client.get("/api/overview").json()
    assert overview["topAttackers"] == [{"ip": "192.0.2.10", "count": 1}]
    assert overview["topTargets"] == [{"hostname": "lab-host", "ip": None, "count": 1}]
    assert overview["bySource"] == [{"name": "Unspecified", "value": 1}]
    assert {alert["synthetic"] for alert in all_alerts} == {False, True}
    assert len(client.get("/api/alerts").json()) == 1


def test_incident_and_entity_risk_routes_exclude_synthetic_by_default(
    supabase_test_database,
):
    now = datetime.now(timezone.utc)
    with database.SessionLocal() as session:
        session.add_all(
            [
                DetectionIncident(
                    incident_key="operational-incident",
                    hostname="host-1",
                    title="Operational incident",
                    status="open",
                    level=10,
                    risk_score=20,
                    started_at=now,
                    last_seen=now,
                    synthetic=False,
                    alert_count=1,
                    event_timeline=[],
                    event_fingerprints=[],
                    entities={"host": "host-1"},
                    mitre_techniques=["T1110.001"],
                ),
                DetectionIncident(
                    incident_key="synthetic-incident",
                    hostname="lab-host",
                    title="Synthetic incident",
                    status="open",
                    level=13,
                    risk_score=26,
                    started_at=now,
                    last_seen=now,
                    synthetic=True,
                    alert_count=1,
                    event_timeline=[],
                    event_fingerprints=[],
                    entities={"host": "lab-host"},
                    mitre_techniques=["T1059.001"],
                ),
                EntityRiskState(
                    entity_type="host",
                    entity_value="host-1",
                    synthetic=False,
                    risk_score=20,
                    last_seen=now,
                ),
                EntityRiskState(
                    entity_type="host",
                    entity_value="lab-host",
                    synthetic=True,
                    risk_score=26,
                    last_seen=now,
                ),
            ]
        )
        session.commit()

    incidents = client.get("/api/incidents").json()
    assert len(incidents) == 1
    assert incidents[0]["mitre_techniques"] == ["T1110.001"]
    assert len(client.get("/api/incidents?include_synthetic=true").json()) == 2
    assert client.get(f"/api/incidents/{incidents[0]['id']}").status_code == 200
    assert client.get("/api/incidents/entity-risk").json()[0]["entity_value"] == "host-1"
    assert client.get("/api/incidents/entity-risk?include_synthetic=true").json()[0][
        "entity_value"
    ] == "lab-host"


def test_detection_coverage_endpoint_reports_rules_tests_and_collection_state(
    supabase_test_database,
):
    response = client.get("/api/detection/coverage")

    assert response.status_code == 200
    coverage = {item["id"]: item for item in response.json()["techniques"]}
    assert coverage["T1059.001"]["covered"] is True
    assert coverage["T1059.001"]["rule_ids"] == [
        4102,
        4301,
        5695,
        5696,
        6017,
        9201,
        9205,
    ]
    assert coverage["T1059.003"]["coverage_state"] == "covered"
    assert coverage["T1562.002"]["coverage_state"] == "covered"
    assert 5170 in coverage["T1562.002"]["rule_ids"]
    assert coverage["T1562.002"]["has_tests"] is True
    assert "count" not in coverage["T1059.001"]
    assert "Test references are not run-result evidence" in response.json()["note"]


def test_controlled_detectability_check_reports_synthetic_rule_matches(
    supabase_test_database,
):
    response = client.post("/api/detection/coverage/T1059.001/test")

    assert response.status_code == 200
    result = response.json()
    assert result["technique_id"] == "T1059.001"
    assert result["alert_created"] is False
    assert result["summary"]["tested_rules"] >= 5
    assert "collector delivery" in result["scope"]
    assert any(rule["status"] == "passed" for rule in result["rules"])
    correlation_results = [
        rule for rule in result["rules"] if rule["rule_id"] in {9201, 9205}
    ]
    assert correlation_results
    assert all(rule["status"] == "not_testable" for rule in correlation_results)
    assert all("multi-event sequence" in rule["reason"] for rule in correlation_results)
    assert all(rule["title"] for rule in correlation_results)
    newly_fixture_backed_rules = [
        rule for rule in result["rules"] if rule["rule_id"] in {4102, 4301}
    ]
    assert len(newly_fixture_backed_rules) == 2
    assert all(rule["status"] == "passed" for rule in newly_fixture_backed_rules)
    assert all(
        rule["positive"]["matched"] and not rule["negative"]["matched"]
        for rule in newly_fixture_backed_rules
    )
    for rule in result["rules"]:
        if rule["status"] == "passed":
            assert rule["positive"]["matched"] is True
            assert rule["negative"]["matched"] is False


def test_controlled_detectability_check_rejects_unknown_technique(
    supabase_test_database,
):
    response = client.post("/api/detection/coverage/T0000/test")

    assert response.status_code == 404


def test_detection_operations_dashboard_excludes_synthetic_activity(supabase_test_database):
    seed_detection_alert(1159)
    with database.SessionLocal() as session:
        session.add(
            DetectionAlert(
                id=1160,
                agent_id="test-agent",
                hostname="lab-host",
                rule_id=1001,
                level=10,
                description="Synthetic SSH authentication failed",
                source_ip="192.0.2.2",
                log="Failed password for root",
                synthetic=True,
            )
        )
        session.add(
            IngestedEvent(
                agent_id="test-agent",
                hostname="host-1",
                event_time=datetime.now(timezone.utc),
                source_type="log",
                event_id="4625",
                synthetic=False,
                normalized_event={
                    "hostname": "host-1",
                    "event_time": datetime.now(timezone.utc).isoformat(),
                    "event_id": "4625",
                    "channel": "Security",
                    "log": "failed logon",
                    "platform": "windows",
                    "synthetic": False,
                },
                received_at=datetime.now(timezone.utc),
            )
        )
        session.add(
            IngestedEvent(
                agent_id="test-agent",
                hostname="host-1",
                event_time=datetime.now(timezone.utc),
                source_type="log",
                event_id="4625",
                synthetic=False,
                normalized_event={
                    "hostname": "host-1",
                    "event_time": datetime.now(timezone.utc).isoformat(),
                    "fields": {"EventID": "4625", "Channel": "Security"},
                    "log": "nested event fields",
                    "synthetic": False,
                },
                received_at=datetime.now(timezone.utc),
            )
        )
        session.add(
            IngestedEvent(
                agent_id="test-agent",
                hostname="lab-host",
                event_time=datetime.now(timezone.utc),
                source_type="log",
                event_id="4625",
                synthetic=True,
                normalized_event={
                    "hostname": "lab-host",
                    "event_time": datetime.now(timezone.utc).isoformat(),
                    "event_id": "4625",
                    "channel": "Security",
                    "log": "synthetic failed logon",
                    "platform": "windows",
                    "synthetic": True,
                },
                received_at=datetime.now(timezone.utc),
            )
        )
        session.commit()

    response = client.get("/api/detection/operations")

    assert response.status_code == 200
    metrics = response.json()
    assert metrics["alerts"]["total"] == 1
    assert [
        rule["rule_id"] for rule in metrics["rules"]["top_noisy"]
    ] == [1001]
    assert metrics["sources"]["total_events"] == 2
    assert metrics["source_alerts"] == {"active": [], "history": []}
    security_source = next(
        source for source in metrics["sources"]["sources"]
        if source["source_id"] == "windows-security"
    )
    assert security_source["status"] == "healthy"
    assert security_source["events_sampled_24h"] == 2
    assert security_source["missing_field_counts_sampled"]["event_id"] == 0
    assert metrics["coverage"]["summary"]["attack_validated"] == 0
    coverage = metrics["coverage"]
    assert coverage["summary"]["claimed_covered"] == sum(
        technique["claimed_covered"] for technique in coverage["techniques"]
    )
    assert coverage["summary"]["claimed_covered"] > coverage["summary"]["covered"]


def test_source_health_alerts_are_idempotent_and_recover(supabase_test_database):
    now = datetime(2026, 11, 21, tzinfo=timezone.utc)
    stale_source = {
        "source_id": "windows-sysmon",
        "status": "stale",
        "events_sampled_24h": 3,
    }

    opened = operations_repository.record_source_health_statuses(
        [stale_source],
        evaluated_at=now,
    )
    repeated = operations_repository.record_source_health_statuses(
        [stale_source],
        evaluated_at=now + timedelta(minutes=1),
    )
    unknown_sample = operations_repository.record_source_health_statuses(
        [{**stale_source, "status": "unverified_sample_limit"}],
        evaluated_at=now + timedelta(minutes=2),
    )
    active = operations_repository.get_source_health_alerts(["windows-sysmon"])

    assert opened == [{
        "source_id": "windows-sysmon",
        "event_type": "opened",
        "previous_status": None,
        "status": "stale",
    }]
    assert repeated == []
    assert unknown_sample == []
    assert len(active["active"]) == 1
    assert active["history"][0]["event_type"] == "opened"

    recovered = operations_repository.record_source_health_statuses(
        [{**stale_source, "status": "healthy"}],
        evaluated_at=now + timedelta(minutes=3),
    )
    result = operations_repository.get_source_health_alerts(["windows-sysmon"])

    assert recovered[0]["event_type"] == "recovered"
    assert result["active"] == []
    assert [event["event_type"] for event in result["history"]] == [
        "recovered",
        "opened",
    ]


def test_analyst_feedback_and_reviewed_evaluation_gate(supabase_test_database, monkeypatch):
    seed_detection_alert(1159)
    with database.SessionLocal() as session:
        session.add(
            DetectionAlert(
                id=1160,
                agent_id="test-agent",
                hostname="lab-host",
                rule_id=1001,
                level=10,
                description="Synthetic SSH authentication failed",
                source_ip="192.0.2.2",
                log="Failed password for root",
                synthetic=True,
            )
        )
        session.commit()

    feedback = client.post(
        "/api/detection/alerts/1159/feedback",
        json={"verdict": "false_positive", "reason": "Approved administrator maintenance activity"},
    )
    assert feedback.status_code == 201
    assert feedback.json()["actor_username"] == "test-analyst"
    assert feedback.json()["review_status"] == "pending"

    synthetic_feedback = client.post(
        "/api/detection/alerts/1160/feedback",
        json={"verdict": "false_positive", "reason": "Synthetic test alert should be excluded"},
    )
    assert synthetic_feedback.status_code == 422

    report = {
        "validation_status": "metrics_available",
        "labeled_attack_events": 10,
        "labeled_benign_events": 10,
        "mean_time_to_detect_seconds": 2.5,
        "per_technique": {
            "T1059.001": {
                "attempted": 10,
                "sample_thresholds_met": True,
                "precision": 0.95,
                "recall": 0.9,
            }
        },
    }
    submitted = client.post(
        "/api/detection/evaluations",
        json={
            "run_name": "reviewed powershell evaluation",
            "dataset_name": "isolated-lab-run",
            "dataset_kind": "atomic_lab",
            "report": report,
            "positive_test_ids": ["atomic-test-1"],
            "negative_test_ids": ["benign-admin-test"],
        },
    )
    assert submitted.status_code == 201
    run_id = submitted.json()["id"]
    details = client.get(f"/api/detection/evaluations/{run_id}")
    assert details.status_code == 200
    assert details.json()["report"]["labeled_attack_events"] == 10
    unreviewed_coverage = client.get("/api/detection/coverage").json()
    assert not next(
        item for item in unreviewed_coverage["techniques"]
        if item["id"] == "T1059.001"
    )["attack_validated"]

    monkeypatch.setitem(
        app.dependency_overrides,
        oidc.require_admin,
        lambda: {
            "sub": "test-admin",
            "preferred_username": "test-admin",
            "realm_access": {"roles": ["admin"]},
        },
    )
    monkeypatch.setitem(
        app.dependency_overrides,
        oidc.require_analyst,
        lambda: {"sub": "test-admin", "realm_access": {"roles": ["admin"]}},
    )
    verified = client.post(
        f"/api/detection/evaluations/{run_id}/verify",
        json={
            "technique_ids": ["T1059.001"],
            "minimum_precision": 0.9,
            "minimum_recall": 0.8,
            "minimum_samples": 10,
            "reason": "Reviewed source run and matching benign baseline",
        },
    )
    assert verified.status_code == 200
    assert verified.json()["verified_techniques"] == ["T1059.001"]
    coverage = client.get("/api/detection/coverage").json()
    validated = next(item for item in coverage["techniques"] if item["id"] == "T1059.001")
    assert validated["attack_validated"] is True
    assert validated["validation_evidence"]["run_id"] == run_id

    reviewed = client.put(
        f"/api/detection/feedback/{feedback.json()['id']}/review",
        json={"review_note": "Queued for tuning review; do not disable automatically"},
    )
    assert reviewed.status_code == 200
    assert reviewed.json()["review_status"] == "reviewed"


def test_tool_attribution_report_is_audited_and_included_in_alert_list(
    supabase_test_database,
):
    seed_detection_alert(1159)
    with database.SessionLocal() as session:
        session.add(
            DetectionAlert(
                id=1160,
                agent_id="test-agent",
                hostname="host-1",
                rule_id=1001,
                level=10,
                description="Synthetic test alert",
                source_ip="192.0.2.2",
                log="Synthetic test event",
                synthetic=True,
            )
        )
        session.commit()

    reported = client.post(
        "/api/detection/alerts/1159/tool-attribution",
        json={"reported_tool": "  Burp Suite  "},
    )

    assert reported.status_code == 201
    assert reported.json()["reported_tool"] == "Burp Suite"
    assert reported.json()["source"] == "user_reported"
    assert reported.json()["confidence"] == "unverified"
    assert reported.json()["reported_by"] == "test-analyst"

    listed_alert = next(
        alert for alert in client.get("/api/alerts").json() if alert["id"] == "1159"
    )
    assert listed_alert["reportedToolAttribution"] == reported.json()
    detection_listed_alert = next(
        alert
        for alert in client.get("/api/detection/alerts").json()
        if str(alert["id"]) == "1159"
    )
    assert detection_listed_alert["reportedToolAttribution"] == reported.json()
    detailed_alert = client.get("/api/alerts/1159")
    assert detailed_alert.status_code == 200
    assert detailed_alert.json()["reportedToolAttribution"] == reported.json()

    with database.SessionLocal() as session:
        audit = session.query(AuditLog).filter_by(
            entity_type="alert",
            entity_id="1159",
            action="analyst_tool_attribution_reported",
        ).one()
    assert audit.payload == {"reported_tool": "Burp Suite"}

    synthetic_report = client.post(
        "/api/detection/alerts/1160/tool-attribution",
        json={"reported_tool": "Burp Suite"},
    )
    assert synthetic_report.status_code == 422
    assert client.post(
        "/api/detection/alerts/9999/tool-attribution",
        json={"reported_tool": "Burp Suite"},
    ).status_code == 404


def test_source_health_handles_nul_json_and_excludes_synthetic_events(
    supabase_test_database,
):
    now = datetime.now(timezone.utc)
    with database.SessionLocal() as session:
        session.add(Agent(agent_id="health-agent", hostname="HEALTH-HOST"))
        session.add_all(
            [
                IngestedEvent(
                    agent_id="health-agent",
                    hostname="HEALTH-HOST",
                    event_time=now,
                    source_type="log",
                    event_id="4625",
                    synthetic=False,
                    normalized_event={
                        "channel": "Security",
                        "event_id": "4625",
                        "hostname": "HEALTH-HOST",
                        "log": "event text with \x00 byte",
                        "synthetic": False,
                    },
                    received_at=now,
                ),
                IngestedEvent(
                    agent_id="health-agent",
                    hostname="HEALTH-HOST",
                    event_time=now,
                    source_type="log",
                    event_id="4625",
                    synthetic=True,
                    normalized_event={
                        "channel": "Security",
                        "event_id": "4625",
                        "hostname": "HEALTH-HOST",
                        "log": "synthetic event",
                        "synthetic": True,
                    },
                    received_at=now,
                ),
            ]
        )
        session.commit()

    response = client.get("/api/detection/source-health")

    assert response.status_code == 200
    payload = response.json()
    assert payload["sampled_events"] == 1
    assert payload["total_events"] == 1
    security_source = next(
        source for source in payload["sources"]
        if source["source_id"] == "windows-security"
    )
    assert security_source["events_sampled_24h"] == 1


def test_source_health_reads_event_id_from_normalized_event(
    supabase_test_database,
):
    now = datetime.now(timezone.utc)
    with database.SessionLocal() as session:
        session.add(Agent(agent_id="health-agent", hostname="HEALTH-HOST"))
        session.add(
            IngestedEvent(
                agent_id="health-agent",
                hostname="HEALTH-HOST",
                event_time=now,
                source_type="log",
                event_id=None,
                synthetic=False,
                normalized_event={
                    "channel": "Security",
                    "event_id": "4625",
                    "hostname": "HEALTH-HOST",
                    "log": "event text",
                    "synthetic": False,
                },
                received_at=now,
            )
        )
        session.commit()

    response = client.get("/api/detection/source-health")

    assert response.status_code == 200
    security_source = next(
        source for source in response.json()["sources"]
        if source["source_id"] == "windows-security"
    )
    assert security_source["events_sampled_24h"] == 1
    assert security_source["missing_field_counts_sampled"]["event_id"] == 0
    assert security_source["field_completeness_sampled"]["event_id"] == 1.0


def test_case_closure_feedback_enters_analyst_queue(supabase_test_database, monkeypatch):
    seed_detection_alert(1159)
    created = client.post(
        "/api/cases",
        json={
            "title": "Credential compromise",
            "severity": "high",
            "summary": "Investigate the affected endpoint.",
            "owner": "Tier 1 Analyst",
        },
    )
    assert created.status_code == 201
    with database.SessionLocal() as session:
        case = session.get(Case, 1)
        alert = session.get(DetectionAlert, 1159)
        alert.case_id = case.id
        alert.mitre_technique = "T1059.001"
        session.add(
            DetectionAlert(
                id=1160,
                agent_id="test-agent",
                hostname="lab-host",
                rule_id=9999,
                level=10,
                description="Synthetic alert linked for fixture coverage",
                synthetic=True,
                case_id=case.id,
                mitre_technique="T1059.001",
            )
        )
        session.commit()

    closed = client.patch(
        "/api/cases/C-001",
        json={
            "status": "closed",
            "closureReview": {
                "outcome": "confirmed_incident",
                "rootCause": "Compromised credentials",
                "impact": "One endpoint was accessed.",
                "resolution": "Revoked credentials and restored the endpoint.",
                "lessonsLearned": "Expand MFA coverage.",
            },
        },
    )
    assert closed.status_code == 200

    operations = client.get("/api/detection/operations")
    assert operations.status_code == 200
    queue = operations.json()["feedback"]["case_closure_queue"]
    assert len(queue) == 1
    item = queue[0]
    assert item["case_identifier"] == "C-001"
    assert item["outcome"] == "confirmed_incident"
    assert item["root_cause"] == "Compromised credentials"
    assert item["alert_ids"] == [1159]
    assert item["rule_ids"] == [1001]
    assert item["technique_ids"] == ["T1059.001"]
    assert item["review_status"] == "pending"

    invalid_review = client.put(
        f"/api/detection/case-feedback/{item['id']}/review",
        json={"review_note": "Reviewed"},
    )
    assert invalid_review.status_code == 422
    missing_assignment = client.put(
        f"/api/detection/case-feedback/{item['id']}/review",
        json={
            "disposition": "add_regression_tests",
            "review_note": "Validated coverage gap; add a regression test.",
        },
    )
    assert missing_assignment.status_code == 422
    due_at = (datetime.now(timezone.utc) + timedelta(days=7)).isoformat()
    reviewed = client.put(
        f"/api/detection/case-feedback/{item['id']}/review",
        json={
            "disposition": "add_regression_tests",
            "review_note": "Validated coverage gap; add a regression test.",
            "action_owner_sub": "test-analyst",
            "action_due_at": due_at,
        },
    )
    assert reviewed.status_code == 200
    assert reviewed.json()["review_status"] == "reviewed"
    assert reviewed.json()["reviewed_by_username"] == "test-analyst"
    assert reviewed.json()["disposition"] == "add_regression_tests"
    assert reviewed.json()["action_status"] == "open"
    assert reviewed.json()["action_owner_sub"] == "test-analyst"
    assigned_actions = client.get("/api/detection/case-actions")
    assert assigned_actions.status_code == 200
    assert assigned_actions.json()["total"] == 1
    assert assigned_actions.json()["items"][0]["id"] == item["id"]

    monkeypatch.setitem(
        app.dependency_overrides,
        oidc.require_analyst,
        lambda: {
            "sub": "other-analyst",
            "preferred_username": "other-analyst",
            "realm_access": {"roles": ["analyst"]},
        },
    )
    assert client.get("/api/detection/case-actions").json()["total"] == 0
    monkeypatch.setitem(
        app.dependency_overrides,
        oidc.require_analyst,
        lambda: {
            "sub": "test-analyst",
            "preferred_username": "test-analyst",
            "realm_access": {"roles": ["analyst"]},
        },
    )

    active_feedback = client.get("/api/detection/operations").json()["feedback"]
    assert active_feedback["active_case_action_total"] == 1
    active_action = active_feedback["case_improvement_actions"][0]
    assert active_action["id"] == item["id"]
    assert active_action["action_owner_sub"] == "test-analyst"
    assert active_action["action_due_at"]

    now = datetime.now(timezone.utc)
    with database.SessionLocal() as session:
        runs = [
            DetectionEvaluationRun(
                run_name="Unverified action evaluation",
                dataset_name="case validation",
                dataset_kind="atomic_lab",
                report={},
                positive_test_ids=["positive"],
                negative_test_ids=["negative"],
                verified_techniques=["T1059.001"],
                submitted_by_sub="test-analyst",
                submitted_by_username="test-analyst",
            ),
            DetectionEvaluationRun(
                run_name="Mismatched action evaluation",
                dataset_name="case validation",
                dataset_kind="atomic_lab",
                report={},
                positive_test_ids=["positive"],
                negative_test_ids=["negative"],
                verified_techniques=["T1078"],
                verification_reason="Verified a different technique in the test dataset.",
                submitted_by_sub="test-analyst",
                submitted_by_username="test-analyst",
                verified_by_sub="test-admin",
                verified_by_username="test-admin",
                verified_at=now,
            ),
            DetectionEvaluationRun(
                run_name="Matching action evaluation",
                dataset_name="case validation",
                dataset_kind="atomic_lab",
                report={
                    "validation_status": "metrics_available",
                    "per_rule": {
                        "1001": {
                            "precision": 0.8,
                            "recall": 0.9,
                            "sample_thresholds_met": True,
                        }
                    },
                    "per_technique": {
                        "T1059.001": {
                            "precision": 0.8,
                            "recall": 0.9,
                            "detection_rate": 0.9,
                            "sample_thresholds_met": True,
                        }
                    },
                },
                positive_test_ids=["positive"],
                negative_test_ids=["negative"],
                verified_techniques=["T1059.001"],
                verification_reason="Verified the linked technique with the required test evidence.",
                submitted_by_sub="test-analyst",
                submitted_by_username="test-analyst",
                verified_by_sub="test-admin",
                verified_by_username="test-admin",
                verified_at=now,
                created_at=now,
            ),
            DetectionEvaluationRun(
                run_name="Baseline action evaluation",
                dataset_name="case validation",
                dataset_kind="atomic_lab",
                report={
                    "validation_status": "metrics_available",
                    "per_rule": {
                        "1001": {
                            "precision": 0.6,
                            "recall": 0.5,
                            "sample_thresholds_met": True,
                        }
                    },
                    "per_technique": {
                        "T1059.001": {
                            "precision": 0.6,
                            "recall": 0.5,
                            "detection_rate": 0.5,
                            "sample_thresholds_met": True,
                        }
                    },
                },
                positive_test_ids=["positive"],
                negative_test_ids=["negative"],
                verified_techniques=[],
                submitted_by_sub="test-analyst",
                submitted_by_username="test-analyst",
                created_at=now - timedelta(hours=1),
            ),
        ]
        session.add_all(runs)
        session.flush()
        unverified_run_id, mismatched_run_id, matching_run_id, baseline_run_id = [
            run.id for run in runs
        ]
        session.commit()

    action_url = f"/api/detection/case-feedback/{item['id']}/action"
    completion = {
        "action_status": "completed",
        "action_owner_sub": "test-analyst",
        "action_due_at": due_at,
        "completion_note": "Regression tests now cover the detection gap.",
    }
    unverified_completion = client.put(
        action_url,
        json={**completion, "validation_run_id": unverified_run_id},
    )
    assert unverified_completion.status_code == 422
    assert "administrator-verified" in str(unverified_completion.json())
    mismatched_completion = client.put(
        action_url,
        json={**completion, "validation_run_id": mismatched_run_id},
    )
    assert mismatched_completion.status_code == 422
    assert "does not cover all case techniques" in str(mismatched_completion.json())
    missing_baseline = client.put(
        action_url,
        json={**completion, "validation_run_id": matching_run_id},
    )
    assert missing_baseline.status_code == 422
    assert "requires a baseline evaluation run" in str(missing_baseline.json())
    completed = client.put(
        action_url,
        json={
            **completion,
            "baseline_run_id": baseline_run_id,
            "validation_run_id": matching_run_id,
        },
    )
    assert completed.status_code == 200
    assert completed.json()["action_status"] == "completed"
    assert completed.json()["validation_run_id"] == matching_run_id
    assert completed.json()["completed_by_username"] == "test-analyst"
    assert client.get("/api/detection/case-actions").json()["total"] == 0

    refreshed = client.get("/api/detection/operations").json()["feedback"]
    assert refreshed["pending_case_closure_total"] == 0
    assert refreshed["active_case_action_total"] == 0
    assert refreshed["recent_case_closures"][0]["review_note"] == (
        "Validated coverage gap; add a regression test."
    )
    with database.SessionLocal() as session:
        repeated_case = Case(
            title="Subsequent confirmed case",
            status="closed",
            level=7,
            owner="Tier 1 Analyst",
        )
        session.add(repeated_case)
        session.flush()
        session.add(
            CaseDetectionFeedback(
                case_id=repeated_case.id,
                case_title=repeated_case.title,
                closed_at=now + timedelta(days=1),
                outcome="confirmed_incident",
                resolution="Investigated and contained the repeated activity.",
                alert_ids=[],
                rule_ids=[1001],
                technique_ids=["T1059.001"],
                unmapped_alert_ids=[],
                submitted_by_sub="test-analyst",
                submitted_by_username="test-analyst",
                created_at=now + timedelta(days=1),
            )
        )
        session.commit()
    effectiveness = client.get("/api/detection/case-action-effectiveness")
    assert effectiveness.status_code == 200
    action_metrics = effectiveness.json()
    assert action_metrics["completed_actions"] == 1
    assert action_metrics["paired_actions"] == 1
    assert action_metrics["repeat_incident_references"] == 1
    assert action_metrics["regression_policy"] == {
        "max_precision_recall_drop_percentage_points": 5,
        "max_false_positive_rate_increase_percentage_points": 2,
    }
    assert action_metrics["mean_metric_deltas"]["recall"] == pytest.approx(0.4)
    completed_action = action_metrics["recent_completed_actions"][0]
    assert completed_action["target_metric_coverage_before"]["percentage"] == 1
    assert completed_action["target_metric_coverage_after"]["percentage"] == 1
    assert completed_action["verified_technique_coverage_before"] == 0
    assert completed_action["verified_technique_coverage_after"] == 1
    target_deltas = {
        target["identifier"]: target for target in completed_action["target_metrics"]
    }
    assert target_deltas["T1059.001"]["metrics"]["recall"]["delta"] == pytest.approx(0.4)
    assert target_deltas["1001"]["metrics"]["precision"]["delta"] == pytest.approx(0.2)
    assert completed_action["subsequent_confirmed_incidents"][0]["case_identifier"].startswith("C-")
    with database.SessionLocal() as session:
        review_audit = session.query(AuditLog).filter_by(
            action="case_detection_feedback_reviewed"
        ).order_by(AuditLog.id.desc()).first()
    assert review_audit is not None
    review_details = review_audit.payload or {}
    assert review_details["disposition"] == "add_regression_tests"
    with database.SessionLocal() as session:
        action_audit = session.query(AuditLog).filter_by(
            action="case_detection_action_updated"
        ).order_by(AuditLog.id.desc()).first()
    assert action_audit is not None
    action_details = action_audit.payload or {}
    assert action_details["validation_run_id"] == matching_run_id
    assert action_details["status"] == "completed"


def test_detection_action_regression_blocks_completion_and_admin_override_is_audited(
    supabase_test_database,
    monkeypatch,
):
    now = datetime.now(timezone.utc)
    analyst = {
        "sub": "gate-analyst",
        "preferred_username": "gate-analyst",
        "realm_access": {"roles": ["analyst"]},
    }
    admin = {
        "sub": "gate-admin",
        "preferred_username": "gate-admin",
        "realm_access": {"roles": ["admin"]},
    }
    monkeypatch.setitem(app.dependency_overrides, oidc.require_analyst, lambda: analyst)

    baseline_report = {
        "validation_status": "metrics_available",
        "precision": 0.96,
        "recall": 0.96,
        "false_positive_rate": 0.01,
        "per_rule": {
            "1001": {
                "precision": 0.96,
                "recall": 0.96,
                "sample_thresholds_met": True,
            }
        },
        "per_technique": {
            "T1059.001": {
                "precision": 0.96,
                "recall": 0.96,
                "detection_rate": 0.96,
                "sample_thresholds_met": True,
            }
        },
    }
    follow_up_report = {
        "validation_status": "metrics_available",
        "precision": 0.88,
        "recall": 0.9,
        "false_positive_rate": 0.04,
        "per_rule": {
            "1001": {
                "precision": 0.88,
                "recall": 0.9,
                "sample_thresholds_met": True,
            }
        },
        "per_technique": {
            "T1059.001": {
                "precision": 0.88,
                "recall": 0.9,
                "detection_rate": 0.9,
                "sample_thresholds_met": True,
            }
        },
    }
    with database.SessionLocal() as session:
        case = Case(
            title="Regression gate case",
            status="closed",
            level=7,
            owner="Tier 1 Analyst",
        )
        session.add(case)
        session.flush()
        feedback = CaseDetectionFeedback(
            case_id=case.id,
            case_title=case.title,
            closed_at=now - timedelta(hours=2),
            outcome="confirmed_incident",
            resolution="Investigation established a linked detection gap.",
            alert_ids=[],
            rule_ids=[1001],
            technique_ids=["T1059.001"],
            unmapped_alert_ids=[],
            review_status="reviewed",
            submitted_by_sub="gate-analyst",
            submitted_by_username="gate-analyst",
            reviewed_by_sub="gate-analyst",
            reviewed_by_username="gate-analyst",
            reviewed_at=now - timedelta(hours=2),
        )
        session.add(feedback)
        session.flush()
        baseline = DetectionEvaluationRun(
            run_name="Regression baseline",
            dataset_name="gate dataset",
            dataset_kind="atomic_lab",
            report=baseline_report,
            positive_test_ids=["attack-1"],
            negative_test_ids=["benign-1"],
            verified_techniques=[],
            submitted_by_sub="gate-analyst",
            submitted_by_username="gate-analyst",
            created_at=now - timedelta(hours=1, minutes=30),
        )
        follow_up = DetectionEvaluationRun(
            run_name="Regressed follow-up",
            dataset_name="gate dataset",
            dataset_kind="atomic_lab",
            report=follow_up_report,
            positive_test_ids=["attack-1"],
            negative_test_ids=["benign-1"],
            verified_techniques=["T1059.001"],
            submitted_by_sub="gate-analyst",
            submitted_by_username="gate-analyst",
            verified_by_sub="gate-admin",
            verified_by_username="gate-admin",
            verified_at=now - timedelta(minutes=10),
            created_at=now - timedelta(minutes=15),
        )
        clean_follow_up = DetectionEvaluationRun(
            run_name="Remediated follow-up",
            dataset_name="gate dataset",
            dataset_kind="atomic_lab",
            report=baseline_report,
            positive_test_ids=["attack-1"],
            negative_test_ids=["benign-1"],
            verified_techniques=["T1059.001"],
            submitted_by_sub="gate-analyst",
            submitted_by_username="gate-analyst",
            verified_by_sub="gate-admin",
            verified_by_username="gate-admin",
            verified_at=now - timedelta(minutes=2),
            created_at=now - timedelta(minutes=3),
        )
        session.add_all([baseline, follow_up, clean_follow_up])
        session.flush()
        action = CaseDetectionFeedbackAction(
            feedback_id=feedback.id,
            disposition="update_rule",
            action_status="in_progress",
            action_owner_sub="gate-analyst",
            action_owner_username="gate-analyst",
            action_due_at=now + timedelta(days=1),
            created_at=now - timedelta(hours=1),
        )
        session.add(action)
        session.add(
            CaseDetectionActionBaseline(
                feedback_id=feedback.id,
                validation_run_id=baseline.id,
                selected_by_sub="gate-analyst",
                selected_by_username="gate-analyst",
                selected_at=now - timedelta(minutes=20),
            )
        )
        session.commit()
        feedback_id = feedback.id
        baseline_id = baseline.id
        follow_up_id = follow_up.id
        clean_follow_up_id = clean_follow_up.id

    request_body = {
        "action_status": "completed",
        "action_owner_sub": "gate-analyst",
        "action_due_at": (now + timedelta(days=1)).isoformat(),
        "baseline_run_id": baseline_id,
        "validation_run_id": follow_up_id,
        "completion_note": "Reviewed regression results and retained evidence.",
    }
    blocked = client.put(
        f"/api/detection/case-feedback/{feedback_id}/action",
        json=request_body,
    )
    assert blocked.status_code == 409
    assert "regression gate blocked completion" in str(blocked.json()).lower()

    with database.SessionLocal() as session:
        action = session.get(CaseDetectionFeedbackAction, feedback_id)
        assert action.action_status == "blocked"
        assert action.completed_at is None
        assert action.regression_baseline_run_id == baseline_id
        assert action.regression_validation_run_id == follow_up_id
        assert action.regression_details
        assert action.baseline.validation_run_id == baseline_id

    snapshot = client.get("/api/detection/operations").json()["feedback"]
    serialized_action = next(
        item for item in snapshot["case_improvement_actions"]
        if item["id"] == feedback_id
    )
    assert serialized_action["regression_baseline_run_id"] == baseline_id
    assert serialized_action["regression_validation_run_id"] == follow_up_id
    assert serialized_action["regression_details"]

    revalidated = client.put(
        f"/api/detection/case-feedback/{feedback_id}/action",
        json={
            **request_body,
            "validation_run_id": clean_follow_up_id,
            "completion_note": "Revalidated after remediation with clean metrics.",
        },
    )
    assert revalidated.status_code == 200, revalidated.json()
    assert revalidated.json()["action_status"] == "completed"
    assert revalidated.json()["regression_details"] is None
    with database.SessionLocal() as session:
        remediated_audit = session.query(AuditLog).filter_by(
            action="case_detection_action_regression_remediated"
        ).order_by(AuditLog.id.desc()).first()
    assert remediated_audit is not None
    remediated_details = remediated_audit.payload or {}
    assert remediated_details["validation_run_id"] == clean_follow_up_id
    assert remediated_details["resolution_seconds"] >= 0
    assert remediated_details["regressions"]

    blocked_again = client.put(
        f"/api/detection/case-feedback/{feedback_id}/action",
        json=request_body,
    )
    assert blocked_again.status_code == 409

    forbidden = client.put(
        f"/api/detection/case-feedback/{feedback_id}/action/override",
        json={
            **request_body,
            "regression_override_reason": "Accepted regression after analyst review.",
        },
    )
    assert forbidden.status_code == 403

    monkeypatch.setitem(app.dependency_overrides, oidc.require_analyst, lambda: admin)
    override_reason = "Accepted regression after documented admin review."
    overridden = client.put(
        f"/api/detection/case-feedback/{feedback_id}/action/override",
        json={
            **request_body,
            "action_owner_sub": "gate-admin",
            "regression_override_reason": override_reason,
        },
    )
    assert overridden.status_code == 200, overridden.json()
    assert overridden.json()["action_status"] == "completed"
    with database.SessionLocal() as session:
        blocked_audit = session.query(AuditLog).filter_by(
            action="case_detection_action_regression_blocked"
        ).order_by(AuditLog.id.desc()).first()
        override_audit = session.query(AuditLog).filter_by(
            action="case_detection_action_regression_overridden"
        ).order_by(AuditLog.id.desc()).first()
    assert blocked_audit is not None
    assert len((blocked_audit.payload or {})["regressions"]) >= 1
    assert override_audit is not None
    assert (override_audit.payload or {})["override_reason"] == override_reason
    assert override_audit.actor_username == "gate-admin"
    remediation = client.get("/api/detection/case-action-effectiveness").json()[
        "regression_remediation"
    ]
    events = remediation["recent_events"]
    assert len(events) == 2
    assert events[0]["outcome"] == "overridden"
    assert events[0]["case_title"] == "Regression gate case"
    assert events[0]["override_reason"] == override_reason
    assert events[0]["baseline_run"]["id"] == baseline_id
    assert events[0]["failed_run"]["id"] == follow_up_id
    assert events[0]["regressions"]
    assert events[0]["owner_username"] == "gate-analyst"
    assert events[0]["resolution_actor"] == "gate-admin"
    assert events[1]["outcome"] == "remediated"
    assert events[1]["resolution_run"]["id"] == clean_follow_up_id
    assert events[1]["regressions"]


def test_case_action_effectiveness_reports_regression_remediation_trends(
    supabase_test_database,
):
    now = datetime.now(timezone.utc)
    actor = {
        "sub": "trend-analyst",
        "preferred_username": "trend-analyst",
    }
    targets = [
        {"dimension": "technique", "identifier": "T1059.001", "metric": "precision"},
        {"dimension": "rule", "identifier": "1001", "metric": "recall"},
    ]
    with database.SessionLocal() as session:
        case = Case(
            title="Regression trend case",
            status="closed",
            level=7,
            owner="Tier 1 Analyst",
        )
        session.add(case)
        session.flush()
        feedback = CaseDetectionFeedback(
            case_id=case.id,
            case_title=case.title,
            closed_at=now - timedelta(hours=2),
            outcome="confirmed_incident",
            resolution="Regression remediation trend test.",
            alert_ids=[],
            rule_ids=[1001],
            technique_ids=["T1059.001"],
            unmapped_alert_ids=[],
            review_status="reviewed",
            submitted_by_sub=actor["sub"],
            submitted_by_username=actor["preferred_username"],
            reviewed_by_sub=actor["sub"],
            reviewed_by_username=actor["preferred_username"],
            reviewed_at=now - timedelta(hours=2),
        )
        session.add(feedback)
        session.flush()
        feedback_id = feedback.id
        action = CaseDetectionFeedbackAction(
            feedback_id=feedback.id,
            disposition="update_rule",
            action_status="blocked",
            action_owner_sub=actor["sub"],
            action_owner_username=actor["preferred_username"],
            action_due_at=now + timedelta(hours=4),
        )
        session.add(action)
        session.flush()
        for _ in range(2):
            database._record_audit(
                session,
                "case_detection_feedback",
                str(feedback.id),
                "case_detection_action_regression_blocked",
                actor,
                {
                    "baseline_run_id": 10,
                    "validation_run_id": 11,
                    "regressions": targets,
                    "blocked_at": now.isoformat(),
                },
            )
        database._record_audit(
            session,
            "case_detection_feedback",
            str(feedback.id),
            "case_detection_action_regression_remediated",
            actor,
            {
                "baseline_run_id": 10,
                "failed_validation_run_id": 11,
                "validation_run_id": 12,
                "resolution_seconds": 600,
            },
        )
        block_events = (
            session.query(AuditLog)
            .filter(
                AuditLog.entity_id == str(feedback.id),
                AuditLog.action == "case_detection_action_regression_blocked",
            )
            .order_by(AuditLog.id)
            .all()
        )
        block_events[0].timestamp = now - timedelta(days=20)
        block_events[1].timestamp = now - timedelta(days=10)
        session.commit()

    response = client.get("/api/detection/case-action-effectiveness")
    assert response.status_code == 200
    remediation = response.json()["regression_remediation"]
    assert remediation["blocked_actions"] == 1
    assert remediation["block_events"] == 2
    assert remediation["resolved_count"] == 1
    assert remediation["mean_resolution_seconds"] == 600
    assert remediation["median_resolution_seconds"] == 600
    assert remediation["repeat_failure_targets"] == [
        {"dimension": "rule", "identifier": "1001", "failure_count": 2},
        {"dimension": "technique", "identifier": "T1059.001", "failure_count": 2},
    ]
    assert len(remediation["recent_events"]) == 2
    assert [event["outcome"] for event in remediation["recent_events"]] == [
        "remediated",
        "blocked",
    ]
    assert remediation["total_events"] == 2
    assert remediation["has_more"] is False

    date_filtered = client.get(
        "/api/detection/case-action-effectiveness",
        params={
            "start_at": (now - timedelta(days=15)).isoformat(),
            "end_at": (now - timedelta(days=5)).isoformat(),
            "target": "t1059.001",
            "limit": 1,
        },
    )
    assert date_filtered.status_code == 200
    date_filtered_remediation = date_filtered.json()["regression_remediation"]
    assert date_filtered_remediation["total_events"] == 1
    assert date_filtered_remediation["recent_events"][0]["outcome"] == "remediated"
    assert date_filtered_remediation["recent_events"][0]["regressions"] == [
        targets[0]
    ]

    boundary = now - timedelta(days=10)
    boundary_response = client.get(
        "/api/detection/case-action-effectiveness",
        params={
            "start_at": boundary.isoformat(),
            "end_at": boundary.isoformat(),
        },
    )
    assert boundary_response.status_code == 200
    assert boundary_response.json()["regression_remediation"]["total_events"] == 1

    remediated_only = client.get(
        "/api/detection/case-action-effectiveness",
        params={"outcome": "remediated"},
    ).json()["regression_remediation"]
    assert remediated_only["total_events"] == 1
    assert remediated_only["block_events"] == 1
    assert remediated_only["resolved_count"] == 1
    assert remediated_only["recent_events"][0]["outcome"] == "remediated"

    blocked_only = client.get(
        "/api/detection/case-action-effectiveness",
        params={"outcome": "blocked"},
    ).json()["regression_remediation"]
    assert blocked_only["total_events"] == 1
    assert blocked_only["resolved_count"] == 0
    assert blocked_only["recent_events"][0]["outcome"] == "blocked"

    first_page = client.get(
        "/api/detection/case-action-effectiveness",
        params={"target": "1001", "limit": 1, "offset": 0},
    ).json()["regression_remediation"]
    second_page = client.get(
        "/api/detection/case-action-effectiveness",
        params={"target": "1001", "limit": 1, "offset": 1},
    ).json()["regression_remediation"]
    assert first_page["total_events"] == second_page["total_events"] == 2
    assert first_page["offset"] == 0
    assert first_page["limit"] == 1
    assert first_page["has_more"] is True
    assert second_page["offset"] == 1
    assert second_page["has_more"] is False
    assert first_page["recent_events"][0]["audit_id"] != second_page["recent_events"][0]["audit_id"]
    assert first_page["recent_events"][0]["regressions"] == [targets[1]]

    with database.SessionLocal() as session:
        stored_feedback = session.get(CaseDetectionFeedback, feedback_id)
        stored_feedback.case_title = "=1+1"
        session.commit()
    export = client.get(
        "/api/detection/case-action-effectiveness/export",
        params={
            "start_at": (now - timedelta(days=15)).isoformat(),
            "end_at": (now - timedelta(days=5)).isoformat(),
            "target": "t1059.001",
            "outcome": "remediated",
        },
    )
    assert export.status_code == 200
    assert export.headers["content-type"].startswith("text/csv")
    assert "attachment;" in export.headers["content-disposition"]
    exported_rows = list(csv.reader(StringIO(export.text.lstrip("\ufeff"))))
    assert len(exported_rows) == 2
    assert exported_rows[0][0] == "audit_id"
    assert exported_rows[1][3] == "'=1+1"
    assert exported_rows[1][5] == "remediated"
    assert '"T1059.001"' in exported_rows[1][17]


@pytest.mark.parametrize(
    "params",
    [
        {"start_at": "2025-01-01T00:00:00"},
        {"start_at": "2025-01-02T00:00:00Z", "end_at": "2025-01-01T00:00:00Z"},
        {"outcome": "resolved"},
    ],
)
def test_case_action_effectiveness_rejects_invalid_date_filters(
    supabase_test_database,
    params,
):
    response = client.get(
        "/api/detection/case-action-effectiveness",
        params=params,
    )
    assert response.status_code == 422


def test_case_action_effectiveness_export_rejects_oversized_results(
    supabase_test_database,
    monkeypatch,
):
    def oversized_result(**kwargs):
        assert kwargs["limit"] == 10_001
        return {
            "regression_remediation": {
                "total_events": 10_001,
                "recent_events": [],
            }
        }

    monkeypatch.setattr(
        operations_repository,
        "get_case_detection_action_effectiveness",
        oversized_result,
    )
    response = client.get("/api/detection/case-action-effectiveness/export")
    assert response.status_code == 413
    assert "narrow the date range" in response.json()["error"]["message"]


def test_regression_filter_presets_are_scoped_to_authenticated_analyst(
    supabase_test_database,
    monkeypatch,
):
    endpoint = "/api/detection/case-action-effectiveness/presets"
    payload = {
        "name": "Open regression queue",
        "filters": {
            "startDate": "2025-01-01",
            "endDate": "",
            "target": "T1059.001",
            "outcome": "blocked",
        },
    }

    created = client.post(endpoint, json=payload)
    assert created.status_code == 201
    preset = created.json()
    assert preset["filters"] == payload["filters"]
    assert client.get(endpoint).json()["presets"] == [preset]

    monkeypatch.setitem(
        app.dependency_overrides,
        oidc.require_analyst,
        lambda: {"sub": "another-analyst"},
    )
    assert client.get(endpoint).json()["presets"] == []
    assert client.delete(f"{endpoint}/{preset['id']}").status_code == 404

    created_for_other_analyst = client.post(endpoint, json=payload)
    assert created_for_other_analyst.status_code == 201
    assert created_for_other_analyst.json()["id"] != preset["id"]

    monkeypatch.setitem(
        app.dependency_overrides,
        oidc.require_analyst,
        lambda: {"sub": "test-analyst"},
    )
    owner_presets = client.get(endpoint).json()["presets"]
    assert [item["id"] for item in owner_presets] == [preset["id"]]
    assert client.delete(f"{endpoint}/{preset['id']}").json() == {"deleted": True}
    assert client.get(endpoint).json()["presets"] == []


def test_regression_filter_presets_validate_content_and_enforce_limit(
    supabase_test_database,
):
    endpoint = "/api/detection/case-action-effectiveness/presets"

    def body(name, start_date="", end_date=""):
        return {
            "name": name,
            "filters": {
                "startDate": start_date,
                "endDate": end_date,
                "target": "",
                "outcome": "",
            },
        }

    assert client.post(
        endpoint,
        json=body("Invalid range", "2025-02-01", "2025-01-01"),
    ).status_code == 422
    assert client.post(endpoint, json=body("  ")).status_code == 422

    for index in range(20):
        response = client.post(endpoint, json=body(f"Preset {index}"))
        assert response.status_code == 201
    assert client.post(endpoint, json=body("Preset 0")).status_code == 409
    assert client.post(endpoint, json=body("One too many")).status_code == 409
    assert len(client.get(endpoint).json()["presets"]) == 20


def test_team_regression_presets_are_group_scoped_and_admin_managed(
    supabase_test_database,
    monkeypatch,
):
    endpoint = "/api/detection/case-action-effectiveness/presets"
    payload = {
        "name": "Blocked regressions",
        "scope": "team",
        "team": "/Detection",
        "filters": {
            "startDate": "",
            "endDate": "",
            "target": "T1059.001",
            "outcome": "blocked",
        },
    }
    admin = {
        "sub": "detection-admin",
        "realm_access": {"roles": ["admin"]},
        "groups": ["/Detection"],
    }
    monkeypatch.setitem(app.dependency_overrides, oidc.require_analyst, lambda: admin)
    created = client.post(endpoint, json=payload)
    assert created.status_code == 201
    preset = created.json()
    assert preset["scope"] == "team"
    assert preset["team"] == "/Detection"
    assert preset["canManage"] is True

    team_analyst = {
        "sub": "team-analyst",
        "realm_access": {"roles": ["analyst"]},
        "groups": ["/Detection"],
    }
    monkeypatch.setitem(
        app.dependency_overrides,
        oidc.require_analyst,
        lambda: team_analyst,
    )
    listing = client.get(endpoint).json()
    assert listing["teamGroups"] == ["/Detection"]
    assert listing["canManageShared"] is False
    assert listing["presets"] == [{**preset, "canManage": False}]
    assert client.delete(f"{endpoint}/{preset['id']}").status_code == 403
    assert client.post(endpoint, json=payload).status_code == 403

    other_analyst = {
        "sub": "other-team-analyst",
        "realm_access": {"roles": ["analyst"]},
        "groups": ["/Threat Hunting"],
    }
    monkeypatch.setitem(
        app.dependency_overrides,
        oidc.require_analyst,
        lambda: other_analyst,
    )
    assert client.get(endpoint).json()["presets"] == []
    assert client.delete(f"{endpoint}/{preset['id']}").status_code == 404

    monkeypatch.setitem(app.dependency_overrides, oidc.require_analyst, lambda: admin)
    updated_payload = {
        "name": "Blocked regressions updated",
        "filters": payload["filters"],
    }
    updated = client.put(f"{endpoint}/{preset['id']}", json=updated_payload)
    assert updated.status_code == 200
    assert updated.json()["name"] == "Blocked regressions updated"
    assert updated.json()["updatedBySub"] == "detection-admin"
    assert client.delete(f"{endpoint}/{preset['id']}").json() == {"deleted": True}


def test_detection_action_regression_gate_uses_strict_thresholds_and_sample_qualification():
    qualified_comparison = {
        "dimension": "overall",
        "identifier": "overall",
        "baseline_sample_thresholds_met": True,
        "follow_up_sample_thresholds_met": True,
        "metrics": {
            "precision": {"before": 0.9, "after": 0.85, "delta": 0.85 - 0.9},
            "recall": {"before": 0.8, "after": 0.75, "delta": 0.75 - 0.8},
            "false_positive_rate": {
                "before": 0.01,
                "after": 0.03,
                "delta": 0.03 - 0.01,
            },
        },
    }
    assert operations_repository._action_regressions([qualified_comparison]) == []

    over_threshold = {
        **qualified_comparison,
        "metrics": {
            **qualified_comparison["metrics"],
            "precision": {"before": 0.9, "after": 0.849, "delta": 0.849 - 0.9},
        },
    }
    assert operations_repository._action_regressions([over_threshold])[0]["metric"] == "precision"

    low_sample = {
        **qualified_comparison,
        "baseline_sample_thresholds_met": False,
    }
    unavailable = operations_repository._action_regressions([low_sample])
    assert unavailable[0]["metric"] == "unavailable"


@pytest.mark.parametrize(
    ("dataset_kind", "synthetic_records_included", "expected_error"),
    [
        ("synthetic_fixture", False, "attack-capable"),
        ("atomic_lab", True, "synthetic records"),
    ],
)
def test_synthetic_evaluation_cannot_validate_techniques(
    supabase_test_database,
    monkeypatch,
    dataset_kind,
    synthetic_records_included,
    expected_error,
):
    submitted = client.post(
        "/api/detection/evaluations",
        json={
            "run_name": "fixture-only run",
            "dataset_name": "local fixture",
            "dataset_kind": dataset_kind,
            "report": {
                "validation_status": "metrics_available",
                "labeled_attack_events": 10,
                "labeled_benign_events": 10,
                "synthetic_records_included": synthetic_records_included,
                "per_technique": {},
            },
            "positive_test_ids": ["fixture-positive"],
            "negative_test_ids": ["fixture-negative"],
        },
    )
    assert submitted.status_code == 201
    monkeypatch.setitem(
        app.dependency_overrides,
        oidc.require_admin,
        lambda: {"sub": "test-admin", "preferred_username": "test-admin"},
    )
    response = client.post(
        f"/api/detection/evaluations/{submitted.json()['id']}/verify",
        json={
            "technique_ids": ["T1059.001"],
            "minimum_precision": 0.9,
            "minimum_recall": 0.9,
            "minimum_samples": 10,
            "reason": "This synthetic fixture must not validate",
        },
    )
    assert response.status_code == 422
    error = response.json().get("detail") or response.json().get("error")
    if isinstance(error, dict):
        error = error.get("message", "")
    assert expected_error in error


def test_custom_correlation_rules_support_enablement_and_window_tuning(
    supabase_test_database, monkeypatch
):
    monkeypatch.setattr(security, "API_KEY", "phase4-rule-state-key")
    monkeypatch.setitem(
        app.dependency_overrides,
        oidc.require_admin,
        lambda: {
            "sub": "test-admin",
            "preferred_username": "test-admin",
            "realm_access": {"roles": ["admin"]},
        },
    )
    monkeypatch.setitem(
        app.dependency_overrides,
        oidc.require_analyst,
        lambda: {"sub": "test-admin", "realm_access": {"roles": ["admin"]}},
    )
    monkeypatch.setattr(
        api_router,
        "require_viewer",
        lambda credentials: {"sub": "test-admin", "realm_access": {"roles": ["admin"]}},
    )
    headers = {"Authorization": "Bearer admin-test-token"}
    listed = client.get(
        "/api/detection/rules/state?environment=test",
        headers=headers,
    )
    assert listed.status_code == 200
    correlation = {item["rule_id"]: item for item in listed.json()}
    assert correlation[9201]["source"] == "correlation"
    assert correlation[9301]["source"] == "threat-intel"
    assert "window_seconds" in correlation[9201]["tuning_fields"]
    assert correlation[9301]["tuning_fields"] == ["allowlist", "min_confidence"]

    ti_updated = client.put(
        "/api/detection/rules/9301/state",
        headers=headers,
        json={
            "environment": "dev",
            "enabled": True,
            "tuning": {"min_confidence": 75},
            "reason": "Set a local indicator confidence floor",
        },
    )
    assert ti_updated.status_code == 200
    assert ti_updated.json()["tuning"]["min_confidence"] == 75

    updated = client.put(
        "/api/detection/rules/9201/state",
        headers=headers,
        json={
            "environment": "test",
            "enabled": False,
            "tuning": {"window_seconds": 300},
            "reason": "Validate custom correlation management",
        },
    )
    assert updated.status_code == 200
    assert updated.json()["enabled"] is False
    assert updated.json()["tuning"]["window_seconds"] == 300

    listed = client.get(
        "/api/detection/rules/state?environment=test",
        headers=headers,
    )
    correlation = {item["rule_id"]: item for item in listed.json()}
    assert correlation[9201]["enabled"] is False
    assert correlation[9201]["tuning"]["window_seconds"] == 300
    invalid_environment = client.get(
        "/api/detection/rules/state?environment=staging",
        headers=headers,
    )
    assert invalid_environment.status_code == 422


def test_rule_state_changes_require_admin_and_record_actor_atomically(
    supabase_test_database, monkeypatch
):
    request = {
        "environment": "prod",
        "enabled": False,
        "tuning": {},
        "reason": "Disable during an approved maintenance window",
    }
    endpoint = "/api/detection/rules/1001/state"
    assert client.put(endpoint, json=request).status_code == 403

    monkeypatch.setitem(
        app.dependency_overrides,
        oidc.require_admin,
        lambda: {
            "sub": "reviewing-admin",
            "preferred_username": "reviewing-admin",
            "realm_access": {"roles": ["admin"]},
        },
    )
    updated = client.put(endpoint, json=request)
    assert updated.status_code == 200
    assert updated.json()["updated_by_username"] == "reviewing-admin"
    history = client.get("/api/detection/rules/1001/history?environment=prod")
    assert history.status_code == 200
    assert history.json()[0]["reason"] == request["reason"]
    assert history.json()[0]["changed_by_username"] == "reviewing-admin"
    invalid_environment = client.put(
        endpoint,
        json={**request, "environment": "staging"},
    )
    assert invalid_environment.status_code == 422
    audit = database.get_audit_history(
        "detection_rule",
        "prod:1001",
        limit=1,
    )
    assert audit[0]["actorUsername"] == "reviewing-admin"
    assert audit[0]["details"]["reason"] == request["reason"]


def test_analyst_routes_require_bearer_token_and_realm_role(
    supabase_test_database, monkeypatch
):
    app.dependency_overrides.pop(oidc.require_analyst, None)

    identities = {
        "analyst-token": {"sub": "analyst-123", "realm_access": {"roles": ["analyst"]}},
        "admin-token": {"sub": "admin-123", "realm_access": {"roles": ["admin"]}},
        "viewer-token": {"sub": "viewer-123", "realm_access": {"roles": ["viewer"]}},
    }

    def verify_token(token):
        if token not in identities:
            raise HTTPException(status_code=401, detail="Invalid or expired access token")
        return identities[token]

    monkeypatch.setattr(oidc, "_demo_auth_enabled", lambda: False)
    monkeypatch.setattr(oidc, "verify_access_token", verify_token)
    endpoint = "/api/detection/coverage"

    assert client.get(endpoint).status_code == 401
    assert client.get(endpoint, headers={"Authorization": "Bearer bad-token"}).status_code == 401
    assert client.get(
        endpoint, headers={"Authorization": "Bearer viewer-token"}
    ).status_code == 200
    assert client.get(
        endpoint, headers={"Authorization": "Bearer analyst-token"}
    ).status_code == 200
    assert client.get(
        endpoint, headers={"Authorization": "Bearer admin-token"}
    ).status_code == 200


def test_detection_suppressions_require_scope_reason_and_future_expiry(
    supabase_test_database, monkeypatch
):
    monkeypatch.setattr(security, "API_KEY", "test-api-key")
    endpoint = "/api/detection/suppressions"
    api_key_headers = {"X-API-Key": "test-api-key"}
    admin_headers = allow_suppression_admin(monkeypatch)
    request = {
        "rule_id": 4201,
        "hostname": "lab-host",
        "user_name": "LAB\\administrator",
        "reason": "Approved account provisioning window.",
        "expires_at": (
            datetime.now(timezone.utc) + timedelta(hours=2)
        ).isoformat(),
    }

    assert client.get(endpoint).status_code == 401
    assert client.post(endpoint, json=request).status_code == 401
    assert client.post(endpoint, headers=api_key_headers, json=request).status_code == 401
    assert client.post(
        endpoint,
        headers=admin_headers,
        json={**request, "user_name": None, "hostname": None},
    ).status_code == 422
    assert client.post(
        endpoint,
        headers=admin_headers,
        json={**request, "reason": "   "},
    ).status_code == 422
    assert client.post(
        endpoint,
        headers=admin_headers,
        json={
            **request,
            "expires_at": (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(),
        },
    ).status_code == 422

    created = client.post(endpoint, headers=admin_headers, json=request)
    assert created.status_code == 201
    suppression = created.json()
    assert suppression["reason"] == request["reason"]
    assert suppression["active"] is True
    assert database.is_alert_suppressed(4201, "LAB-HOST", "lab\\administrator")
    assert not database.is_alert_suppressed(4201, "other-host", "LAB\\administrator")
    assert not database.is_alert_suppressed(4201, "lab-host", "another-user")

    listed = client.get(endpoint, headers=admin_headers)
    assert listed.status_code == 200
    assert listed.json()[0]["id"] == suppression["id"]

    revoked = client.delete(
        f"{endpoint}/{suppression['id']}", headers=admin_headers
    )
    assert revoked.status_code == 200
    assert revoked.json()["active"] is False
    assert revoked.json()["revoked_at"] is not None
    assert not database.is_alert_suppressed(4201, "lab-host", "LAB\\administrator")
    assert client.delete(f"{endpoint}/999", headers=admin_headers).status_code == 404


def test_active_suppression_prevents_matching_operational_alert(
    supabase_test_database, monkeypatch
):
    monkeypatch.setattr(security, "API_KEY", "test-api-key")
    monkeypatch.setattr("app.api.routes.router.REDIS_EVENT_QUEUE_ENABLED", False)
    api_key_headers = {"X-API-Key": "test-api-key"}
    admin_headers = allow_suppression_admin(monkeypatch)
    client.post(
        "/api/detection/suppressions",
        headers=admin_headers,
        json={
            "rule_id": 4201,
            "hostname": "endpoint-1",
            "user_name": "LAB\\administrator",
            "reason": "Approved test provisioning window.",
            "expires_at": (
                datetime.now(timezone.utc) + timedelta(hours=1)
            ).isoformat(),
        },
    ).raise_for_status()

    response = client.post(
        "/api/events",
        headers=api_key_headers,
        json={
            "agent_id": "agent-1",
            "hostname": "endpoint-1",
            "events": [
                {
                    "source": "log",
                    "platform": "windows",
                    "event_id": "4720",
                    "channel": "Security",
                    "log": "Sanitized account creation event.",
                    "fields": {
                        "EventID": "4720",
                        "Channel": "Security",
                        "SubjectUserName": "LAB\\administrator",
                        "TargetUserName": "lab-new-user",
                    },
                }
            ],
        },
    )

    assert response.status_code == 200
    assert response.json() == {"received": 1, "alerts": 0}
    assert client.get("/api/detection/alerts").json() == []


def test_search_route_returns_filtered_postgresql_records_and_pages(supabase_test_database):
    now = datetime.now(timezone.utc)
    with database.SessionLocal() as session:
        session.add(Agent(agent_id="search-agent", hostname="search-host"))
        session.flush()
        session.add_all(
            [
                IngestedEvent(
                    agent_id="search-agent",
                    hostname="search-host",
                    event_time=now - timedelta(minutes=2),
                    source_type="sysmon",
                    normalized_event={
                        "event_id": "4624",
                        "log": "Successful logon for alice",
                    },
                    ocsf_event={"class_uid": 3002},
                ),
                IngestedEvent(
                    agent_id="search-agent",
                    hostname="search-host",
                    event_time=now - timedelta(minutes=1),
                    source_type="sysmon",
                    normalized_event={"event_id": "1", "log": "Process created"},
                    ocsf_event={"class_uid": 1007},
                ),
                DetectionAlert(
                    agent_id="search-agent",
                    hostname="search-host",
                    rule_id=1001,
                    level=10,
                    description="SSH authentication failed",
                    source_ip="192.0.2.44",
                    log="Failed password for root",
                    mitre_technique="T1595",
                    ts=now,
                ),
            ]
        )
        session.commit()

    start = (now - timedelta(minutes=5)).isoformat()
    end = (now + timedelta(minutes=1)).isoformat()
    response = client.post(
        "/api/search",
        json={
            "query": "successful LOGON",
            "start_time": start,
            "end_time": end,
            "hostname": "search",
            "agent_id": "search-agent",
            "source_type": "sysmon",
            "event_id": "4624",
            "record_type": "events",
        },
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["source"] == "postgresql"
    assert payload["total"] == 1
    assert payload["results"][0]["record_type"] == "event"
    assert payload["results"][0]["message"] == "Successful logon for alice"
    assert payload["results"][0]["event_id"] == "4624"

    wildcard_query = client.post(
        "/api/search",
        json={"query": "%", "start_time": start, "end_time": end},
    )
    assert wildcard_query.status_code == 422
    assert "at least 3 characters" in str(wildcard_query.json())

    first_page = client.post(
        "/api/search",
        json={"start_time": start, "end_time": end, "limit": 1},
    ).json()
    assert first_page["total"] == 3
    assert first_page["next_offset"] == 1
    second_page = client.post(
        "/api/search",
        json={"start_time": start, "end_time": end, "limit": 1, "offset": 1},
    ).json()
    assert second_page["results"][0]["id"] != first_page["results"][0]["id"]

    alert_search = client.post(
        "/api/search",
        json={
            "query": "SSH authentication failed",
            "start_time": start,
            "end_time": end,
            "record_type": "alerts",
        },
    ).json()
    assert alert_search["total"] == 1
    assert alert_search["results"][0]["record_type"] == "alert"
    assert alert_search["results"][0]["source_ip"] == "192.0.2.44"

    attack_type_search = client.post(
        "/api/search",
        json={
            "start_time": start,
            "end_time": end,
            "attack_types": "recon",
        },
    )
    assert attack_type_search.status_code == 200
    attack_type_payload = attack_type_search.json()
    assert attack_type_payload["total"] == 1
    assert attack_type_payload["results"][0]["record_type"] == "alert"
    assert attack_type_payload["results"][0]["mitre_tactics"] == ["reconnaissance"]


def test_search_route_rejects_unbounded_or_unsupported_requests(supabase_test_database):
    assert client.post(
        "/api/search",
        json={
            "start_time": "2026-01-02T00:00:00Z",
            "end_time": "2026-01-01T00:00:00Z",
        },
    ).status_code == 422
    assert client.post(
        "/api/search",
        json={
            "start_time": "2025-01-01T00:00:00Z",
            "end_time": "2026-01-01T00:00:00Z",
        },
    ).status_code == 422
    literal_query = client.post("/api/search", json={"query": "index=*"})
    assert literal_query.status_code == 200
    assert literal_query.json()["total"] == 0
    assert client.post("/api/search", json={"filter": "raw SQL"}).status_code == 422
    assert client.post("/api/search", json={"attack_types": "unknown"}).status_code == 422
    assert client.post("/api/search", json={"limit": 101}).status_code == 422
    assert client.post("/api/search", json={"offset": 10001}).status_code == 422


def test_alert_api_returns_recorded_endpoint_and_telemetry_context(supabase_test_database):
    seed_detection_alert()
    with database.SessionLocal() as session:
        alert = session.get(DetectionAlert, 1159)
        alert.matched_fields = {
            "source_ip": "203.0.113.25",
            "destination_ip": "192.0.2.10",
        }
        alert.matched_events = [
            {
                "event_id": "42",
                "event_time": "2027-01-15T08:00:00.000000Z",
                "source": "log",
                "source_type": "firewall",
                "source_ip": "203.0.113.25",
                "target_ip": "192.0.2.10",
            }
        ]
        session.commit()

    response = client.get("/api/alerts")

    assert response.status_code == 200
    alert = response.json()[0]
    assert alert["source"] == "firewall"
    assert alert["target_ip"] == "192.0.2.10"
    assert alert["matched_events"][0]["source_ip"] == "203.0.113.25"

    detection_response = client.get("/api/detection/alerts")

    assert detection_response.status_code == 200
    detection_alert = detection_response.json()[0]
    assert detection_alert["source_ip"] == "192.0.2.1"
    assert detection_alert["target_ip"] == "192.0.2.10"
    assert detection_alert["occurrence_count"] == 1
    assert not {"log", "event_id", "matched_fields", "matched_events", "source"} & detection_alert.keys()

    detail_response = client.get("/api/detection/alerts/1159")

    assert detail_response.status_code == 200
    assert detail_response.json()["matched_events"][0]["event_time"] == "2027-01-15T08:00:00.000000Z"


def test_alert_and_case_mutations_are_persisted(supabase_test_database, monkeypatch):
    seed_detection_alert()
    alert = client.patch("/api/alerts/1159", json={"status": "acknowledged"})
    assert alert.status_code == 200
    assert alert.json()["status"] == "acknowledged"
    assert alert.json()["synthetic"] is False
    assert alert.json()["event_id"] is None
    assert client.get("/api/alerts").json()[0]["status"] == "acknowledged"
    investigating = client.patch(
        "/api/alerts/1159", json={"status": "investigating"}
    )
    assert investigating.status_code == 200
    assert investigating.json()["status"] == "investigating"
    alert_history = client.get("/api/alerts/1159/history")
    assert alert_history.status_code == 200
    assert alert_history.json()[0]["action"] == "status_changed"
    assert alert_history.json()[0]["details"] == {
        "from": "acknowledged",
        "to": "investigating",
    }
    assert alert_history.json()[0]["actorUsername"] == "test-analyst"
    missing_alert = client.patch("/api/alerts/missing", json={})
    assert missing_alert.status_code == 404
    assert missing_alert.json()["error"]["message"] == "not found"

    created = client.post(
        "/api/cases",
        json={
            "title": "Test case",
            "severity": "high",
            "summary": "Investigate the suspicious login",
            "owner": "Threat Hunter",
        },
    )
    assert created.status_code == 201
    assert created.json()["id"] == "C-001"
    assert created.json()["summary"] == "Investigate the suspicious login"
    assert created.json()["owner"] == "Threat Hunter"
    assert client.get("/api/cases").json()[0]["id"] == "C-001"

    updated = client.patch(
        "/api/cases/C-001",
        json={
            "status": "investigating",
            "owner": " Analyst ",
            "note": "Review event",
            "title": " Updated test case ",
            "severity": "critical",
            "summary": "Updated case summary",
        },
    )
    assert updated.status_code == 200
    assert updated.json()["owner"] == "Analyst"
    assert updated.json()["title"] == "Updated test case"
    assert updated.json()["severity"] == "critical"
    assert updated.json()["summary"] == "Updated case summary"
    assert updated.json()["notes"][0]["text"] == "Review event"
    assert updated.json()["notes"][0]["author"] == "test-analyst"
    linked_alert = client.patch(
        "/api/alerts/1159/case", json={"case_id": "C-001"}
    )
    assert linked_alert.status_code == 200
    assert linked_alert.json()["caseId"] == "C-001"
    case = client.get("/api/cases").json()[0]
    assert case["alerts"][0]["id"] == "1159"
    assert case["alerts"][0]["rule_id"] == 1001
    assert case["alerts"][0]["mitre_technique"] is None
    unlinked_alert = client.patch(
        "/api/alerts/1159/case", json={"case_id": None}
    )
    assert unlinked_alert.status_code == 200
    assert unlinked_alert.json()["caseId"] is None
    assert client.get("/api/cases").json()[0]["alerts"] == []
    evidence = client.post(
        "/api/cases/C-001/evidence",
        json={
            "title": "Analyst report",
            "uri": "https://example.test/reports/1",
            "description": "Investigation notes",
        },
    )
    assert evidence.status_code == 201
    assert evidence.json()["createdBy"] == "test-analyst"
    invalid_evidence = client.post(
        "/api/cases/C-001/evidence",
        json={"title": "Invalid", "uri": "file:///private.txt"},
    )
    assert invalid_evidence.status_code == 422
    case = client.get("/api/cases").json()[0]
    assert case["evidence"][0]["title"] == "Analyst report"
    case_history = client.get("/api/cases/C-001/history")
    assert case_history.status_code == 200
    assert {item["action"] for item in case_history.json()} >= {
        "case_created",
        "status_changed",
        "owner_changed",
        "note_added",
        "alert_linked",
        "alert_unlinked",
        "evidence_added",
    }
    assert all(item["actorSub"] == "test-analyst" for item in case_history.json())
    alert_history = client.get("/api/alerts/1159/history")
    assert alert_history.status_code == 200
    assert any(item["action"] == "status_changed" for item in alert_history.json())
    with database.SessionLocal() as session:
        saved_case = session.get(Case, 1)
        assert saved_case.status == "investigating"
        assert saved_case.notes[0].content == "Review event"
        saved_alert = session.get(DetectionAlert, 1159)
        assert saved_alert.status == "investigating"
    assert client.patch("/api/cases/C-001", json={"status": "invalid"}).status_code == 400
    assert client.patch("/api/cases/C-001", json={"status": "recovered"}).status_code == 400
    missing_closure_review = client.patch(
        "/api/cases/C-001",
        json={"status": "closed"},
    )
    assert missing_closure_review.status_code == 409
    incomplete_closure_review = client.patch(
        "/api/cases/C-001",
        json={
            "status": "closed",
            "closureReview": {"outcome": "confirmed_incident"},
        },
    )
    assert incomplete_closure_review.status_code == 409
    saved_review = client.patch(
        "/api/cases/C-001",
        json={
            "closureReview": {
                "outcome": "confirmed_incident",
                "rootCause": "Compromised credentials",
                "impact": "One endpoint was accessed.",
                "resolution": "Revoked credentials and restored the endpoint.",
                "lessonsLearned": "Expand MFA coverage.",
            },
        },
    )
    assert saved_review.status_code == 200
    assert saved_review.json()["closureReview"]["rootCause"] == "Compromised credentials"
    closed = client.patch("/api/cases/C-001", json={"status": "closed"})
    assert closed.status_code == 200
    assert closed.json()["status"] == "closed"
    assert closed.json()["closureReview"]["closedBy"] == "test-analyst"
    assert closed.json()["closureReview"]["closedAt"]
    closure_history = client.get("/api/cases/C-001/history").json()
    assert any(item["action"] == "closure_review_updated" for item in closure_history)
    assert any(
        item["action"] == "status_changed"
        and item["details"].get("closure_outcome") == "confirmed_incident"
        for item in closure_history
    )


def test_case_assignment_roster_queues_and_audit(supabase_test_database):
    roster = client.get("/api/cases/assignees")
    assert roster.status_code == 200
    assert roster.json()["users"] == [
        {"sub": "test-analyst", "username": "test-analyst"}
    ]
    assert "Tier 1 Analyst" in roster.json()["teams"]

    created = client.post(
        "/api/cases",
        json={
            "title": "Assignment workflow case",
            "assignment_type": "team",
            "team": "Tier 1 Analyst",
        },
    )
    assert created.status_code == 201
    assert created.json()["owner"] == "Tier 1 Analyst"
    assert created.json()["ownerSub"] is None
    assert created.json()["ownerType"] == "team"

    assigned = client.patch(
        f"/api/cases/{created.json()['id']}/assignment",
        json={"assignment_type": "user", "assignee_sub": "test-analyst"},
    )
    assert assigned.status_code == 200
    assert assigned.json()["owner"] == "test-analyst"
    assert assigned.json()["ownerSub"] == "test-analyst"
    assert assigned.json()["ownerType"] == "user"

    history = client.get(f"/api/cases/{created.json()['id']}/history")
    assignment_event = next(
        item for item in history.json() if item["action"] == "assignment_changed"
    )
    assert assignment_event["actorSub"] == "test-analyst"
    assert assignment_event["details"] == {
        "from": "Tier 1 Analyst",
        "to": "test-analyst",
        "from_sub": None,
        "to_sub": "test-analyst",
    }

    unassigned = client.patch(
        f"/api/cases/{created.json()['id']}/assignment",
        json={"assignment_type": "unassigned"},
    )
    assert unassigned.status_code == 200
    assert unassigned.json()["owner"] == "Unassigned"
    assert unassigned.json()["ownerType"] == "unassigned"

    unknown_analyst = client.patch(
        f"/api/cases/{created.json()['id']}/assignment",
        json={"assignment_type": "user", "assignee_sub": "unknown-analyst"},
    )
    unknown_team = client.patch(
        f"/api/cases/{created.json()['id']}/assignment",
        json={"assignment_type": "team", "team": "Unknown Team"},
    )
    missing_assignee = client.post(
        "/api/cases",
        json={"title": "Invalid assignment", "assignment_type": "user"},
    )
    assert unknown_analyst.status_code == 422
    assert unknown_team.status_code == 422
    assert missing_assignee.status_code == 422


def test_keycloak_directory_drives_case_assignment_roster(
    supabase_test_database,
    monkeypatch,
):
    monkeypatch.setattr(
        database,
        "get_keycloak_assignment_directory",
        lambda: {
            "users": [{
                "sub": "keycloak-analyst",
                "username": "alex",
                "display_name": "Alex Morgan",
            }],
            "teams": ["SOC Tier 1"],
        },
    )

    roster = client.get("/api/cases/assignees")
    assert roster.status_code == 200
    assert roster.json() == {
        "users": [{
            "sub": "keycloak-analyst",
            "username": "alex",
            "display_name": "Alex Morgan",
        }],
        "teams": ["SOC Tier 1"],
    }

    created = client.post(
        "/api/cases",
        json={
            "title": "Keycloak directory case",
            "assignment_type": "team",
            "team": "SOC Tier 1",
        },
    )
    assert created.status_code == 201
    assigned = client.patch(
        f"/api/cases/{created.json()['id']}/assignment",
        json={"assignment_type": "user", "assignee_sub": "keycloak-analyst"},
    )
    assert assigned.status_code == 200
    assert assigned.json()["owner"] == "alex"
    assert assigned.json()["ownerSub"] == "keycloak-analyst"

    unavailable_user = client.patch(
        f"/api/cases/{created.json()['id']}/assignment",
        json={"assignment_type": "user", "assignee_sub": "inactive-user"},
    )
    assert unavailable_user.status_code == 422


def test_case_tasks_track_owners_due_dates_status_and_audit(supabase_test_database):
    created_case = client.post(
        "/api/cases",
        json={"title": "Task workflow case"},
    )
    assert created_case.status_code == 201
    case_id = created_case.json()["id"]
    assert client.get(f"/api/cases/{case_id}/tasks").json() == []

    created_task = client.post(
        f"/api/cases/{case_id}/tasks",
        json={
            "title": "Collect endpoint logs",
            "description": "Review process and authentication events.",
            "due_at": "2026-12-10T12:00:00Z",
            "assignment_type": "user",
            "assignee_sub": "test-analyst",
        },
    )
    assert created_task.status_code == 201
    task = created_task.json()
    assert task["caseId"] == case_id
    assert task["title"] == "Collect endpoint logs"
    assert task["description"] == "Review process and authentication events."
    assert task["assignee"] == "test-analyst"
    assert task["assigneeSub"] == "test-analyst"
    assert task["status"] == "not_started"
    assert task["dueAt"] == "2026-12-10T12:00:00+00:00"
    assert task["createdBy"] == "test-analyst"

    updated_task = client.patch(
        f"/api/cases/{case_id}/tasks/{task['id']}",
        json={
            "status": "in_progress",
            "due_at": None,
            "assignment_type": "team",
            "team": "Threat Hunter",
        },
    )
    assert updated_task.status_code == 200
    assert updated_task.json()["status"] == "in_progress"
    assert updated_task.json()["dueAt"] is None
    assert updated_task.json()["assignee"] == "Threat Hunter"
    assert updated_task.json()["assigneeSub"] is None

    history = client.get(f"/api/cases/{case_id}/history")
    task_events = [
        item for item in history.json() if item["action"].startswith("task_")
    ]
    assert [item["action"] for item in task_events] == [
        "task_updated",
        "task_created",
    ]
    assert all(item["actorSub"] == "test-analyst" for item in task_events)
    assert task_events[0]["details"]["task_id"] == task["id"]
    assert task_events[0]["details"]["changes"]["status"] == {
        "from": "not_started",
        "to": "in_progress",
    }
    assert task_events[0]["details"]["changes"]["assignee"] == {
        "from": "test-analyst",
        "to": "Threat Hunter",
    }
    assert client.get(f"/api/cases/{case_id}/tasks").json()[0]["id"] == task["id"]

    invalid_owner = client.patch(
        f"/api/cases/{case_id}/tasks/{task['id']}",
        json={"assignment_type": "user", "assignee_sub": "unknown-analyst"},
    )
    invalid_task_evidence = client.patch(
        f"/api/cases/{case_id}/tasks/{task['id']}",
        json={"validation_run_id": 1, "review_note": "A note for an ordinary task."},
    )
    invalid_due_date = client.post(
        f"/api/cases/{case_id}/tasks",
        json={"title": "Invalid time zone", "due_at": "2026-12-10T12:00:00"},
    )
    empty_update = client.patch(
        f"/api/cases/{case_id}/tasks/{task['id']}",
        json={},
    )
    assert invalid_owner.status_code == 422
    assert invalid_task_evidence.status_code == 422
    assert invalid_due_date.status_code == 422
    assert empty_update.status_code == 422
    assert client.get("/api/cases/C-999/tasks").status_code == 404
    assert client.patch(f"/api/cases/{case_id}/tasks/999", json={"status": "done"}).status_code == 404


def test_detection_follow_up_task_requires_verified_matching_run_and_review(supabase_test_database):
    case = client.post(
        "/api/cases",
        json={"title": "Confirmed incident with detection gap"},
    ).json()
    task_response = client.post(
        f"/api/cases/{case['id']}/tasks",
        json={
            "title": "Detection coverage follow-up",
            "description": "Review detection coverage and validate the technique.",
            "detection_follow_up": True,
            "detection_technique_ids": ["T1059.001"],
        },
    )
    assert task_response.status_code == 201
    task = task_response.json()
    assert task["detectionFollowUp"]["techniqueIds"] == ["T1059.001"]
    assert task["detectionFollowUp"]["validationRunId"] is None

    missing_evidence = client.patch(
        f"/api/cases/{case['id']}/tasks/{task['id']}",
        json={"status": "done"},
    )
    assert missing_evidence.status_code == 422
    assert "verified detection evaluation run" in str(missing_evidence.json())

    invalid_technique = client.post(
        f"/api/cases/{case['id']}/tasks",
        json={
            "title": "Invalid detection follow-up",
            "detection_follow_up": True,
            "detection_technique_ids": ["not-a-technique"],
        },
    )
    assert invalid_technique.status_code == 422
    completed_at_creation = client.post(
        f"/api/cases/{case['id']}/tasks",
        json={
            "title": "Premature detection follow-up",
            "status": "done",
            "detection_follow_up": True,
            "detection_technique_ids": ["T1059.001"],
        },
    )
    assert completed_at_creation.status_code == 422

    now = datetime.now(timezone.utc)
    with database.SessionLocal() as session:
        runs = [
            DetectionEvaluationRun(
                run_name="Unverified run",
                dataset_name="case validation",
                dataset_kind="synthetic_fixture",
                report={},
                positive_test_ids=["positive"],
                negative_test_ids=["negative"],
                verified_techniques=["T1059.001"],
                submitted_by_sub="test-analyst",
                submitted_by_username="test-analyst",
            ),
            DetectionEvaluationRun(
                run_name="Wrong technique run",
                dataset_name="case validation",
                dataset_kind="synthetic_fixture",
                report={},
                positive_test_ids=["positive"],
                negative_test_ids=["negative"],
                verified_techniques=["T1078"],
                verification_reason="Verified a different technique in the test dataset.",
                submitted_by_sub="test-analyst",
                submitted_by_username="test-analyst",
                verified_by_sub="test-admin",
                verified_by_username="test-admin",
                verified_at=now,
            ),
            DetectionEvaluationRun(
                run_name="Matching verified run",
                dataset_name="case validation",
                dataset_kind="synthetic_fixture",
                report={},
                positive_test_ids=["positive"],
                negative_test_ids=["negative"],
                verified_techniques=["T1059.001"],
                verification_reason="Verified the linked technique with the required test evidence.",
                submitted_by_sub="test-analyst",
                submitted_by_username="test-analyst",
                verified_by_sub="test-admin",
                verified_by_username="test-admin",
                verified_at=now,
            ),
        ]
        session.add_all(runs)
        session.flush()
        unverified_run_id, wrong_run_id, matching_run_id = [run.id for run in runs]
        session.commit()

    analyst_note = "Validation evidence reviewed and the technique behavior was confirmed."
    save_unverified_evidence = client.patch(
        f"/api/cases/{case['id']}/tasks/{task['id']}",
        json={"validation_run_id": unverified_run_id, "review_note": analyst_note},
    )
    assert save_unverified_evidence.status_code == 200
    unverified_completion = client.patch(
        f"/api/cases/{case['id']}/tasks/{task['id']}",
        json={"status": "done"},
    )
    assert unverified_completion.status_code == 422
    assert "verified by an administrator" in str(unverified_completion.json())

    change_run = client.patch(
        f"/api/cases/{case['id']}/tasks/{task['id']}",
        json={"validation_run_id": wrong_run_id},
    )
    assert change_run.status_code == 200
    assert change_run.json()["detectionFollowUp"]["reviewNote"] is None
    missing_reviewer_note = client.patch(
        f"/api/cases/{case['id']}/tasks/{task['id']}",
        json={"status": "done"},
    )
    assert missing_reviewer_note.status_code == 422

    save_wrong_technique_note = client.patch(
        f"/api/cases/{case['id']}/tasks/{task['id']}",
        json={"review_note": analyst_note},
    )
    assert save_wrong_technique_note.status_code == 200
    mismatched_completion = client.patch(
        f"/api/cases/{case['id']}/tasks/{task['id']}",
        json={"status": "done"},
    )
    assert mismatched_completion.status_code == 422
    assert "does not verify all task techniques" in str(mismatched_completion.json())

    completed = client.patch(
        f"/api/cases/{case['id']}/tasks/{task['id']}",
        json={
            "status": "done",
            "validation_run_id": matching_run_id,
            "review_note": analyst_note,
        },
    )
    assert completed.status_code == 200
    assert completed.json()["status"] == "done"
    assert completed.json()["detectionFollowUp"]["validationRunId"] == matching_run_id
    assert completed.json()["detectionFollowUp"]["reviewNote"] == analyst_note
    assert completed.json()["detectionFollowUp"]["reviewedBy"] == "test-analyst"
    assert completed.json()["detectionFollowUp"]["reviewedAt"] is not None


def test_case_task_queue_filters_by_owner_team_and_due_time(supabase_test_database):
    case = client.post(
        "/api/cases",
        json={"title": "Task queue investigation"},
    ).json()
    now = datetime.now(timezone.utc)

    def create_task(title, *, due_at=None, status="not_started", **assignment):
        response = client.post(
            f"/api/cases/{case['id']}/tasks",
            json={
                "title": title,
                "due_at": due_at.isoformat() if due_at else None,
                "status": status,
                **assignment,
            },
        )
        assert response.status_code == 201
        return response.json()

    my_overdue = create_task(
        "Investigate authentication",
        due_at=now - timedelta(hours=2),
        assignment_type="user",
        assignee_sub="test-analyst",
    )
    team_due_soon = create_task(
        "Review endpoint telemetry",
        due_at=now + timedelta(hours=12),
        assignment_type="team",
        team="Threat Hunter",
    )
    unassigned = create_task("Gather related alerts")
    completed = create_task(
        "Confirm containment",
        due_at=now + timedelta(hours=6),
        status="done",
        assignment_type="user",
        assignee_sub="test-analyst",
    )

    my_queue = client.get("/api/case-tasks", params={"queue": "mine"}).json()
    team_queue = client.get("/api/case-tasks", params={"queue": "team"}).json()
    selected_team = client.get(
        "/api/case-tasks",
        params={"queue": "team", "team": "Threat Hunter"},
    ).json()
    due_soon_queue = client.get(
        "/api/case-tasks",
        params={"queue": "due_soon"},
    ).json()
    overdue_queue = client.get(
        "/api/case-tasks",
        params={"queue": "overdue"},
    ).json()
    completed_queue = client.get(
        "/api/case-tasks",
        params={"queue": "all", "status": "done"},
    ).json()

    assert [item["id"] for item in my_queue["items"]] == [my_overdue["id"]]
    assert {item["id"] for item in team_queue["items"]} == {team_due_soon["id"]}
    assert [item["id"] for item in selected_team["items"]] == [team_due_soon["id"]]
    assert [item["id"] for item in due_soon_queue["items"]] == [team_due_soon["id"]]
    assert [item["id"] for item in overdue_queue["items"]] == [my_overdue["id"]]
    assert [item["id"] for item in completed_queue["items"]] == [completed["id"]]
    assert unassigned["id"] not in {
        item["id"] for item in team_queue["items"]
    }
    assert team_queue["items"][0]["caseTitle"] == "Task queue investigation"
    assert my_queue["summary"] == {
        "total": 4,
        "open": 3,
        "mine": 1,
        "team": 1,
        "dueSoon": 1,
        "overdue": 1,
    }


def test_case_sla_escalations_are_audited_and_deduplicated(supabase_test_database):
    now = datetime.now(timezone.utc)
    with database.SessionLocal() as session:
        session.add_all([
            Case(
                id=1,
                title="Critical response due",
                status="open",
                level=13,
                owner="test-analyst",
                owner_sub="test-analyst",
                created_at=now - timedelta(minutes=30),
            ),
            Case(
                id=2,
                title="Medium response overdue",
                status="open",
                level=6,
                owner="Tier 1 Analyst",
                created_at=now - timedelta(hours=26),
            ),
        ])
        session.flush()
        session.add_all([
            CaseTask(
                case_id=1,
                title="Task due soon",
                assignee="Tier 1 Analyst",
                status="not_started",
                due_at=now + timedelta(hours=12),
                created_by_sub="test-analyst",
                created_by_username="test-analyst",
            ),
            CaseTask(
                case_id=2,
                title="Task overdue",
                assignee="test-analyst",
                assignee_sub="test-analyst",
                status="in_progress",
                due_at=now - timedelta(hours=2),
                created_by_sub="test-analyst",
                created_by_username="test-analyst",
            ),
        ])
        session.commit()

    notifications = database.run_case_sla_escalations(now)
    assert len(notifications) == 4
    assert sum(item["kind"] == "due_soon" for item in notifications) == 2
    assert sum(item["kind"] == "overdue" for item in notifications) == 2
    assert database.run_case_sla_escalations(now) == []

    saved = client.get("/api/case-sla/notifications")
    assert saved.status_code == 200
    assert {item["notificationKey"] for item in saved.json()} == {
        item["notificationKey"] for item in notifications
    }
    history = client.get("/api/cases/C-001/history").json()
    assert {item["action"] for item in history if item["action"].startswith("sla_")} == {
        "sla_due_soon",
    }
    policy = client.get("/api/case-sla/policy")
    assert policy.status_code == 200
    assert policy.json()["caseTargetHours"]["critical"] == 1
    assert policy.json()["taskDueSoonHours"] == 24


def test_case_sla_escalations_notify_detection_action_owners_and_team(
    supabase_test_database,
):
    now = datetime.now(timezone.utc)
    database.update_case_sla_policy(
        case_target_hours={"critical": 1, "high": 4, "medium": 24, "low": 72},
        case_due_soon_hours=1,
        task_due_soon_hours=24,
        escalation_team="Threat Hunter",
        actor={"sub": "test-admin", "preferred_username": "test-admin"},
    )
    with database.SessionLocal() as session:
        case = Case(
            id=1,
            title="Closed detection improvement case",
            status="closed",
            level=10,
            owner="test-analyst",
            owner_sub="test-analyst",
            created_at=now - timedelta(days=2),
        )
        session.add(case)
        session.flush()
        feedback_items = [
            CaseDetectionFeedback(
                case_id=case.id,
                case_title=case.title,
                closed_at=now - timedelta(hours=offset),
                outcome="confirmed_incident",
                resolution="Revoked credentials and restored the endpoint.",
                alert_ids=[],
                rule_ids=[],
                technique_ids=["T1059.001"],
                unmapped_alert_ids=[],
                review_status="reviewed",
                review_note="Improve detection coverage for this technique.",
                submitted_by_sub="test-analyst",
                submitted_by_username="test-analyst",
                reviewed_by_sub="test-analyst",
                reviewed_by_username="test-analyst",
                reviewed_at=now - timedelta(hours=offset - 1),
            )
            for offset in (3, 4, 5)
        ]
        session.add_all(feedback_items)
        session.flush()
        session.add_all([
            CaseDetectionFeedbackAction(
                feedback_id=feedback_items[0].id,
                disposition="add_regression_tests",
                action_status="open",
                action_owner_sub="test-analyst",
                action_owner_username="test-analyst",
                action_due_at=now + timedelta(hours=12),
            ),
            CaseDetectionFeedbackAction(
                feedback_id=feedback_items[1].id,
                disposition="improve_telemetry",
                action_status="in_progress",
                action_owner_sub="test-analyst",
                action_owner_username="test-analyst",
                action_due_at=now - timedelta(hours=2),
            ),
            CaseDetectionFeedbackAction(
                feedback_id=feedback_items[2].id,
                disposition="update_rule",
                action_status="completed",
                action_owner_sub="test-analyst",
                action_owner_username="test-analyst",
                action_due_at=now - timedelta(hours=4),
            ),
        ])
        session.commit()

    notifications = database.run_case_sla_escalations(now)
    assert len(notifications) == 3
    due_soon = [item for item in notifications if item["kind"] == "due_soon"]
    overdue = [item for item in notifications if item["kind"] == "overdue"]
    assert len(due_soon) == 1
    assert len(overdue) == 2
    assert due_soon[0]["recipientSub"] == "test-analyst"
    assert "improvement action" in due_soon[0]["message"]
    assert {item["recipientTeam"] for item in overdue} == {None, "Threat Hunter"}
    assert all(item["caseId"] == "C-001" for item in notifications)
    assert database.run_case_sla_escalations(now) == []

    saved = client.get("/api/case-sla/notifications")
    assert saved.status_code == 200
    assert len(saved.json()) == 3
    assert all("action #" in item["message"] for item in saved.json())
    history = client.get("/api/cases/C-001/history").json()
    assert {item["action"] for item in history if item["action"].startswith("sla_")} == {
        "sla_due_soon",
        "sla_overdue",
    }


def test_case_sla_policy_is_admin_managed_persistent_and_audited(
    supabase_test_database, monkeypatch
):
    analyst = {
        "sub": "analyst-1",
        "preferred_username": "analyst-one",
        "realm_access": {"roles": ["analyst"]},
    }
    admin = {
        "sub": "admin-1",
        "preferred_username": "admin-one",
        "realm_access": {"roles": ["admin"]},
    }
    monkeypatch.setitem(app.dependency_overrides, oidc.require_analyst, lambda: analyst)
    monkeypatch.setattr(
        database,
        "get_case_assignees",
        lambda actor: {"users": [], "teams": ["Threat Hunter"]},
    )

    read_only = client.get("/api/case-sla/policy")
    assert read_only.status_code == 200
    assert read_only.json()["canEdit"] is False
    denied = client.put(
        "/api/case-sla/policy",
        json={
            "caseTargetHours": {"critical": 1, "high": 4, "medium": 24, "low": 72},
            "caseDueSoonHours": 1,
            "taskDueSoonHours": 24,
            "escalationTeam": "Threat Hunter",
        },
    )
    assert denied.status_code == 403

    monkeypatch.setitem(app.dependency_overrides, oidc.require_analyst, lambda: admin)
    invalid = client.put(
        "/api/case-sla/policy",
        json={
            "caseTargetHours": {"critical": 0, "high": 4, "medium": 24, "low": 72},
            "caseDueSoonHours": 1,
            "taskDueSoonHours": 24,
            "escalationTeam": "Threat Hunter",
        },
    )
    assert invalid.status_code == 422, invalid.text
    invalid_team = client.put(
        "/api/case-sla/policy",
        json={
            "caseTargetHours": {"critical": 2, "high": 6, "medium": 36, "low": 96},
            "caseDueSoonHours": 2,
            "taskDueSoonHours": 12,
            "escalationTeam": "Unknown Team",
        },
    )
    assert invalid_team.status_code == 422

    updated = client.put(
        "/api/case-sla/policy",
        json={
            "caseTargetHours": {"critical": 2, "high": 6, "medium": 36, "low": 96},
            "caseDueSoonHours": 2,
            "taskDueSoonHours": 4,
            "escalationTeam": "Threat Hunter",
        },
    )
    assert updated.status_code == 200
    assert updated.json()["canEdit"] is True
    assert updated.json()["caseTargetHours"]["critical"] == 2
    assert updated.json()["escalationTeam"] == "Threat Hunter"
    assert database.get_case_sla_policy()["taskDueSoonHours"] == 4
    now = datetime.now(timezone.utc)
    with database.SessionLocal() as session:
        session.add(
            Case(
                id=1,
                title="SLA queue policy test",
                status="open",
                level=6,
                owner="Tier 1 Analyst",
            )
        )
        session.add_all([
            CaseTask(
                case_id=1,
                title="Due inside policy window",
                due_at=now + timedelta(hours=3),
                created_by_sub="admin-1",
                created_by_username="admin-one",
            ),
            CaseTask(
                case_id=1,
                title="Due outside policy window",
                due_at=now + timedelta(hours=8),
                created_by_sub="admin-1",
                created_by_username="admin-one",
            ),
        ])
        session.commit()
    due_soon = database.get_case_task_queue(admin, queue="due_soon")
    assert [item["title"] for item in due_soon["items"]] == [
        "Due inside policy window"
    ]
    audit = database.get_audit_history("settings", "case-sla-policy")
    assert audit[0]["action"] == "sla_policy_updated"
    assert audit[0]["actorUsername"] == "admin-one"


def test_case_sla_overdue_alerts_include_configured_escalation_team(
    supabase_test_database,
):
    now = datetime.now(timezone.utc)
    database.update_case_sla_policy(
        case_target_hours={"critical": 1, "high": 4, "medium": 24, "low": 72},
        case_due_soon_hours=1,
        task_due_soon_hours=24,
        escalation_team="Threat Hunter",
        actor={"sub": "admin-1", "preferred_username": "admin-one"},
    )
    with database.SessionLocal() as session:
        session.add(
            Case(
                id=1,
                title="Overdue escalation test",
                status="open",
                level=13,
                owner="analyst-one",
                owner_sub="analyst-1",
                created_at=now - timedelta(hours=2),
            )
        )
        session.commit()

    notifications = database.run_case_sla_escalations(now)
    overdue = [item for item in notifications if item["kind"] == "overdue"]
    assert {item["recipientTeam"] for item in overdue} == {None, "Threat Hunter"}
    assert len({item["notificationKey"] for item in overdue}) == 2


def test_case_requires_completed_checklist_and_analyst_confirmation(supabase_test_database):
    created = client.post(
        "/api/cases",
        json={"title": "Recovery workflow test", "severity": "medium"},
    )
    assert created.status_code == 201
    no_checklist = client.post(
        "/api/cases/C-001/recover",
        json={"confirmed": True},
    )
    assert no_checklist.status_code == 409
    step = {
        "id": "verify-integrity",
        "phase": "recovery",
        "title": "Verify system integrity",
        "detail": "Confirm the affected system is clean and operating normally.",
        "technique_ids": ["T1059.001"],
        "status": "not_started",
    }
    saved_checklist = client.put(
        "/api/cases/C-001/mitigation-checklist",
        json={"steps": [step]},
    )
    assert saved_checklist.status_code == 200
    assert saved_checklist.json()["recoveryChecklist"] == [step]

    incomplete = client.post(
        "/api/cases/C-001/recover",
        json={"confirmed": True},
    )
    assert incomplete.status_code == 409
    assert client.get("/api/cases").json()[0]["status"] == "open"

    assert client.post(
        "/api/cases/C-001/recover",
        json={"confirmed": False},
    ).status_code == 422
    completed_step = {**step, "status": "done"}
    completed = client.put(
        "/api/cases/C-001/mitigation-checklist",
        json={"steps": [completed_step]},
    )
    assert completed.status_code == 200

    missing_review = client.post(
        "/api/cases/C-001/recover",
        json={"confirmed": True},
    )
    assert missing_review.status_code == 409

    recovered = client.post(
        "/api/cases/C-001/recover",
        json={
            "confirmed": True,
            "closureReview": {
                "outcome": "confirmed_incident",
                "resolution": "Removed the persistence and validated endpoint health.",
            },
        },
    )
    assert recovered.status_code == 200
    assert recovered.json()["status"] == "recovered"
    assert recovered.json()["closureReview"]["outcome"] == "confirmed_incident"
    history = client.get("/api/cases/C-001/history").json()
    assert any(
        item["action"] == "status_changed"
        and item["details"]["to"] == "recovered"
        for item in history
    )
    feedback = client.get("/api/detection/operations").json()["feedback"]
    assert feedback["pending_case_closure_total"] == 1
    assert feedback["case_closure_queue"][0]["case_identifier"] == "C-001"
    assert client.get("/api/stats").json()["casesOpen"] == 0
    assert client.put(
        "/api/cases/C-001/mitigation-checklist",
        json={"steps": [completed_step]},
    ).status_code == 409


def test_bulk_case_creation_links_alerts_atomically(supabase_test_database):
    seed_detection_alert(1159)
    with database.SessionLocal() as session:
        session.add_all(
            [
                DetectionAlert(
                    id=1160,
                    agent_id="test-agent",
                    hostname="host-1",
                    rule_id=1002,
                    level=8,
                    description="Suspicious process execution",
                    source_ip="192.0.2.2",
                    log="Unexpected process",
                ),
                DetectionAlert(
                    id=1170,
                    agent_id="test-agent",
                    hostname="host-1",
                    rule_id=1003,
                    level=5,
                    description="Unusual login",
                    source_ip="192.0.2.3",
                    log="Login outside baseline",
                ),
            ]
        )
        session.commit()

    body = {
        "alert_ids": ["1159", "1160"],
        "title": "Related authentication and process alerts",
        "severity": "high",
        "summary": "Investigate the related activity.",
        "owner": "Threat Hunter",
    }
    assert client.post(
        "/api/cases/from-alerts",
        json={**body, "alert_ids": ["1159", "1159"]},
    ).status_code == 422
    assert client.post(
        "/api/cases/from-alerts",
        json={**body, "alert_ids": ["999999999999999999999999999999"]},
    ).status_code == 422
    assert client.post(
        "/api/cases/from-alerts",
        json={**body, "alert_ids": ["1159", "9999"]},
    ).status_code == 404

    created = client.post("/api/cases/from-alerts", json=body)
    assert created.status_code == 201
    assert created.json()["id"] == "C-001"
    assert created.json()["severity"] == "high"
    assert created.json()["owner"] == "Threat Hunter"
    assert {alert["id"] for alert in created.json()["alerts"]} == {"1159", "1160"}
    assert client.get("/api/alerts/1159/history").json()[0]["action"] == "case_linked"
    assert client.get("/api/alerts/1160/history").json()[0]["action"] == "case_linked"

    conflict = client.post(
        "/api/cases/from-alerts",
        json={**body, "alert_ids": ["1159", "1170"]},
    )
    assert conflict.status_code == 409
    cases = client.get("/api/cases").json()
    assert len(cases) == 1
    assert {alert["id"] for alert in cases[0]["alerts"]} == {"1159", "1160"}
    with database.SessionLocal() as session:
        assert session.get(DetectionAlert, 1170).case_id is None
    assert client.patch("/api/cases/missing", json={}).status_code == 404


def test_detection_alert_hunting_filters(supabase_test_database):
    from datetime import datetime, timedelta, timezone

    seed_detection_alert()
    with database.SessionLocal() as session:
        session.add_all(
            [
                DetectionAlert(
                    id=1160,
                    agent_id="test-agent",
                    hostname="PC-06",
                    ts=datetime.now(timezone.utc),
                    rule_id=3002,
                    level=12,
                    status="investigating",
                    description="Critical system file changed",
                    source_ip="192.0.2.55",
                    log="SIMULATION ONLY: modified /etc/shadow",
                ),
                DetectionAlert(
                    id=1161,
                    agent_id="test-agent",
                    hostname="server-02",
                    ts=datetime.now(timezone.utc),
                    rule_id=3001,
                    level=7,
                    status="new",
                    description="Monitored file changed",
                    source_ip="192.0.2.55",
                    log="modified: /tmp/demo",
                ),
            ]
        )
        session.commit()

    response = client.get(
        "/api/detection/alerts",
        params={
            "hostname": "pc-06",
            "source_ip": "192.0.2.55",
            "rule_id": 3002,
            "status": "investigating",
            "min_level": 12,
            "max_level": 15,
            "since": (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(),
            "limit": 1000,
        },
    )

    assert response.status_code == 200
    alerts = response.json()
    assert len(alerts) == 1
    assert alerts[0]["id"] == 1160

    live_only = client.get(
        "/api/detection/alerts",
        params={"exclude_agent_id": "test-agent"},
    )
    assert live_only.status_code == 200
    assert live_only.json() == []


def test_detection_alert_pagination_applies_cursor_before_limit(
    supabase_test_database,
):
    with database.SessionLocal() as session:
        session.add(Agent(agent_id="paged-agent", hostname="paged-host"))
        session.flush()
        session.add_all(
            [
                DetectionAlert(
                    id=alert_id,
                    agent_id="paged-agent",
                    hostname="paged-host",
                    rule_id=1001,
                    level=5,
                    description=f"Alert {alert_id}",
                    log="pagination test",
                )
                for alert_id in range(1, 1206)
            ]
        )
        session.commit()

    collected_ids = []
    before_id = None
    before_ts = None
    while True:
        params = {"limit": 200}
        if before_id is not None:
            params["before_id"] = before_id
            params["before_ts"] = before_ts
        response = client.get("/api/detection/alerts", params=params)
        assert response.status_code == 200
        page = response.json()
        if not page:
            break
        page_ids = [int(alert["id"]) for alert in page]
        assert page_ids == sorted(page_ids, reverse=True)
        collected_ids.extend(page_ids)
        before_id = page_ids[-1]
        before_ts = page[-1]["last_seen"]

    assert collected_ids == list(range(1205, 0, -1))


def test_detection_alert_hunting_rejects_reversed_ranges(supabase_test_database):
    response = client.get(
        "/api/detection/alerts",
        params={
            "since": "2026-10-29T12:00:00Z",
            "until": "2026-10-28T12:00:00Z",
        },
    )

    assert response.status_code == 422
    assert response.json()["error"]["message"] == "since must be earlier than or equal to until"


def test_ingested_detection_alert_is_saved_and_listed(supabase_test_database, monkeypatch):
    import fakeredis
    import importlib

    monkeypatch.setattr(security, "API_KEY", "test-api-key")
    routes = importlib.import_module("app.api.routes.router")
    from app.queue.redis_stream import (
        DEFAULT_CONSUMER_GROUP,
        EventQueue,
        run_event_queue_worker,
    )

    redis_client = fakeredis.FakeRedis(decode_responses=True)
    monkeypatch.setattr(
        redis_client,
        "info",
        lambda *_args: {"used_memory": 0, "maxmemory": 0},
    )
    queue = EventQueue(client=redis_client, group=DEFAULT_CONSUMER_GROUP)
    monkeypatch.setattr(routes, "REDIS_EVENT_QUEUE_ENABLED", True)
    monkeypatch.setattr(routes, "get_event_queue_for_host", lambda _hostname: queue)
    response = client.post(
        "/api/events",
        headers={"X-API-Key": "test-api-key"},
        json={
            "agent_id": "agent-1",
            "hostname": "endpoint-1",
            "events": [
                {
                    "source": "log",
                    "platform": "linux",
                    "log": "Failed password for root from 192.0.2.44",
                }
            ],
        },
    )

    assert response.status_code == 200
    assert response.json()["received"] == 1
    assert response.json()["queued"] is True

    run_event_queue_worker(
        client=redis_client,
        group=DEFAULT_CONSUMER_GROUP,
        max_messages=10,
        block_ms=0,
    )
    alerts = client.get("/api/detection/alerts").json()
    matching_alerts = [alert for alert in alerts if alert["hostname"] == "endpoint-1"]
    assert len(matching_alerts) == 1
    assert matching_alerts[0]["source_ip"] == "192.0.2.44"
    assert matching_alerts[0]["description"] == "SSH authentication failed"
    assert matching_alerts[0]["mitre_technique"] == "T1110.001"
    assert matching_alerts[0]["occurrence_count"] == 1
    assert "matched_fields" not in matching_alerts[0]
    assert "matched_events" not in matching_alerts[0]


def test_entity_playbook_and_retired_response_simulations(supabase_test_database):
    entity = client.get("/api/entity/172.16.20.3")
    assert entity.status_code == 200
    assert entity.json()["asset"]["hostname"] == "SRVDC-01"
    assert entity.json()["ipScope"] == "non_public"
    assert client.get("/api/entity/8.8.8.8").json()["ipScope"] == "public"
    url_ioc = "hxxp://login-m1crosoft.example/auth"
    assert client.get(f"/api/entity/{quote(url_ioc, safe='')}").json()["ioc"]["value"] == url_ioc

    assert client.post("/api/block/192.0.2.44").status_code == 410
    assert client.get("/api/entity/192.0.2.44").json()["blocked"] is False

    assert client.post("/api/assets/A-001/isolate").status_code == 410
    assert client.post("/api/assets/missing/isolate").status_code == 410
    assert client.post("/api/playbooks/PB-01/toggle").json()["enabled"] is False
    assert client.post("/api/playbooks/PB-01/run").json()["runs"] == 42
    assert client.post("/api/playbooks/missing/run").status_code == 404

    integration = client.post("/api/integrations/splunk/test")
    assert integration.status_code == 200
    assert integration.json()["status"] == "connected"
    assert client.post("/api/integrations/otx/test").status_code == 409
    assert client.post("/api/integrations/missing/toggle").status_code == 404


def test_sse_stream_sends_hello_event():
    with client.stream("GET", "/api/stream") as response:
        assert response.status_code == 200
        lines = iter(response.iter_lines())
        assert next(lines) == "event: hello"
        assert next(lines).startswith("data: ")


def test_sse_broadcast_delivers_dashboard_events():
    async def check_broadcast():
        queue = asyncio.Queue()
        _stream_clients.add(queue)
        try:
            await broadcast("feed", {"text": "case updated"})
            assert await queue.get() == ("feed", {"text": "case updated"})
        finally:
            _stream_clients.discard(queue)

    asyncio.run(check_broadcast())


def test_sse_filters_direct_sla_notifications_to_assignee():
    event = {
        "tag": "SLA",
        "level": "crit",
        "recipient_sub": "analyst-1",
    }

    assert _can_deliver_sse_event("feed", event, {"sub": "analyst-1"})
    assert not _can_deliver_sse_event("feed", event, {"sub": "analyst-2"})
    assert _can_deliver_sse_event(
        "feed",
        {"tag": "SLA", "recipient_team": "Tier 1 Analyst"},
        {"sub": "analyst-2"},
    )
