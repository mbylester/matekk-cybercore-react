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
from app.models.database_models import Agent, Base, Case, DetectionAlert, IngestedEvent
from app.repositories import database
from app.main import app
from app.api.routes.dashboard import _stream_clients, broadcast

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
        "/api/overview": "heatmap",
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

    assert set(client.get("/api/network").json()) == {"nodes", "links"}
    assert client.get("/api/health").json()["ok"] is True


def test_synthetic_alert_is_separate_from_operational_dashboard(supabase_test_database):
    with database.SessionLocal() as session:
        session.add(Agent(agent_id="lab-agent", hostname="lab-host"))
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

    assert client.get("/api/detection/alerts").json() == []
    synthetic = client.get("/api/detection/alerts?synthetic=true").json()
    assert len(synthetic) == 1
    assert synthetic[0]["synthetic"] is True
    assert synthetic[0]["event_id"] == "1"
    assert client.get("/api/alerts").json() == []


def test_detection_coverage_endpoint_reports_rules_tests_and_collection_state():
    response = client.get("/api/detection/coverage")

    assert response.status_code == 200
    coverage = {item["id"]: item for item in response.json()["techniques"]}
    assert coverage["T1059.001"]["covered"] is True
    assert coverage["T1059.001"]["rule_ids"] == [4102, 4301]
    assert coverage["T1059.003"]["coverage_state"] == "telemetry_only"
    assert coverage["T1562.002"]["coverage_state"] == "neither"
    assert "count" not in coverage["T1059.001"]
    assert "does not prove" in response.json()["note"]


def test_analyst_routes_require_bearer_token_and_realm_role(monkeypatch):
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

    monkeypatch.setattr(oidc, "verify_access_token", verify_token)
    endpoint = "/api/detection/coverage"

    assert client.get(endpoint).status_code == 401
    assert client.get(endpoint, headers={"Authorization": "Bearer bad-token"}).status_code == 401
    assert client.get(
        endpoint, headers={"Authorization": "Bearer viewer-token"}
    ).status_code == 403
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
    headers = {"X-API-Key": "test-api-key"}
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
    assert client.post(
        endpoint,
        headers=headers,
        json={**request, "user_name": None, "hostname": None},
    ).status_code == 422
    assert client.post(
        endpoint,
        headers=headers,
        json={**request, "reason": "   "},
    ).status_code == 422
    assert client.post(
        endpoint,
        headers=headers,
        json={
            **request,
            "expires_at": (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(),
        },
    ).status_code == 422

    created = client.post(endpoint, headers=headers, json=request)
    assert created.status_code == 201
    suppression = created.json()
    assert suppression["reason"] == request["reason"]
    assert suppression["active"] is True
    assert database.is_alert_suppressed(4201, "LAB-HOST", "lab\\administrator")
    assert not database.is_alert_suppressed(4201, "other-host", "LAB\\administrator")
    assert not database.is_alert_suppressed(4201, "lab-host", "another-user")

    listed = client.get(endpoint, headers=headers)
    assert listed.status_code == 200
    assert listed.json()[0]["id"] == suppression["id"]

    revoked = client.delete(
        f"{endpoint}/{suppression['id']}", headers=headers
    )
    assert revoked.status_code == 200
    assert revoked.json()["active"] is False
    assert revoked.json()["revoked_at"] is not None
    assert not database.is_alert_suppressed(4201, "lab-host", "LAB\\administrator")
    assert client.delete(f"{endpoint}/999", headers=headers).status_code == 404


def test_active_suppression_prevents_matching_operational_alert(
    supabase_test_database, monkeypatch
):
    monkeypatch.setattr(security, "API_KEY", "test-api-key")
    monkeypatch.setattr("app.api.routes.router.REDIS_EVENT_QUEUE_ENABLED", False)
    headers = {"X-API-Key": "test-api-key"}
    client.post(
        "/api/detection/suppressions",
        headers=headers,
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
        headers=headers,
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
    ).json()
    assert wildcard_query["total"] == 0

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
    assert client.post("/api/search", json={"offset": 10001}).status_code == 422


def test_alert_and_case_mutations_are_persisted(supabase_test_database):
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
    assert missing_alert.json() == {"error": "not found"}

    created = client.post("/api/cases", json={"title": "Test case", "severity": "high"})
    assert created.status_code == 201
    assert created.json()["id"] == "C-001"
    assert client.get("/api/cases").json()[0]["id"] == "C-001"

    updated = client.patch(
        "/api/cases/C-001",
        json={"status": "investigating", "owner": " Analyst ", "note": "Review event"},
    )
    assert updated.status_code == 200
    assert updated.json()["owner"] == "Analyst"
    assert updated.json()["notes"][0]["text"] == "Review event"
    assert updated.json()["notes"][0]["author"] == "test-analyst"
    linked_alert = client.patch(
        "/api/alerts/1159/case", json={"case_id": "C-001"}
    )
    assert linked_alert.status_code == 200
    assert linked_alert.json()["caseId"] == "C-001"
    case = client.get("/api/cases").json()[0]
    assert case["alerts"][0]["id"] == "1159"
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
    global_audit = client.get("/api/audit")
    assert global_audit.status_code == 200
    assert any(item["action"] == "status_changed" for item in global_audit.json())
    with database.SessionLocal() as session:
        saved_case = session.get(Case, 1)
        assert saved_case.status == "investigating"
        assert saved_case.notes[0].content == "Review event"
        saved_alert = session.get(DetectionAlert, 1159)
        assert saved_alert.status == "investigating"
    assert client.patch("/api/cases/C-001", json={"status": "invalid"}).status_code == 400
    assert client.patch("/api/cases/missing", json={}).status_code == 404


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
    queue = EventQueue(client=redis_client, group=DEFAULT_CONSUMER_GROUP)
    monkeypatch.setattr(routes, "REDIS_EVENT_QUEUE_ENABLED", True)
    monkeypatch.setattr(routes, "get_event_queue", lambda: queue)
    monkeypatch.setattr(routes, "ping_redis", lambda client: bool(client.ping()))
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


def test_entity_playbook_and_retired_response_simulations(supabase_test_database):
    entity = client.get("/api/entity/172.16.20.3")
    assert entity.status_code == 200
    assert entity.json()["asset"]["hostname"] == "SRVDC-01"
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
