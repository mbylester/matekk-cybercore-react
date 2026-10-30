from urllib.parse import quote

import asyncio
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from fastapi.testclient import TestClient

from app.data.mock_store import reset_state
from app.core import security
from app.models.database_models import Agent, Base, Case, DetectionAlert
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


def test_search_route_preserves_response_contract():
    response = client.post("/api/search", json={"query": "index=alerts"})

    assert response.status_code == 200
    assert response.json() == {
        "query": "index=alerts",
        "tookMs": 42,
        "results": [
            {"src_ip": "172.16.22.7", "count": 18},
            {"src_ip": "172.16.22.6", "count": 42},
            {"src_ip": "172.16.22.5", "count": 25},
            {"src_ip": "172.16.22.13", "count": 15},
        ],
    }


def test_alert_and_case_mutations_are_persisted(supabase_test_database):
    seed_detection_alert()
    alert = client.patch("/api/alerts/1159", json={"status": "acknowledged"})
    assert alert.status_code == 200
    assert alert.json()["status"] == "acknowledged"
    assert client.get("/api/alerts").json()[0]["status"] == "acknowledged"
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
    with database.SessionLocal() as session:
        saved_case = session.get(Case, 1)
        assert saved_case.status == "investigating"
        assert saved_case.notes[0].content == "Review event"
        saved_alert = session.get(DetectionAlert, 1159)
        assert saved_alert.status == "acknowledged"
    assert client.patch("/api/cases/C-001", json={"status": "invalid"}).status_code == 400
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


def test_detection_alert_hunting_rejects_reversed_ranges(supabase_test_database):
    response = client.get(
        "/api/detection/alerts",
        params={
            "since": "2026-10-29T12:00:00Z",
            "until": "2026-10-28T12:00:00Z",
        },
    )

    assert response.status_code == 422
    assert response.json()["error"] == "since must be earlier than or equal to until"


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


def test_entity_playbook_asset_integration_and_block_actions(supabase_test_database):
    entity = client.get("/api/entity/172.16.20.3")
    assert entity.status_code == 200
    assert entity.json()["asset"]["hostname"] == "SRVDC-01"
    url_ioc = "hxxp://login-m1crosoft.example/auth"
    assert client.get(f"/api/entity/{quote(url_ioc, safe='')}").json()["ioc"]["value"] == url_ioc

    blocked = client.post("/api/block/192.0.2.44")
    assert blocked.json()["blocked"] is True
    assert client.get("/api/entity/192.0.2.44").json()["blocked"] is True
    assert client.post("/api/block/192.0.2.44").json()["blocked"] is False

    assert client.post("/api/assets/A-001/isolate").json()["status"] == "isolated"
    assert client.post("/api/assets/missing/isolate").status_code == 404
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
