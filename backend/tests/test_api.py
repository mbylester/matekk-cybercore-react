import importlib

from fastapi.testclient import TestClient

from app.core import security
from app.models.detection import Batch
from app.main import app
from app.services import detection_engine

routes = importlib.import_module("app.api.routes.router")
client = TestClient(app)


def test_health_is_public():
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"ok": True}


def test_agent_reads_are_public(monkeypatch):
    monkeypatch.setattr(routes.database, "get_agents", lambda: [{"agent_id": "a1"}])
    monkeypatch.setattr(routes.database, "get_alerts", lambda *args: [{"id": 1}])

    assert client.get("/api/detection/agents").json() == [{"agent_id": "a1"}]
    assert client.get("/api/detection/alerts").json() == [{"id": 1}]


def test_event_ingestion_requires_key(monkeypatch):
    monkeypatch.setattr(security, "API_KEY", "test-api-key")
    response = client.post("/api/events", json={
        "agent_id": "a1",
        "hostname": "host-1",
        "events": [{"source": "log", "log": "Failed password for root from 192.0.2.1"}],
    })

    assert response.status_code == 401


def test_event_ingestion_fails_when_key_is_not_configured(monkeypatch):
    monkeypatch.setattr(security, "API_KEY", "")

    response = client.post("/api/events", json={
        "agent_id": "a1",
        "hostname": "host-1",
        "events": [{"source": "log", "log": "Failed password for root from 192.0.2.1"}],
    })

    assert response.status_code == 503


def test_event_ingestion_accepts_detection_events(monkeypatch):
    monkeypatch.setattr(security, "API_KEY", "test-api-key")
    touched = []
    monkeypatch.setattr(routes.database, "touch_agent", lambda *args: touched.append(args))
    monkeypatch.setattr(routes, "analyze", lambda batch, event: 1)

    response = client.post(
        "/api/events",
        headers={"X-API-Key": "test-api-key"},
        json={
            "agent_id": "a1",
            "hostname": "host-1",
            "events": [{"source": "log", "log": "Failed password for root from 192.0.2.1"}],
        },
    )

    assert response.status_code == 200
    assert response.json() == {"received": 1, "alerts": 1}
    assert touched == [("a1", "host-1")]


def test_detection_engine_matches_event_log(monkeypatch):
    saved = []
    monkeypatch.setattr(detection_engine, "save_alert", lambda *args: saved.append(args))
    batch = Batch(
        agent_id="a1",
        hostname="host-1",
        events=[{"source": "log", "log": "Failed password for root from 192.0.2.1"}],
    )

    count = detection_engine.analyze(batch, batch.events[0])

    assert count == 1
    assert saved[0][3:6] == (1001, 3, "SSH authentication failed")
