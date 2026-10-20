from urllib.parse import quote

import asyncio

from fastapi.testclient import TestClient

from app.data.mock_store import reset_state, state
from app.main import app
from app.api.routes.dashboard import _stream_clients, broadcast

client = TestClient(app)


def setup_function():
    reset_state()


def test_dashboard_read_routes_keep_frontend_shapes():
    routes = {
        "/api/stats": "threatLevel",
        "/api/alerts": "attacker",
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
    assert client.get("/api/health").json() == {"ok": True}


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


def test_alert_and_case_mutations_update_state():
    alert = client.patch("/api/alerts/1159", json={"status": "acknowledged"})
    assert alert.status_code == 200
    assert alert.json()["status"] == "acknowledged"
    missing_alert = client.patch("/api/alerts/missing", json={})
    assert missing_alert.status_code == 404
    assert missing_alert.json() == {"error": "not found"}

    created = client.post("/api/cases", json={"title": "Test case", "severity": "high"})
    assert created.status_code == 201
    assert created.json()["id"] == "C-049"
    assert state["stats"]["casesOpen"] == 13

    updated = client.patch(
        "/api/cases/C-049",
        json={"status": "investigating", "owner": " Analyst ", "note": "Review event"},
    )
    assert updated.status_code == 200
    assert updated.json()["owner"] == "Analyst"
    assert updated.json()["notes"][0]["text"] == "Review event"
    assert client.patch("/api/cases/C-049", json={"status": "invalid"}).status_code == 400
    assert client.patch("/api/cases/missing", json={}).status_code == 404


def test_entity_playbook_asset_integration_and_block_actions():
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
