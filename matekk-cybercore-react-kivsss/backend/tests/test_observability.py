from fastapi.testclient import TestClient
from fakeredis import FakeRedis

from app.main import app
from app.queue.redis_stream import RedisStreamQueue
from app.services.metrics import QUEUE_BACKLOG, refresh_queue_metrics


def test_metrics_endpoint_is_token_protected_for_non_loopback(monkeypatch):
    import app.main as main_module

    monkeypatch.setattr(main_module, "METRICS_TOKEN", "test-metrics-token")
    monkeypatch.setattr(main_module, "REDIS_EVENT_QUEUE_ENABLED", False)
    monkeypatch.setattr(main_module.database, "ping_database", lambda: True)

    client = TestClient(app)
    assert client.get("/metrics").status_code == 404

    response = client.get(
        "/metrics",
        headers={"Authorization": "Bearer test-metrics-token"},
    )
    assert response.status_code == 200
    assert "matekk_api_requests_total" in response.text
    assert "matekk_api_request_duration_seconds_bucket" in response.text
    assert "C-001" not in response.text
    assert "test-analyst" not in response.text


def test_queue_metrics_count_pending_and_unread_messages():
    client = FakeRedis(decode_responses=True)
    queue = RedisStreamQueue("metric-events", client=client, group="workers")
    queue.ensure_group("workers", start_id="0-0")
    queue.publish({"event": "pending"})
    pending = queue.consume(group="workers", consumer="worker-1", count=1, block_ms=0)
    assert len(pending) == 1
    queue.publish({"event": "unread"})

    refresh_queue_metrics(queue)

    assert QUEUE_BACKLOG._value.get() == 2
