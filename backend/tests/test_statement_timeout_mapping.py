from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from app.api.routes import dashboard, ui_foundation
from app.main import app
from app.repositories import database


client = TestClient(app)


def _statement_timeout(*_args, **_kwargs):
    raise OperationalError(
        "SELECT ...",
        {},
        Exception("canceling statement due to statement timeout (SQLSTATE 57014)"),
    )


def _assert_timeout_response(response):
    assert response.status_code == 504
    assert set(response.json()) == {"error"}
    assert "timed out" in response.json()["error"]["message"].lower()


def test_host_graph_statement_timeout_maps_to_standard_504(monkeypatch):
    monkeypatch.setattr(database, "get_host_graphs", _statement_timeout)
    with ui_foundation._host_graph_cache_lock:
        ui_foundation._host_graph_cache.clear()

    response = client.get("/api/hosts/timeout-test/graphs")

    _assert_timeout_response(response)


def test_audit_statement_timeout_maps_to_standard_504(monkeypatch):
    class TimeoutSession:
        def __enter__(self):
            _statement_timeout()

        def __exit__(self, *_args):
            return False

    monkeypatch.setattr(dashboard, "SessionLocal", lambda: TimeoutSession())

    response = client.get("/api/audit?action=timeout.test")

    _assert_timeout_response(response)


def test_search_statement_timeout_maps_to_standard_504(monkeypatch):
    monkeypatch.setattr(dashboard, "execute_search", _statement_timeout)

    response = client.post("/api/search", json={"query": "timeout-test"})

    _assert_timeout_response(response)


def test_entity_events_statement_timeout_maps_to_standard_504(monkeypatch):
    monkeypatch.setattr(database, "search_entity_events", _statement_timeout)

    response = client.get("/api/entities/host/timeout-test/events")

    _assert_timeout_response(response)
