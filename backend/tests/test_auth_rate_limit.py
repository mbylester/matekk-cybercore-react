from fastapi.testclient import TestClient

from app.api.routes import router as routes
from app.core import security
from app.core.rate_limit import AuthRateLimiter, auth_rate_limiter
from app.main import app


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def test_limiter_locks_after_threshold_and_escalates():
    clock = FakeClock()
    limiter = AuthRateLimiter(
        max_failures=3, window_seconds=60, lockout_seconds=60,
        max_lockout_seconds=300, clock=clock,
    )
    assert limiter.record_failure("a") == 0
    assert limiter.record_failure("a") == 0
    assert limiter.record_failure("a") == 60
    assert limiter.retry_after("a") == 60
    assert limiter.retry_after("b") == 0

    clock.now += 61
    assert limiter.retry_after("a") == 0
    for _ in range(2):
        limiter.record_failure("a")
    assert limiter.record_failure("a") == 120  # second strike doubles


def test_limiter_window_expiry_and_success_reset():
    clock = FakeClock()
    limiter = AuthRateLimiter(max_failures=3, window_seconds=60, clock=clock)
    limiter.record_failure("a")
    limiter.record_failure("a")
    clock.now += 61
    assert limiter.record_failure("a") == 0  # old failures aged out
    limiter.record_success("a")
    limiter.record_failure("a")
    assert limiter.record_failure("a") == 0


def test_invalid_api_key_lockout_does_not_block_a_different_credential(monkeypatch):
    monkeypatch.setattr(security, "API_KEY", "correct-test-key")
    monkeypatch.setattr(routes.rule_repository, "get_states", lambda _environment: {})
    monkeypatch.setattr(
        routes.rule_repository, "lifecycle_state", lambda _rule_id, _environment: {}
    )
    auth_rate_limiter.reset()
    client = TestClient(app)
    try:
        limit = auth_rate_limiter.max_failures
        bad = [
            client.get("/api/detection/rules/state", headers={"X-API-Key": "wrong"}).status_code
            for _ in range(limit)
        ]
        assert bad == [401] * limit
        valid = client.get(
            "/api/detection/rules/state", headers={"X-API-Key": "correct-test-key"}
        )
        assert valid.status_code == 200
        locked = client.get(
            "/api/detection/rules/state", headers={"X-API-Key": "wrong"}
        )
        assert locked.status_code == 429
        assert int(locked.headers["Retry-After"]) >= 1
        assert client.get("/health").status_code == 200  # health stays reachable
    finally:
        auth_rate_limiter.reset()


def test_client_identity_respects_trust_proxy_headers(monkeypatch):
    from types import SimpleNamespace
    from app.core.rate_limit import client_identity

    req = SimpleNamespace(
        client=SimpleNamespace(host="127.0.0.1"),
        headers={"x-forwarded-for": "203.0.113.55, 10.0.0.1"},
    )
    monkeypatch.delenv("TRUST_PROXY_HEADERS", raising=False)
    assert client_identity(req) == "127.0.0.1"

    monkeypatch.setenv("TRUST_PROXY_HEADERS", "true")
    assert client_identity(req) == "203.0.113.55"
