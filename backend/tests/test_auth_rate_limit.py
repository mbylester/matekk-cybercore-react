from starlette.requests import Request

from fastapi.testclient import TestClient

from app.core import security
from app.core.rate_limit import AuthRateLimiter, auth_rate_limiter, client_identity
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


def test_client_identity_uses_forwarded_ip_only_from_trusted_proxy(monkeypatch):
    monkeypatch.setenv("TRUSTED_PROXY_CIDRS", "172.21.0.0/16")
    trusted = Request({
        "type": "http",
        "headers": [(b"x-forwarded-for", b"192.0.2.10")],
        "client": ("172.21.0.5", 1234),
    })
    untrusted = Request({
        "type": "http",
        "headers": [(b"x-forwarded-for", b"192.0.2.10")],
        "client": ("198.51.100.20", 1234),
    })
    assert client_identity(trusted) == "192.0.2.10"
    assert client_identity(untrusted) == "198.51.100.20"


def test_api_returns_429_after_repeated_invalid_api_keys(monkeypatch):
    monkeypatch.setattr(security, "API_KEY", "correct-test-key")
    auth_rate_limiter.reset()
    client = TestClient(app)
    try:
        limit = auth_rate_limiter.max_failures
        bad = [
            client.get("/api/detection/rules/state", headers={"X-API-Key": "wrong"}).status_code
            for _ in range(limit)
        ]
        assert bad == [401] * limit
        # Locked out now: even the correct key is rejected before auth runs.
        locked = client.get(
            "/api/detection/rules/state", headers={"X-API-Key": "correct-test-key"}
        )
        assert locked.status_code == 429
        assert int(locked.headers["Retry-After"]) >= 1
        assert client.get("/health").status_code == 200  # health stays reachable
    finally:
        auth_rate_limiter.reset()


def test_missing_credentials_do_not_trigger_auth_lockout(monkeypatch):
    monkeypatch.setattr(security, "API_KEY", "correct-test-key")
    auth_rate_limiter.reset()
    client = TestClient(app)
    try:
        responses = [
            client.get("/api/v1/detection/rules/state").status_code
            for _ in range(auth_rate_limiter.max_failures + 2)
        ]
        assert responses == [401] * (auth_rate_limiter.max_failures + 2)
    finally:
        auth_rate_limiter.reset()
