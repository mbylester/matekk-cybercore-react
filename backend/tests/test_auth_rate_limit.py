from types import SimpleNamespace

from fastapi.testclient import TestClient

from app.core import security
from app.core import rate_limit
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


def test_client_identity_uses_forwarded_ip_only_for_trusted_proxy(monkeypatch):
    monkeypatch.setattr(rate_limit, "AUTH_TRUSTED_PROXY_HOSTS", ("frontend",))
    rate_limit._trusted_proxy_addresses.cache_clear()
    monkeypatch.setattr(
        rate_limit.socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [
            (2, 1, 6, "", ("172.18.0.14", 0))
        ],
    )

    trusted_request = SimpleNamespace(
        client=SimpleNamespace(host="172.18.0.14"),
        headers={"x-real-ip": "203.0.113.8"},
    )
    untrusted_request = SimpleNamespace(
        client=SimpleNamespace(host="172.18.0.15"),
        headers={"x-real-ip": "203.0.113.8"},
    )

    assert rate_limit.client_identity(trusted_request) == "203.0.113.8"
    assert rate_limit.client_identity(untrusted_request) == "172.18.0.15"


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
