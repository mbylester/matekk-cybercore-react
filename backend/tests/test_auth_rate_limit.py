import re
from pathlib import Path

import pytest
from starlette.requests import Request

from fastapi.testclient import TestClient

from app.core import security
from app.core.rate_limit import AuthRateLimiter, auth_rate_limiter, client_identity
from app.main import app

REPO_ROOT = Path(__file__).resolve().parents[2]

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


def _identity(peer, *forwarded):
    return client_identity(Request({
        "type": "http",
        "headers": [(b"x-forwarded-for", value.encode()) for value in forwarded],
        "client": (peer, 1234),
    }))


@pytest.mark.parametrize(
    ("forwarded", "expected"),
    [
        # Everything left of the address our proxy added is the visitor's own text.
        (("1.1.1.1, 192.0.2.10",), "192.0.2.10"),
        (("1.1.1.1", "192.0.2.10"), "192.0.2.10"),  # sent as two headers
        (("1.1.1.1, 192.0.2.10, 172.21.0.9",), "192.0.2.10"),  # two known proxies
        (("1.1.1.1, not-an-address, 172.21.0.9",), "172.21.0.9"),
        (("1.1.1.1, not-an-address",), "172.21.0.5"),
        (("172.21.0.9",), "172.21.0.9"),
        (("2001:DB8:0::1",), "2001:db8::1"),  # one spelling per address
        ((), "172.21.0.5"),
    ],
)
def test_client_identity_ignores_addresses_not_added_by_a_known_proxy(
    monkeypatch, forwarded, expected
):
    monkeypatch.setenv("TRUSTED_PROXY_CIDRS", "172.21.0.0/16")
    assert _identity("172.21.0.5", *forwarded) == expected


def test_spoofed_forwarded_header_does_not_reset_the_login_lockout(monkeypatch):
    monkeypatch.setattr(security, "API_KEY", "correct-test-key")
    monkeypatch.setenv("TRUSTED_PROXY_CIDRS", "172.21.0.0/16")
    auth_rate_limiter.reset()
    client = TestClient(app, client=("172.21.0.5", 50000))

    def attempt(number, visitor="192.0.2.10"):
        return client.get(
            "/api/detection/rules/state",
            headers={"X-API-Key": "wrong", "X-Forwarded-For": f"10.9.8.{number}, {visitor}"},
        ).status_code

    try:
        limit = auth_rate_limiter.max_failures
        assert [attempt(n) for n in range(limit)] == [401] * limit
        assert attempt(200) == 429
        assert attempt(200, visitor="192.0.2.11") == 401  # other visitors are unaffected
    finally:
        auth_rate_limiter.reset()


@pytest.mark.parametrize(
    "path",
    [
        "frontend/nginx.conf",
        "deploy/nginx/central-agent.conf.example",
        "deploy/nginx/central-agent.compose.conf.template",
    ],
)
def test_nginx_replaces_the_forwarded_header_instead_of_appending(path):
    config = (REPO_ROOT / path).read_text(encoding="utf-8")
    values = re.findall(r"proxy_set_header\s+X-Forwarded-For\s+(\S+);", config)
    assert values and set(values) == {"$remote_addr"}


def test_example_proxy_sends_api_requests_straight_to_the_api():
    """Through the frontend container, every visitor would share one address."""
    config = (REPO_ROOT / "deploy/nginx/central-agent.conf.example").read_text(encoding="utf-8")
    block = re.search(r"location /api/ \{(.*?)\n    \}", config, re.DOTALL)
    assert block and "proxy_pass http://127.0.0.1:8000;" in block.group(1)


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
