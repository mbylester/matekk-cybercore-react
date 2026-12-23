"""Sliding-window authentication-failure rate limiter with escalating lockouts.

Only failed authentication (HTTP 401) counts toward the limit, so legitimate
authenticated traffic is never throttled. Once a client IP exceeds the failure
threshold inside the window it is locked out (HTTP 429) for a duration that
doubles on every repeated violation, up to a cap.
"""
from __future__ import annotations

import os
import ipaddress
import threading
import time
from collections import deque


def _env_int(name: str, default: int) -> int:
    try:
        value = int(os.getenv(name, ""))
    except ValueError:
        return default
    return value if value > 0 else default


AUTH_RATE_LIMIT_ENABLED = os.getenv("AUTH_RATE_LIMIT_ENABLED", "true").strip().casefold() not in {
    "0", "false", "no", "off",
}
AUTH_MAX_FAILURES = _env_int("AUTH_MAX_FAILURES", 10)
AUTH_FAILURE_WINDOW_SECONDS = _env_int("AUTH_FAILURE_WINDOW_SECONDS", 60)
AUTH_LOCKOUT_SECONDS = _env_int("AUTH_LOCKOUT_SECONDS", 60)
AUTH_MAX_LOCKOUT_SECONDS = _env_int("AUTH_MAX_LOCKOUT_SECONDS", 900)
_MAX_TRACKED_CLIENTS = 50_000


class AuthRateLimiter:
    def __init__(
        self,
        max_failures: int = AUTH_MAX_FAILURES,
        window_seconds: int = AUTH_FAILURE_WINDOW_SECONDS,
        lockout_seconds: int = AUTH_LOCKOUT_SECONDS,
        max_lockout_seconds: int = AUTH_MAX_LOCKOUT_SECONDS,
        clock=time.monotonic,
    ):
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self.lockout_seconds = lockout_seconds
        self.max_lockout_seconds = max_lockout_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._failures: dict[str, deque[float]] = {}
        self._locked_until: dict[str, float] = {}
        self._strikes: dict[str, int] = {}

    def retry_after(self, client: str) -> int:
        """Seconds the client must wait, or 0 if it is allowed to proceed."""
        now = self._clock()
        with self._lock:
            until = self._locked_until.get(client, 0.0)
            if until > now:
                return max(1, int(until - now + 0.999))
            if client in self._locked_until:
                del self._locked_until[client]
            return 0

    def record_failure(self, client: str) -> int:
        """Record a failed attempt; return lockout seconds if now locked, else 0."""
        now = self._clock()
        with self._lock:
            if len(self._failures) >= _MAX_TRACKED_CLIENTS:
                self._prune(now)
            hits = self._failures.setdefault(client, deque())
            cutoff = now - self.window_seconds
            while hits and hits[0] <= cutoff:
                hits.popleft()
            hits.append(now)
            if len(hits) < self.max_failures:
                return 0
            strikes = self._strikes.get(client, 0) + 1
            self._strikes[client] = strikes
            duration = min(
                self.lockout_seconds * (2 ** (strikes - 1)), self.max_lockout_seconds
            )
            self._locked_until[client] = now + duration
            hits.clear()
            return duration

    def record_success(self, client: str) -> None:
        with self._lock:
            self._failures.pop(client, None)

    def reset(self) -> None:
        with self._lock:
            self._failures.clear()
            self._locked_until.clear()
            self._strikes.clear()

    def _prune(self, now: float) -> None:
        for client in [
            c for c, hits in self._failures.items()
            if not hits or hits[-1] <= now - self.window_seconds
        ]:
            self._failures.pop(client, None)
        for client in [c for c, t in self._locked_until.items() if t <= now]:
            self._locked_until.pop(client, None)


auth_rate_limiter = AuthRateLimiter()

_resource_hits: dict[tuple[str, str], deque[float]] = {}
_resource_concurrency: dict[tuple[str, str], int] = {}
_resource_lock = threading.Lock()


def _trusted_proxy_networks() -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    raw = os.getenv("TRUSTED_PROXY_CIDRS", "")
    networks = []
    for value in raw.split(","):
        value = value.strip()
        if not value:
            continue
        try:
            networks.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            continue
    return tuple(networks)


def client_identity(request) -> str:
    """Return the nearest address that is not one of our trusted proxies.

    Each proxy adds the address it saw to the right of X-Forwarded-For, so read
    from the right and stop at the first address no trusted proxy vouches for.
    Anything further left was sent by the client and can be made up.
    """
    peer = request.client.host if request.client else "unknown"
    if peer == "unknown":
        return peer
    try:
        peer_address = ipaddress.ip_address(peer)
    except ValueError:
        return peer
    trusted = _trusted_proxy_networks()
    forwarded = ",".join(request.headers.getlist("x-forwarded-for")).split(",")
    client = peer_address
    while forwarded and any(client in network for network in trusted):
        try:
            client = ipaddress.ip_address(forwarded.pop().strip())
        except ValueError:
            break
    return str(client)


def resource_rate_allowed(
    resource: str,
    identity: str,
    *,
    limit: int,
    window_seconds: float = 60.0,
) -> bool:
    key = (resource, identity)
    now = time.monotonic()
    with _resource_lock:
        hits = _resource_hits.setdefault(key, deque())
        cutoff = now - window_seconds
        while hits and hits[0] <= cutoff:
            hits.popleft()
        if len(hits) >= limit:
            return False
        hits.append(now)
        return True


def acquire_resource_concurrency(
    resource: str,
    identity: str,
    *,
    max_concurrent: int,
) -> bool:
    key = (resource, identity)
    with _resource_lock:
        current = _resource_concurrency.get(key, 0)
        if current >= max_concurrent:
            return False
        _resource_concurrency[key] = current + 1
        return True


def release_resource_concurrency(resource: str, identity: str) -> None:
    key = (resource, identity)
    with _resource_lock:
        current = _resource_concurrency.get(key, 0)
        if current <= 1:
            _resource_concurrency.pop(key, None)
        else:
            _resource_concurrency[key] = current - 1
