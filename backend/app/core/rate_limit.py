"""Sliding-window authentication-failure rate limiter with escalating lockouts.

Only failed authentication (HTTP 401) counts toward the limit. Lockouts are
scoped to the client and credential fingerprint so a bad credential cannot
block other users sharing the same IP.
"""
from __future__ import annotations

import hashlib
import os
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


def client_identity(request) -> str:
    """Use direct peer address by default; honor proxy headers only when TRUST_PROXY_HEADERS=true."""
    trust_proxy = os.getenv("TRUST_PROXY_HEADERS", "false").strip().casefold() in {
        "1", "true", "yes", "on",
    }
    if trust_proxy:
        real_ip = (request.headers.get("x-real-ip") or "").strip()
        if real_ip:
            return real_ip
        forwarded = (request.headers.get("x-forwarded-for") or "").split(",")[0].strip()
        if forwarded:
            return forwarded
    return request.client.host if request.client else "unknown"


def auth_attempt_identity(request) -> str:
    """Return a client-scoped key without retaining authentication secrets."""
    client = client_identity(request)
    credentials = [
        f"{name}:{request.headers[name]}"
        for name in ("authorization", "x-api-key", "x-event-read-key", "x-soar-signature")
        if request.headers.get(name)
    ]
    if not credentials:
        return client
    fingerprint = hashlib.sha256("\n".join(credentials).encode("utf-8")).hexdigest()
    return f"{client}:credential:{fingerprint}"
