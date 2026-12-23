"""Gzip bodies: authenticate first, then decompress in bounded chunks."""
import asyncio
import gzip
import os

import pytest
from fastapi.testclient import TestClient

from app import main as main_module
from app.core import oidc, security
from app.main import app

client = TestClient(app)
KEY = {"X-API-Key": "test-api-key", "agent-id": "gz", "hostname": "gz"}
GZIP = {"Content-Encoding": "gzip", "Content-Type": "application/json"}


@pytest.fixture(autouse=True)
def credentials(monkeypatch):
    monkeypatch.setattr(security, "API_KEY", "test-api-key")
    monkeypatch.setattr(oidc, "DEMO_AUTH", False)


@pytest.fixture
def expanded(monkeypatch):
    """Count the bytes the middleware actually decompresses."""
    counts = {"calls": 0, "bytes": 0, "largest": 0}
    real = main_module.zlib.decompressobj

    class Counting:
        def __init__(self, *args):
            self._inner = real(*args)

        def decompress(self, *args):
            data = self._inner.decompress(*args)
            counts["calls"] += 1
            counts["bytes"] += len(data)
            counts["largest"] = max(counts["largest"], len(data))
            return data

        def __getattr__(self, name):
            return getattr(self._inner, name)

    monkeypatch.setattr(main_module.zlib, "decompressobj", Counting)
    return counts


@pytest.mark.parametrize(
    ("path", "headers"),
    [
        ("/api/events/fluent-bit", {}),
        ("/api/events/fluent-bit", {"X-API-Key": "wrong"}),
        ("/api/v1/events", {"X-Agent-Key": "wrong"}),
        ("/api/search", {}),
        ("/api/soar/webhooks/1", {"X-SOAR-Signature": "sha256=0"}),
    ],
)
def test_unauthenticated_gzip_body_is_never_decompressed(expanded, path, headers):
    response = client.post(
        path, headers={**GZIP, **headers}, content=gzip.compress(b"0" * 1_000_000)
    )
    assert response.status_code == 401
    assert expanded["calls"] == 0


def test_oversized_gzip_body_is_rejected_without_full_expansion(monkeypatch, expanded):
    limit = 1024 * 1024
    monkeypatch.setattr(main_module, "GZIP_MAX_DECOMPRESSED_BYTES", limit)
    response = client.post(
        "/api/events/fluent-bit",
        headers={**KEY, **GZIP},
        content=gzip.compress(b"0" * (50 * limit)),
    )
    assert response.status_code == 413
    assert expanded["bytes"] <= limit + 64 * 1024
    assert expanded["largest"] <= 64 * 1024


def test_signed_in_user_can_send_gzip(monkeypatch):
    claims = {"sub": "u", "realm_access": {"roles": ["viewer"]}}
    monkeypatch.setattr(oidc, "verify_access_token", lambda _token: claims)
    response = client.post(
        "/api/search",
        headers={**GZIP, "Authorization": "Bearer user-token"},
        content=gzip.compress(b'{"query": "powershell"}'),
    )
    assert response.status_code == 200


def _gunzip(data, limit, size):
    async def chunks():
        for start in range(0, len(data), size):
            yield data[start : start + size]

    return asyncio.run(main_module._gunzip_stream(chunks(), limit))


@pytest.mark.parametrize("size", [1, 7, 1000, 10_000_000])
def test_chunked_decompression_round_trips(size):
    plain = os.urandom(3000) + b"a" * 200_000 + b"tail"
    two_members = gzip.compress(plain) + gzip.compress(b"second")
    assert _gunzip(two_members, 1_000_000, size) == plain + b"second"
    assert _gunzip(gzip.compress(plain), len(plain), size) == plain
    with pytest.raises(main_module._GzipBodyTooLarge):
        _gunzip(gzip.compress(plain), len(plain) - 1, size)
    with pytest.raises(EOFError):
        _gunzip(gzip.compress(plain)[:-9], 1_000_000, size)
