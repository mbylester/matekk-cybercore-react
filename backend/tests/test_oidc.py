from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.core import oidc
from app.main import app


def test_access_token_requires_valid_signature_issuer_audience_and_expiry(monkeypatch):
    issuer = "http://localhost:8081/realms/cybercore"
    audience = "cybercore-api"
    jwks_url = (
        "http://keycloak:8080/realms/cybercore/"
        "protocol/openid-connect/certs"
    )
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    monkeypatch.setattr(oidc, "OIDC_ISSUER_URL", issuer)
    monkeypatch.setattr(oidc, "OIDC_AUDIENCE", audience)
    monkeypatch.setattr(oidc, "OIDC_JWKS_URL", jwks_url)
    requested_jwks_urls = []
    monkeypatch.setattr(
        oidc,
        "_jwks_client",
        lambda requested_url: requested_jwks_urls.append(requested_url) or SimpleNamespace(
            get_signing_key_from_jwt=lambda _token: SimpleNamespace(key=public_key)
        ),
    )
    now = datetime.now(timezone.utc)

    def token(**overrides):
        claims = {
            "iss": issuer,
            "aud": audience,
            "sub": "analyst-123",
            "iat": now,
            "exp": now + timedelta(minutes=5),
            "realm_access": {"roles": ["analyst"]},
        }
        claims.update(overrides)
        return jwt.encode(claims, private_key, algorithm="RS256", headers={"kid": "test-key"})

    claims = oidc.verify_access_token(token())
    assert claims["sub"] == "analyst-123"
    assert requested_jwks_urls == [jwks_url]

    invalid_signature = token()
    invalid_signature = invalid_signature[:-1] + (
        "a" if invalid_signature[-1] != "a" else "b"
    )
    for bad_token in (
        token(iss="http://wrong-issuer"),
        token(aud="wrong-audience"),
        token(exp=now - timedelta(seconds=1)),
        invalid_signature,
        "malformed-token",
    ):
        with pytest.raises(HTTPException) as error:
            oidc.verify_access_token(bad_token)
        assert error.value.status_code == 401


def test_jwks_client_uses_supplied_internal_url(monkeypatch):
    jwks_url = "http://keycloak:8080/realms/cybercore/protocol/openid-connect/certs"
    captured = {}

    def create_client(url, **kwargs):
        captured["url"] = url
        captured["kwargs"] = kwargs
        return object()

    monkeypatch.setattr(oidc, "PyJWKClient", create_client)
    oidc._jwks_client.cache_clear()
    try:
        oidc._jwks_client(jwks_url)
        assert captured["url"] == jwks_url
        assert captured["kwargs"]["timeout"] == 5
    finally:
        oidc._jwks_client.cache_clear()


def test_access_token_validation_fails_closed_when_oidc_is_unconfigured(monkeypatch):
    monkeypatch.setattr(oidc, "OIDC_ISSUER_URL", "")
    monkeypatch.setattr(oidc, "OIDC_AUDIENCE", "")
    monkeypatch.setattr(oidc, "OIDC_JWKS_URL", "")
    monkeypatch.setattr(oidc, "DEMO_AUTH", False)

    with pytest.raises(HTTPException) as error:
        oidc.verify_access_token("token")

    assert error.value.status_code == 503


def test_api_rejects_demo_auth_path_when_flag_is_unset(monkeypatch):
    monkeypatch.setattr(oidc, "DEMO_AUTH", False)
    monkeypatch.setattr(oidc, "OIDC_ISSUER_URL", "")
    monkeypatch.setattr(oidc, "OIDC_AUDIENCE", "")
    previous = app.dependency_overrides.pop(oidc.require_analyst, None)
    try:
        response = TestClient(app).get("/api/audit")
    finally:
        if previous is not None:
            app.dependency_overrides[oidc.require_analyst] = previous

    assert response.status_code == 401
    assert response.json()["error"]["message"] == "Bearer access token required"


def test_demo_auth_cannot_start_in_production():
    env = os.environ.copy()
    env["DEMO_AUTH"] = "true"
    env["DETECTION_ENVIRONMENT"] = "prod"
    result = subprocess.run(
        [sys.executable, "-c", "import app.core.config"],
        cwd=Path(__file__).resolve().parents[1],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode != 0
    assert "DEMO_AUTH cannot be enabled" in result.stderr


def test_demo_auth_defaults_off_when_environment_variable_is_missing():
    env = os.environ.copy()
    env.pop("DEMO_AUTH", None)
    env["PYTHON_DOTENV_DISABLED"] = "true"
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "from app.core.config import DEMO_AUTH; assert DEMO_AUTH is False",
        ],
        cwd=Path(__file__).resolve().parents[1],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr
