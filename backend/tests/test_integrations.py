import asyncio
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.api.routes import integrations as integrations_route
from app.main import app
from app.services import response_actions, threat_intel

client = TestClient(app)


def test_private_ip_lookup_is_rejected_without_provider_call(monkeypatch):
    calls = []

    class UnexpectedClient:
        def __init__(self, *args, **kwargs):
            calls.append((args, kwargs))

    monkeypatch.setattr(threat_intel, "ABUSEIPDB_API_KEY", "test-key")
    monkeypatch.setattr(threat_intel.httpx, "AsyncClient", UnexpectedClient)

    response = client.post(
        "/api/threat-intel/abuseipdb",
        json={"indicator": "10.1.2.3"},
    )

    assert response.status_code == 422
    assert calls == []


def test_integration_status_only_reports_configuration(monkeypatch):
    monkeypatch.setattr(integrations_route, "ABUSEIPDB_API_KEY", "test-key")
    monkeypatch.setattr(
        integrations_route,
        "n8n_configuration_error",
        lambda: "N8N_WEBHOOK_URL is not configured",
    )

    response = client.get("/api/integrations/status")

    assert response.status_code == 200
    assert response.json() == {
        "threatIntel": {"provider": "AbuseIPDB", "configured": True},
        "response": {
            "provider": "n8n",
            "configured": False,
            "configurationError": "N8N_WEBHOOK_URL is not configured",
        },
    }


def test_public_ip_lookup_persists_provider_evidence(monkeypatch):
    class ProviderResponse:
        status_code = 200

        @staticmethod
        def json():
            return {
                "data": {
                    "abuseConfidenceScore": 82,
                    "countryCode": "US",
                    "isp": "Example ISP",
                    "privateProviderField": "must not be persisted",
                }
            }

    class ProviderClient:
        def __init__(self, **kwargs):
            assert kwargs == {"timeout": 8.0, "follow_redirects": False}

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url, **kwargs):
            assert url == threat_intel.ABUSEIPDB_CHECK_URL
            assert kwargs["params"]["ipAddress"] == "8.8.8.8"
            assert kwargs["headers"]["Key"] == "test-key"
            return ProviderResponse()

    saved = {}
    monkeypatch.setattr(threat_intel, "ABUSEIPDB_API_KEY", "test-key")
    monkeypatch.setattr(threat_intel.httpx, "AsyncClient", ProviderClient)
    monkeypatch.setattr(
        threat_intel.database,
        "get_threat_intel_lookup",
        lambda _indicator: None,
    )

    def save_lookup(indicator, confidence, looked_up_at, expires_at, evidence, actor):
        saved.update(
            indicator=indicator,
            confidence=confidence,
            looked_up_at=looked_up_at,
            expires_at=expires_at,
            evidence=evidence,
            actor=actor,
        )
        return {
            "indicator": indicator,
            "source": "AbuseIPDB",
            "confidence": confidence,
            "lookedUpAt": looked_up_at.isoformat(),
            "expiresAt": expires_at.isoformat(),
            "evidence": evidence,
            "actorUsername": actor["preferred_username"],
        }

    monkeypatch.setattr(threat_intel.database, "save_threat_intel_lookup", save_lookup)

    response = client.post(
        "/api/threat-intel/abuseipdb",
        json={"indicator": "8.8.8.8"},
    )

    assert response.status_code == 200
    result = response.json()
    assert result["source"] == "AbuseIPDB"
    assert result["confidence"] == 82
    assert result["cached"] is False
    assert result["evidence"] == {"countryCode": "US", "isp": "Example ISP"}
    assert "privateProviderField" not in result["evidence"]
    assert saved["actor"]["sub"] == "test-analyst"
    assert saved["expires_at"] - saved["looked_up_at"] == timedelta(hours=24)


def test_public_ip_lookup_returns_valid_cache_without_provider_call(monkeypatch):
    cached = {
        "indicator": "8.8.4.4",
        "source": "AbuseIPDB",
        "confidence": 12,
        "lookedUpAt": datetime.now(timezone.utc).isoformat(),
        "expiresAt": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
        "evidence": {"countryCode": "US"},
        "actorUsername": "previous-analyst",
    }

    class UnexpectedClient:
        def __init__(self, *args, **kwargs):
            pytest.fail("A valid cached result should not call AbuseIPDB")

    monkeypatch.setattr(threat_intel, "ABUSEIPDB_API_KEY", "test-key")
    monkeypatch.setattr(threat_intel.httpx, "AsyncClient", UnexpectedClient)
    monkeypatch.setattr(
        threat_intel.database,
        "get_threat_intel_lookup",
        lambda _indicator: cached,
    )

    response = client.post(
        "/api/threat-intel/abuseipdb",
        json={"indicator": "8.8.4.4"},
    )

    assert response.status_code == 200
    assert response.json()["cached"] is True
    assert response.json()["actorUsername"] == "previous-analyst"


def test_abuseipdb_rate_limit_returns_clear_provider_error(monkeypatch):
    class ProviderResponse:
        status_code = 429

    class ProviderClient:
        def __init__(self, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, *args, **kwargs):
            return ProviderResponse()

    monkeypatch.setattr(threat_intel, "ABUSEIPDB_API_KEY", "test-key")
    monkeypatch.setattr(threat_intel.httpx, "AsyncClient", ProviderClient)
    monkeypatch.setattr(
        threat_intel.database,
        "get_threat_intel_lookup",
        lambda _indicator: None,
    )

    response = client.post(
        "/api/threat-intel/abuseipdb",
        json={"indicator": "8.8.8.8"},
    )

    assert response.status_code == 503
    assert "rate limit" in response.json()["error"]


def test_response_action_requires_confirmation_and_known_target(monkeypatch):
    dispatched = []

    async def dispatch(payload, request_id):
        dispatched.append((payload, request_id))
        return 200

    monkeypatch.setattr(integrations_route.database, "is_alert_indicator", lambda _ip: True)
    monkeypatch.setattr(
        integrations_route,
        "dispatch_n8n_action",
        dispatch,
    )
    monkeypatch.setattr(
        integrations_route.database,
        "record_response_action",
        lambda *args, **kwargs: None,
    )

    missing_confirmation = client.post(
        "/api/response-actions",
        json={
            "action": "block_ip",
            "target": "8.8.8.8",
            "reason": "Contain observed threat",
        },
    )
    assert missing_confirmation.status_code == 422
    assert dispatched == []

    monkeypatch.setattr(
        integrations_route.database,
        "is_alert_indicator",
        lambda _ip: False,
    )
    unknown_target = client.post(
        "/api/response-actions",
        json={
            "action": "block_ip",
            "target": "8.8.8.8",
            "reason": "Contain observed threat",
            "confirmation": "EXECUTE",
        },
    )
    assert unknown_target.status_code == 422
    assert dispatched == []


def test_response_action_records_accepted_and_failed_attempts(monkeypatch):
    audit = []
    monkeypatch.setattr(integrations_route.database, "is_alert_indicator", lambda _ip: True)
    monkeypatch.setattr(
        integrations_route.database,
        "record_response_action",
        lambda *args, **kwargs: audit.append((args, kwargs)),
    )

    async def accepted(payload, request_id):
        assert payload["actor"]["sub"] == "test-analyst"
        assert payload["confirmation"] == "EXECUTE"
        return 202

    monkeypatch.setattr(integrations_route, "dispatch_n8n_action", accepted)
    body = {
        "action": "block_ip",
        "target": "8.8.8.8",
        "reason": "Contain observed threat",
        "confirmation": "EXECUTE",
    }
    response = client.post("/api/response-actions", json=body)

    assert response.status_code == 200
    assert response.json()["status"] == "submitted"
    assert response.json()["providerStatus"] == 202
    assert [entry[0][4] for entry in audit] == ["attempted", "accepted_by_n8n"]

    audit.clear()

    async def failed(payload, request_id):
        raise HTTPException(status_code=502, detail="n8n rejected request")

    monkeypatch.setattr(integrations_route, "dispatch_n8n_action", failed)
    failure = client.post("/api/response-actions", json=body)

    assert failure.status_code == 502
    assert [entry[0][4] for entry in audit] == ["attempted", "unconfirmed"]


def test_n8n_dispatch_uses_configured_webhook_and_actor_token(monkeypatch):
    class ProviderResponse:
        status_code = 202

    class ProviderClient:
        def __init__(self, **kwargs):
            assert kwargs == {"timeout": 10.0, "follow_redirects": False}

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, url, json, headers):
            assert url == "https://n8n.example.org/webhook/workflow-hook"
            assert json["request_id"] == "request-123"
            assert headers["Idempotency-Key"] == "request-123"
            assert headers["Authorization"] == "Bearer test-token"
            return ProviderResponse()

    monkeypatch.setattr(
        response_actions,
        "N8N_WEBHOOK_URL",
        "https://n8n.example.org/webhook/workflow-hook",
    )
    monkeypatch.setattr(response_actions, "N8N_WEBHOOK_TOKEN", "test-token")
    monkeypatch.setattr(response_actions.httpx, "AsyncClient", ProviderClient)

    status = asyncio.run(
        response_actions.dispatch_n8n_action(
            {"request_id": "request-123", "action": "block_ip"},
            "request-123",
        )
    )

    assert status == 202


def test_n8n_dispatch_rejects_non_success_response(monkeypatch):
    class ProviderResponse:
        status_code = 403

    class ProviderClient:
        def __init__(self, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, *args, **kwargs):
            return ProviderResponse()

    monkeypatch.setattr(
        response_actions,
        "N8N_WEBHOOK_URL",
        "https://n8n.example.org/webhook/workflow-hook",
    )
    monkeypatch.setattr(response_actions, "N8N_WEBHOOK_TOKEN", "")
    monkeypatch.setattr(response_actions.httpx, "AsyncClient", ProviderClient)

    with pytest.raises(HTTPException) as error:
        asyncio.run(
            response_actions.dispatch_n8n_action(
                {"request_id": "request-123"},
                "request-123",
            )
        )

    assert error.value.status_code == 502
    assert "HTTP 403" in error.value.detail


@pytest.mark.parametrize(
    ("url", "expected_error"),
    [
        ("http://example.org/hook", True),
        ("http://localhost:5001/hook", False),
        ("https://n8n.example.org/hook", False),
        ("https://user:pass@n8n.example.org/hook", True),
    ],
)
def test_n8n_webhook_url_scheme_validation(monkeypatch, url, expected_error):
    monkeypatch.setattr(response_actions, "N8N_WEBHOOK_URL", url)

    assert (response_actions.n8n_configuration_error() is not None) is expected_error


def test_provider_failures_have_clear_http_errors(monkeypatch):
    monkeypatch.setattr(threat_intel, "ABUSEIPDB_API_KEY", "")
    response = client.post(
        "/api/threat-intel/abuseipdb",
        json={"indicator": "8.8.8.8"},
    )

    assert response.status_code == 503
    assert "not configured" in response.json()["error"]
