import asyncio
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.api.routes import integrations as integrations_route
from app.main import app
from app.services import response_actions, threat_intel

client = TestClient(app)


@pytest.mark.parametrize(
    "indicator",
    [
        "10.1.2.3",
        "198.51.100.10",
        "203.0.113.10",
        "192.0.2.10",
        "240.0.0.1",
        "127.0.0.1",
        "::1",
        "2001:db8::1",
    ],
)
def test_non_public_ip_lookup_is_rejected_without_provider_call(monkeypatch, indicator):
    calls = []

    class UnexpectedClient:
        def __init__(self, *args, **kwargs):
            calls.append((args, kwargs))

    monkeypatch.setattr(threat_intel, "ABUSEIPDB_API_KEY", "test-key")
    monkeypatch.setattr(threat_intel.httpx, "AsyncClient", UnexpectedClient)

    response = client.post(
        "/api/threat-intel/abuseipdb",
        json={"indicator": indicator},
    )

    assert response.status_code == 422
    assert calls == []


def test_integration_status_only_reports_configuration(monkeypatch):
    monkeypatch.setattr(integrations_route, "ABUSEIPDB_API_KEY", "test-key")
    monkeypatch.setattr(integrations_route, "VIRUSTOTAL_API_KEY", "vt-test-key")
    monkeypatch.setattr(
        integrations_route,
        "shuffle_configuration_error",
        lambda: "SHUFFLE_WEBHOOK_URL is not configured",
    )

    response = client.get("/api/integrations/status")

    assert response.status_code == 200
    assert response.json() == {
        "threatIntel": {
            "provider": "AbuseIPDB",
            "configured": True,
            "providers": {
                "abuseipdb": {"configured": True},
                "virustotal": {"configured": True},
            },
        },
        "response": {
            "provider": "shuffle",
            "configured": False,
            "configurationError": "SHUFFLE_WEBHOOK_URL is not configured",
        },
    }


def test_virustotal_lookup_accepts_public_ipv6_and_persists_provider_evidence(monkeypatch):
    ip_address = "2606:4700:4700::1111"

    class ProviderResponse:
        status_code = 200

        @staticmethod
        def json():
            return {
                "data": {
                    "attributes": {
                        "reputation": -3,
                        "last_analysis_stats": {
                            "malicious": 2,
                            "suspicious": 1,
                            "harmless": 20,
                            "undetected": 7,
                        },
                        "country": "US",
                        "asn": 13335,
                        "as_owner": "Example Network",
                        "network": "2606:4700::/32",
                        "regional_internet_registry": "ARIN",
                        "privateProviderField": "must not be persisted",
                    }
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
            assert url == f"{threat_intel.VIRUSTOTAL_IP_URL}/{ip_address}"
            assert kwargs["headers"]["x-apikey"] == "vt-test-key"
            assert kwargs["headers"]["Accept"] == "application/json"
            return ProviderResponse()

    saved = {}
    monkeypatch.setattr(threat_intel, "VIRUSTOTAL_API_KEY", "vt-test-key")
    monkeypatch.setattr(threat_intel.httpx, "AsyncClient", ProviderClient)
    monkeypatch.setattr(
        threat_intel.database,
        "get_threat_intel_lookup",
        lambda _indicator, _source: None,
    )
    monkeypatch.setattr(
        threat_intel.database,
        "record_threat_intel_external_request",
        lambda *_args, **_kwargs: None,
    )

    def save_lookup(indicator, confidence, looked_up_at, expires_at, evidence, actor, **kwargs):
        saved.update(
            indicator=indicator,
            confidence=confidence,
            looked_up_at=looked_up_at,
            expires_at=expires_at,
            evidence=evidence,
            actor=actor,
            **kwargs,
        )
        return {
            "indicator": indicator,
            "source": kwargs["source"],
            "confidence": confidence,
            "lookedUpAt": looked_up_at.isoformat(),
            "expiresAt": expires_at.isoformat(),
            "evidence": evidence,
            "actorUsername": actor["preferred_username"],
        }

    monkeypatch.setattr(threat_intel.database, "save_threat_intel_lookup", save_lookup)

    response = client.post(
        "/api/threat-intel/virustotal",
        json={"indicator": ip_address},
    )

    assert response.status_code == 200
    result = response.json()
    assert result["source"] == "VirusTotal"
    assert result["confidence"] is None
    assert result["cached"] is False
    assert result["evidence"] == {
        "reputation": -3,
        "lastAnalysisStats": {
            "malicious": 2,
            "suspicious": 1,
            "harmless": 20,
            "undetected": 7,
        },
        "country": "US",
        "asn": 13335,
        "asOwner": "Example Network",
        "network": "2606:4700::/32",
        "regionalInternetRegistry": "ARIN",
    }
    assert saved["source"] == "VirusTotal"
    assert saved["persist_indicator"] is False
    assert saved["actor"]["sub"] == "test-analyst"
    assert saved["expires_at"] - saved["looked_up_at"] == timedelta(hours=24)


@pytest.mark.parametrize("indicator", ["::1", "2001:db8::1", "192.168.1.1"])
def test_non_public_virustotal_lookup_is_rejected_without_provider_call(monkeypatch, indicator):
    calls = []

    class UnexpectedClient:
        def __init__(self, *args, **kwargs):
            calls.append((args, kwargs))

    monkeypatch.setattr(threat_intel, "VIRUSTOTAL_API_KEY", "vt-test-key")
    monkeypatch.setattr(threat_intel.httpx, "AsyncClient", UnexpectedClient)

    response = client.post(
        "/api/threat-intel/virustotal",
        json={"indicator": indicator},
    )

    assert response.status_code == 422
    assert calls == []


def test_virustotal_lookup_reports_missing_server_credential(monkeypatch):
    monkeypatch.setattr(threat_intel, "VIRUSTOTAL_API_KEY", "")

    response = client.post(
        "/api/threat-intel/virustotal",
        json={"indicator": "8.8.8.8"},
    )

    assert response.status_code == 503
    assert "not configured" in response.json()["error"]["message"]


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
    monkeypatch.setattr(
        threat_intel.database, "record_threat_intel_external_request", lambda *_args: None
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
    monkeypatch.setattr(
        threat_intel.database, "record_threat_intel_external_request", lambda *_args: None
    )

    response = client.post(
        "/api/threat-intel/abuseipdb",
        json={"indicator": "8.8.8.8"},
    )

    assert response.status_code == 503
    assert "rate limit" in response.json()["error"]["message"]


def test_response_action_requires_confirmation_and_known_target(monkeypatch):
    requested = []
    def request_action(*args, **kwargs):
        requested.append((args, kwargs))
        raise HTTPException(status_code=422, detail="The IP must appear in an existing detection alert")
    monkeypatch.setattr(integrations_route.safety, "request_response_action", request_action)

    missing_confirmation = client.post(
        "/api/response-actions",
        json={
            "action": "block_ip",
            "target": "8.8.8.8",
            "reason": "Contain observed threat",
        },
    )
    assert missing_confirmation.status_code == 422
    assert requested == []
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
    assert len(requested) == 1


def test_response_action_records_accepted_and_failed_attempts(monkeypatch):
    captured = []
    def accepted(actor, action, target, reason, confirmation, **kwargs):
        captured.append((actor, action, target, reason, confirmation, kwargs))
        return {"request_id": "request-1", "action": action, "target": target,
                "status": "accepted", "approval_status": "pending", "dry_run": False,
                "duplicate": False}
    monkeypatch.setattr(integrations_route.safety, "request_response_action", accepted)
    body = {
        "action": "block_ip",
        "target": "8.8.8.8",
        "reason": "Contain observed threat",
        "confirmation": "EXECUTE",
    }
    response = client.post("/api/response-actions", json=body,
                           headers={"Idempotency-Key": "request-1"})

    assert response.status_code == 200
    assert response.json()["approval_status"] == "pending"
    assert captured[0][0]["sub"] == "test-analyst"
    assert captured[0][1:5] == ("block_ip", "8.8.8.8", "Contain observed threat", "EXECUTE")
    assert captured[0][5]["request_id"] == "request-1"

    def failed(*_args, **_kwargs):
        raise HTTPException(status_code=502, detail="safety service unavailable")
    monkeypatch.setattr(integrations_route.safety, "request_response_action", failed)
    failure = client.post("/api/response-actions", json=body)

    assert failure.status_code == 502


def test_shuffle_dispatch_uses_configured_webhook_and_actor_token(monkeypatch):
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
            assert url == "https://shuffle.example.org/webhook/workflow-hook"
            assert json["request_id"] == "request-123"
            assert headers["Idempotency-Key"] == "request-123"
            assert headers["Authorization"] == "Bearer test-token"
            return ProviderResponse()

    monkeypatch.setattr(
        response_actions,
        "SHUFFLE_WEBHOOK_URL",
        "https://shuffle.example.org/webhook/workflow-hook",
    )
    monkeypatch.setattr(response_actions, "SHUFFLE_WEBHOOK_TOKEN", "test-token")
    monkeypatch.setattr(response_actions.httpx, "AsyncClient", ProviderClient)

    status = asyncio.run(
        response_actions.dispatch_shuffle_action(
            {"request_id": "request-123", "action": "block_ip"},
            "request-123",
        )
    )

    assert status == 202


def test_shuffle_dispatch_rejects_non_success_response(monkeypatch):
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
        "SHUFFLE_WEBHOOK_URL",
        "https://shuffle.example.org/webhook/workflow-hook",
    )
    monkeypatch.setattr(response_actions, "SHUFFLE_WEBHOOK_TOKEN", "")
    monkeypatch.setattr(response_actions.httpx, "AsyncClient", ProviderClient)

    with pytest.raises(HTTPException) as error:
        asyncio.run(
            response_actions.dispatch_shuffle_action(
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
        ("https://shuffle.example.org/hook", False),
        ("https://user:pass@shuffle.example.org/hook", True),
    ],
)
def test_shuffle_webhook_url_scheme_validation(monkeypatch, url, expected_error):
    monkeypatch.setattr(response_actions, "SHUFFLE_WEBHOOK_URL", url)

    assert (response_actions.shuffle_configuration_error() is not None) is expected_error


def test_provider_failures_have_clear_http_errors(monkeypatch):
    monkeypatch.setattr(threat_intel, "ABUSEIPDB_API_KEY", "")
    response = client.post(
        "/api/threat-intel/abuseipdb",
        json={"indicator": "8.8.8.8"},
    )

    assert response.status_code == 503
    assert "not configured" in response.json()["error"]["message"]
