import asyncio

import httpx
import pytest
from cryptography.fernet import Fernet

from app.connectors.abuseipdb import AbuseIPDBConnector
from app.connectors import abuseipdb
from app.connectors import cloudflare_firewall
from app.connectors.cloudflare_firewall import CloudflareFirewallConnector
from app.services import connectors


def test_invalid_encryption_key_explains_required_format(monkeypatch):
    monkeypatch.setattr(connectors, "SOAR_ENCRYPTION_KEY", "not-a-fernet-key")
    with pytest.raises(Exception, match="URL-safe base64 Fernet key"):
        connectors._fernet()


def test_connector_credential_encryption_is_write_only(monkeypatch):
    key = Fernet.generate_key().decode("ascii")
    monkeypatch.setattr(connectors, "SOAR_ENCRYPTION_KEY", key)
    captured = {}
    monkeypatch.setattr(connectors.database, "get_soar_connector", lambda _name: None)

    def save(name, connector_type, config, enabled, ciphertext, key_version, actor):
        captured.update(name=name, connector_type=connector_type, config=config,
                        enabled=enabled, ciphertext=ciphertext, key_version=key_version)
        return {"name": name, "connector_type": connector_type, "enabled": enabled,
                "config": config, "credentials_configured": True}

    monkeypatch.setattr(connectors.database, "upsert_soar_connector", save)
    result = connectors.save_config("team-slack", "slack", {"channel": "sec-ops"}, False,
                                    {"bot_token": "xoxb-test-secret"}, {"sub": "admin-1"})
    assert "xoxb-test-secret" not in str(result)
    assert "xoxb-test-secret" not in captured["ciphertext"]
    assert connectors._decrypt(captured["ciphertext"]) == {"bot_token": "xoxb-test-secret"}


def test_abuseipdb_refuses_private_and_documentation_ips_before_network():
    connector = AbuseIPDBConnector()
    for address in ("10.0.0.4", "127.0.0.1", "198.51.100.7"):
        with pytest.raises(ValueError, match="not sent"):
            asyncio.run(connector.execute("lookup_ip", {"ip": address}, {}, {"api_key": "not-real"}))


def test_abuseipdb_rate_limit_includes_retry_guidance(monkeypatch):
    class Response:
        status_code = 429
        headers = httpx.Headers({"Retry-After": "60"})

    class Client:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            return None

        async def get(self, *_args, **_kwargs):
            return Response()

    monkeypatch.setattr(abuseipdb.httpx, "AsyncClient", lambda **_kwargs: Client())
    with pytest.raises(ValueError, match="retry after 60"):
        asyncio.run(AbuseIPDBConnector().execute(
            "lookup_ip", {"ip": "8.8.8.8"}, {}, {"api_key": "not-real"}))


def test_cloudflare_firewall_refuses_non_public_targets_before_network():
    connector = CloudflareFirewallConnector()
    with pytest.raises(ValueError, match="cannot be sent"):
        asyncio.run(connector.execute("block_ip", {"ip": "192.0.2.8", "reason": "test response action"},
                                      {"account_id": "a1", "list_id": "b2"}, {"api_token": "not-real"}))


def test_connector_config_rejects_secret_like_unknown_fields():
    with pytest.raises(Exception):
        connectors.save_config("team-slack", "slack", {"channel": "sec-ops", "token": "oops"},
                               False, None, {"sub": "admin-1"})


def test_cloudflare_block_is_reported_as_accepted_until_provider_verifies(monkeypatch):
    class Response:
        status_code = 200

        @staticmethod
        def json():
            return {"success": True, "result": {"operation_id": "operation-test"}}

    class Client:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            return None

        async def post(self, *_args, **_kwargs):
            return Response()

    monkeypatch.setattr(cloudflare_firewall.httpx, "AsyncClient", lambda **_kwargs: Client())
    monkeypatch.setattr(CloudflareFirewallConnector, "_ip", staticmethod(lambda value: value))
    result = asyncio.run(CloudflareFirewallConnector().execute(
        "block_ip", {"ip": "192.0.2.12", "reason": "test suspicious traffic"},
        {"account_id": "account1", "list_id": "list1"}, {"api_token": "not-real"}))
    assert result["status"] == "accepted"
    assert result["operation_id"] == "operation-test"
