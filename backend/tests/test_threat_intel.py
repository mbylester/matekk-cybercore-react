import asyncio
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.ingestion.normalization import normalize_event
from app.models.database_models import Base
from app.models.detection import Batch
from app.repositories import database
from app.api.routes import integrations
from app.main import app
from app.services import detection_engine, threat_intel, threat_intel_feeds
from app.services import threat_intel_matching

client = TestClient(app)


def test_indicator_canonicalization_accepts_documentation_ip_and_normalizes_domain_url_hash():
    assert threat_intel_matching.canonicalize_indicator("IPv4", "198.51.100.8") == (
        "ip",
        "198.51.100.8",
    )
    assert threat_intel_matching.canonicalize_indicator("domain", "ExAmPle.COM.") == (
        "domain",
        "example.com",
    )
    assert threat_intel_matching.canonicalize_indicator(
        "url", "HTTPS://Example.COM:443/path#fragment"
    ) == ("url", "https://example.com/path")
    digest = "A" * 64
    assert threat_intel_matching.canonicalize_indicator("sha256", digest) == (
        "hash",
        digest.casefold(),
    )


@pytest.mark.parametrize(
    ("indicator_type", "value"),
    [
        ("ip", "not-an-ip"),
        ("domain", "singlelabel"),
        ("url", "javascript:alert(1)"),
        ("hash", "not-a-hash"),
    ],
)
def test_indicator_canonicalization_rejects_invalid_values(indicator_type, value):
    with pytest.raises(HTTPException) as error:
        threat_intel_matching.canonicalize_indicator(indicator_type, value)
    assert error.value.status_code == 422


def test_extract_event_indicators_uses_structured_fields_and_urls_and_hashes():
    event = SimpleNamespace(
        src_ip="192.0.2.10",
        dst_ip=None,
        url=None,
        hash=None,
        fields={
            "DestinationHostname": "Example.COM",
            "Hashes": "SHA256=" + "a" * 64,
        },
        log="Request sent to https://bad.example/path and sha1 " + "b" * 40,
    )

    indicators = set(threat_intel_matching.extract_event_indicators(event))
    assert ("ip", "192.0.2.10") in indicators
    assert ("domain", "example.com") in indicators
    assert ("url", "https://bad.example/path") in indicators
    assert ("domain", "bad.example") in indicators
    assert ("hash", "a" * 64) in indicators
    assert ("hash", "b" * 40) in indicators


def test_matcher_caches_local_indicator_results(monkeypatch):
    threat_intel_matching.clear_match_cache()
    calls = []
    match = {
        "type": "ip",
        "value": "203.0.113.10",
        "source": "test-feed",
        "confidence": 80,
        "expiresAt": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
        "tags": [],
        "context": {},
    }

    def lookup(indicators, now):
        calls.append((indicators, now))
        return [match]

    monkeypatch.setattr(
        threat_intel_matching.database, "lookup_threat_intel_indicators", lookup
    )
    expected = [match]
    assert threat_intel_matching.match_indicators([("ip", "203.0.113.10")]) == expected
    assert threat_intel_matching.match_indicators([("ip", "203.0.113.10")]) == expected
    assert len(calls) == 1
    threat_intel_matching.clear_match_cache()


def test_indicator_store_persists_and_matches_exact_active_values(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine)
    monkeypatch.setattr(database, "SessionLocal", session_factory)
    now = datetime.now(timezone.utc)
    indicators = [
        {
            "indicator_type": "ip",
            "indicator_value": "192.0.2.77",
            "source": "test-feed",
            "confidence": 95,
            "first_seen": now,
            "last_seen": now,
            "expires_at": now + timedelta(hours=1),
            "tags": ["test"],
            "context": {},
        },
        {
            "indicator_type": "domain",
            "indicator_value": "expired.example",
            "source": "test-feed",
            "confidence": 20,
            "first_seen": now - timedelta(days=2),
            "last_seen": now - timedelta(days=2),
            "expires_at": now - timedelta(days=1),
            "tags": [],
            "context": None,
        },
    ]

    try:
        assert database.upsert_threat_intel_indicators(indicators) == 2
        matches = database.lookup_threat_intel_indicators(
            [("ip", "192.0.2.77"), ("domain", "expired.example")], now
        )
        assert len(matches) == 1
        assert matches[0]["value"] == "192.0.2.77"
        assert matches[0]["confidence"] == 95
        abuseipdb_indicator = {
            **indicators[0],
            "indicator_value": "198.51.100.77",
            "source": "AbuseIPDB",
        }
        database.upsert_threat_intel_indicators([abuseipdb_indicator])
        database.save_threat_intel_lookup(
            "198.51.100.77",
            0,
            now,
            now + timedelta(hours=24),
            {},
            {"sub": "analyst", "preferred_username": "analyst"},
        )
        database.save_threat_intel_lookup(
            "2606:4700:4700::1111",
            None,
            now,
            now + timedelta(hours=24),
            {"reputation": -3, "lastAnalysisStats": {"malicious": 2}},
            {"sub": "analyst", "preferred_username": "analyst"},
            source="VirusTotal",
            persist_indicator=False,
        )
        assert database.get_threat_intel_lookup(
            "2606:4700:4700::1111", "VirusTotal"
        )["confidence"] is None
        assert database.get_threat_intel_lookup(
            "198.51.100.77", "AbuseIPDB"
        )["confidence"] == 0
        assert database.lookup_threat_intel_indicators(
            [("ip", "198.51.100.77")], now
        ) == []
        assert database.lookup_threat_intel_indicators(
            [("ip", "2606:4700:4700::1111")], now
        ) == []
    finally:
        engine.dispose()


def test_feed_parsers_handle_urlhaus_feodo_and_malwarebazaar_samples():
    urlhaus = threat_intel_feeds._iter_urlhaus(
        '# URLhaus sample\n"id","dateadded","url"\n"1","2026-01-01 00:00:00","http://example.test/a"\n'
    )
    feodo = threat_intel_feeds._iter_feodo(
        '# Feodo Tracker sample\nfirst_seen_utc,dst_ip,dst_port,c2_status,last_online,malware\n'
        "2026-01-01,198.51.100.20,443,online,2026-01-02,Example\n"
    )
    malwarebazaar = threat_intel_feeds._iter_malwarebazaar(
        {"data": [{"sha256_hash": "c" * 64, "tags": ["test"]}]}
    )
    misp = threat_intel_feeds._iter_misp(
        {
            "response": {
                "Attribute": [
                    {"type": "ip-src|port", "value": "203.0.113.20|443"}
                ]
            }
        }
    )

    assert urlhaus[0]["value"] == "http://example.test/a"
    assert feodo[0]["value"] == "198.51.100.20"
    assert malwarebazaar[0]["value"] == "c" * 64
    assert threat_intel_matching.canonicalize_indicator(
        misp[0]["type"], misp[0]["value"]
    ) == ("ip", "203.0.113.20")
    assert threat_intel_feeds._iter_entries(
        {"format": "plain_text"},
        b"# indicators\n198.51.100.10\nexample.org\n" + b"d" * 64 + b"\n",
    ) == [
        {"type": "ip", "value": "198.51.100.10"},
        {"type": "domain", "value": "example.org"},
        {"type": "hash", "value": "d" * 64},
    ]


def test_feed_sync_is_explicit_and_persists_normalized_indicators(monkeypatch):
    monkeypatch.setenv(
        "THREAT_INTEL_FEEDS",
        json.dumps(
            [
                {
                    "id": "local-list",
                    "name": "Local test list",
                    "format": "normalized_json",
                    "url": "https://feeds.example.invalid/indicators.json",
                }
            ]
        ),
    )
    monkeypatch.setattr(
        threat_intel_feeds.database, "get_threat_intel_feed_state", lambda _feed: None
    )
    async def download(_feed):
        return json.dumps(
            {
                "indicators": [
                    {
                        "type": "domain",
                        "value": "Example.COM",
                        "confidence": 91,
                        "tags": ["malware"],
                    },
                    {"type": "ip", "value": "invalid"},
                ]
            }
        ).encode()

    saved = {}
    audit = {}

    def upsert(indicators):
        saved["indicators"] = indicators
        return len(indicators)

    def record_sync(feed_id, actor, attempted_at, **kwargs):
        audit.update(feed_id=feed_id, actor=actor, attempted_at=attempted_at, **kwargs)

    monkeypatch.setattr(threat_intel_feeds, "_download_feed", download)
    monkeypatch.setattr(threat_intel_feeds.database, "upsert_threat_intel_indicators", upsert)
    monkeypatch.setattr(
        threat_intel_feeds.database, "record_threat_intel_feed_sync", record_sync
    )
    monkeypatch.setattr(threat_intel_feeds, "clear_match_cache", lambda: None)

    result = asyncio.run(threat_intel_feeds.sync_feed("local-list", {"sub": "analyst"}))

    assert result["indicatorCount"] == 1
    assert result["rejectedCount"] == 1
    assert saved["indicators"][0]["indicator_value"] == "example.com"
    assert saved["indicators"][0]["source"] == "local-list"
    assert audit["feed_id"] == "local-list"


def test_feed_configuration_rejects_non_https_and_private_targets():
    with pytest.raises(ValueError, match="HTTPS"):
        threat_intel_feeds._validate_config(
            [{"id": "feed", "format": "normalized_json", "url": "http://example.com"}]
        )
    with pytest.raises(ValueError, match="non-public IP"):
        threat_intel_feeds._validate_config(
            [{"id": "feed", "format": "normalized_json", "url": "https://192.0.2.1"}]
        )


def test_feed_status_does_not_expose_urls_or_credentials(monkeypatch):
    private_token = "do-not-return-this-token"
    private_url = "https://feeds.example.invalid/private-list.json"
    monkeypatch.setenv("PRIVATE_TEST_FEED_TOKEN", private_token)
    monkeypatch.setenv(
        "THREAT_INTEL_FEEDS",
        json.dumps(
            [
                {
                    "id": "private-feed",
                    "format": "otx_json",
                    "url": private_url,
                    "token_env": "PRIVATE_TEST_FEED_TOKEN",
                }
            ]
        ),
    )
    monkeypatch.setattr(
        threat_intel_feeds.database, "list_threat_intel_feed_states", lambda: []
    )

    status = json.dumps(threat_intel_feeds.public_feed_status())

    assert private_token not in status
    assert private_url not in status
    assert '"configured": true' in status


def test_manual_indicator_api_canonicalizes_and_audits_locally(monkeypatch):
    saved = {}

    def upsert(indicators, actor=None):
        saved["indicators"] = indicators
        saved["actor"] = actor
        return len(indicators)

    monkeypatch.setattr(integrations.database, "upsert_threat_intel_indicators", upsert)
    monkeypatch.setattr(integrations, "clear_match_cache", lambda: None)
    response = client.post(
        "/api/threat-intel/indicators",
        json={
            "type": "ip",
            "value": "198.51.100.99",
            "confidence": 73,
            "tags": ["analyst-added"],
        },
    )

    assert response.status_code == 200
    assert response.json()["value"] == "198.51.100.99"
    assert saved["indicators"][0]["source"] == "analyst_manual"
    assert saved["indicators"][0]["confidence"] == 73
    assert saved["actor"]["sub"] == "test-analyst"


def test_detection_emits_synthetic_ti_alert_with_match_context(monkeypatch):
    match = {
        "type": "ip",
        "value": "198.51.100.42",
        "source": "test-feed",
        "confidence": 88,
        "expiresAt": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
        "tags": ["test"],
        "context": {},
    }
    saved = []
    monkeypatch.setattr(
        detection_engine, "match_event_indicators", lambda _event: [match]
    )
    monkeypatch.setattr(detection_engine, "is_alert_suppressed", lambda *args: False)
    monkeypatch.setattr(
        detection_engine.rule_repository,
        "enabled_rule_ids",
        lambda: frozenset(detection_engine._RULES_BY_ID),
    )
    monkeypatch.setattr(
    detection_engine.rule_repository, "tuning_for", lambda _id: {})
    monkeypatch.setattr(
        detection_engine.rule_repository, "is_allowlisted", lambda *_args: False
    )

    event = normalize_event(
        {
            "source": "log",
            "timestamp": 1_800_000_000,
            "log": "benign event",
            "src_ip": "198.51.100.42",
            "synthetic": True,
        }
    )
    batch = Batch(agent_id="ti-agent", hostname="ti-host", events=[event])
    count = detection_engine.analyze(
        batch,
        batch.events[0],
        alert_sink=lambda *args: saved.append(args),
    )

    assert count == 1
    assert saved[0][3:6] == (
        9301,
        10,
        "Threat-intelligence indicator matched",
    )
    assert saved[0][9] is True
    assert saved[0][11] == [match]
    assert saved[0][15] == "high"
    assert len(saved[0][15]) <= 16

    saved.clear()
    monkeypatch.setattr(
        detection_engine.rule_repository,
        "tuning_for",
        lambda _rule_id: {"min_confidence": 90},
    )
    assert detection_engine.analyze(
        batch,
        batch.events[0],
        alert_sink=lambda *args: saved.append(args),
    ) == 0
    assert saved == []


def test_detection_stays_quiet_without_a_local_indicator_match(monkeypatch):
    saved = []
    monkeypatch.setattr(
        detection_engine, "match_event_indicators", lambda _event: []
    )
    monkeypatch.setattr(
        detection_engine.rule_repository,
        "enabled_rule_ids",
        lambda: frozenset(detection_engine._RULES_BY_ID),
    )
    monkeypatch.setattr(
        detection_engine.rule_repository, "is_allowlisted", lambda *_args: False
    )
    event = normalize_event(
        {
            "source": "log",
            "timestamp": 1_800_000_000,
            "log": "routine benign event",
            "synthetic": True,
        }
    )
    batch = Batch(agent_id="ti-agent", hostname="ti-host", events=[event])

    assert detection_engine.analyze(
        batch,
        batch.events[0],
        alert_sink=lambda *args: saved.append(args),
    ) == 0
    assert saved == []


def test_existing_rule_alert_is_enriched_with_local_intel(monkeypatch):
    match = {
        "type": "domain",
        "value": "malicious.example",
        "source": "otx",
        "confidence": 72,
        "expiresAt": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
        "tags": ["test"],
        "context": {},
    }
    saved = []
    monkeypatch.setattr(
        detection_engine, "match_event_indicators", lambda _event: [match]
    )
    monkeypatch.setattr(detection_engine, "is_alert_suppressed", lambda *_args: False)
    event = normalize_event(
        {
            "source": "log",
            "timestamp": 1_800_000_000,
            "log": "Connection observed",
            "synthetic": False,
        }
    )
    batch = Batch(agent_id="ti-agent", hostname="ti-host", events=[event])

    assert detection_engine._emit_alert(
        batch,
        batch.events[0],
        1001,
        6,
        "Existing detection",
        None,
        "existing evidence",
        alert_sink=lambda *args: saved.append(args),
    ) == 1
    assert saved[0][11] == [match]
    assert "ThreatIntelMatches=domain:malicious.example" in saved[0][7]


def test_abuseipdb_external_lookups_are_audited_and_rate_limited(monkeypatch):
    requests = []
    provider_calls = []

    class ProviderResponse:
        status_code = 200

        @staticmethod
        def json():
            return {"data": {"abuseConfidenceScore": 0}}

    class ProviderClient:
        def __init__(self, **_kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            return False

        async def get(self, *_args, **_kwargs):
            provider_calls.append(True)
            return ProviderResponse()

    monkeypatch.setattr(threat_intel, "ABUSEIPDB_API_KEY", "test-key")
    monkeypatch.setattr(threat_intel.httpx, "AsyncClient", ProviderClient)
    monkeypatch.setattr(
        threat_intel.database, "get_threat_intel_lookup", lambda _indicator: None
    )
    monkeypatch.setattr(
        threat_intel.database,
        "record_threat_intel_external_request",
        lambda indicator, actor: requests.append((indicator, actor["sub"])),
    )
    monkeypatch.setattr(
        threat_intel.database,
        "save_threat_intel_lookup",
        lambda indicator, confidence, looked_up, expires, evidence, actor: {
            "indicator": indicator,
            "source": "AbuseIPDB",
            "confidence": confidence,
            "lookedUpAt": looked_up.isoformat(),
            "expiresAt": expires.isoformat(),
            "evidence": evidence,
            "actorUsername": actor["sub"],
        },
    )
    actor = {"sub": "phase5-rate-limit-analyst"}

    async def perform_lookups():
        for last_octet in range(1, 11):
            await threat_intel.lookup_abuseipdb(f"8.8.8.{last_octet}", actor)
        with pytest.raises(HTTPException) as error:
            await threat_intel.lookup_abuseipdb("1.1.1.1", actor)
        assert error.value.status_code == 429

    asyncio.run(perform_lookups())
    assert len(provider_calls) == 10
    assert len(requests) == 10
