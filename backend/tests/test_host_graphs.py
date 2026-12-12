from datetime import datetime, timedelta, timezone

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.routes import ui_foundation
from app.main import app
from app.models.database_models import Agent, Base, DetectionAlert, IngestedEvent
from app.repositories import database

client = TestClient(app)


@pytest.fixture
def isolated_host_database(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    monkeypatch.setattr(database, "SessionLocal", sessionmaker(bind=engine))
    with ui_foundation._host_graph_cache_lock:
        ui_foundation._host_graph_cache.clear()
    yield engine
    engine.dispose()


def _insert_event(session, hostname, event_time, source_type, fields, *, ocsf=None):
    session.add(IngestedEvent(
        agent_id="host-agent",
        hostname=hostname,
        event_time=event_time,
        source_type=source_type,
        event_id=f"{source_type}-{event_time.timestamp()}",
        synthetic=False,
        normalized_event={"fields": fields},
        ocsf_event=ocsf,
    ))


def test_host_list_aggregation_indexes_are_created(isolated_host_database):
    with isolated_host_database.connect() as connection:
        ingested_event_indexes = set(connection.execute(
            text("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'ingested_events'")
        ).scalars())
        alert_indexes = set(connection.execute(
            text("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'alerts'")
        ).scalars())

    assert "ix_ingested_events_host_stats" in ingested_event_indexes
    assert "ix_alerts_host_stats" in alert_indexes


def test_host_graphs_are_sql_aggregated_and_keep_only_process_names(isolated_host_database, monkeypatch):
    monkeypatch.setattr(ui_foundation, "HOST_PORT_SCAN_THRESHOLD", 2)
    now = datetime.now(timezone.utc)
    with database.SessionLocal() as session:
        session.add(Agent(agent_id="host-agent", hostname="WEB-01.example.test", last_seen=now))
        _insert_event(
            session,
            "WEB-01.example.test",
            now - timedelta(minutes=3),
            "process",
            {
                "Image": r"C:\Users\alice\Tools\powershell.exe",
                "SourceIp": "192.0.2.10",
                "DestinationPort": "443",
                "Severity": "high",
                "CommandLine": "powershell.exe -Token sensitive-value",
            },
        )
        _insert_event(
            session,
            "web-01.example.test",
            now - timedelta(minutes=2),
            "process",
            {
                "Image": "powershell.exe",
                "SourceIp": "192.0.2.10",
                "DestinationPort": "445",
                "Severity": "critical",
                "CommandLine": "not returned",
            },
        )
        _insert_event(
            session,
            "web-01.example.test",
            now - timedelta(minutes=1),
            "network",
            {"SourceIp": "198.51.100.10", "DestinationPort": "53"},
            ocsf={"process": {"name": "curl"}, "src_endpoint": {"ip": "198.51.100.10"}},
        )
        session.add(DetectionAlert(
            agent_id="host-agent",
            hostname="web-01.example.test",
            rule_id=9001,
            level=13,
            status="new",
            description="Alert password=not-for-ui",
            synthetic=False,
        ))
        session.commit()

    response = client.get("/api/hosts/WEB-01/graphs?range=1h&top_n=10")

    assert response.status_code == 200
    data = response.json()
    assert data["totalEvents"] == 3
    assert data["totalAlerts"] == 1
    assert data["hostKnown"] is True
    assert data["bySource"] == [
        {"source": "network", "count": 1},
        {"source": "process", "count": 2},
    ]
    assert data["bySeverity"][0] == {"severity": "critical", "count": 1}
    assert {"value": "powershell.exe", "count": 2} in data["topProcesses"]
    assert {"value": "curl", "count": 1} in data["topProcesses"]
    assert {"value": "443", "count": 1} in data["topDestinationPorts"]
    assert data["portScanThreshold"] == 2
    assert {"sourceIp": "192.0.2.10", "distinctPorts": 2} in data["portScanHints"]
    assert data["alertTimeline"][0]["title"] == "Alert password=[REDACTED]"
    assert data["alertTimeline"][0]["titleRedacted"] is True
    assert data["series"][-1]["eventSeverities"]["critical"] == 1
    assert data["series"][-1]["eventSeverities"]["high"] == 1
    assert "not-for-ui" not in response.text
    assert all(len(item["time"]) > 0 for item in data["series"])
    assert "sensitive-value" not in response.text
    assert "CommandLine" not in response.text


def test_host_graph_cache_is_bounded_by_identity_range_and_top_n(monkeypatch):
    key = ui_foundation._host_graph_cache_key(
        {"sub": "analyst-a", "roles": ["analyst"]},
        "web-01.example.test",
        "24h",
        10,
    )
    assert key == ui_foundation._host_graph_cache_key(
        {"sub": "analyst-a", "roles": ["analyst"]},
        "web-01.example.test",
        "24h",
        10,
    )
    assert key != ui_foundation._host_graph_cache_key(
        {"sub": "analyst-b", "roles": ["analyst"]},
        "web-01.example.test",
        "24h",
        10,
    )
    assert key != ui_foundation._host_graph_cache_key(
        {"sub": "analyst-a", "roles": ["analyst"]},
        "web-01.example.test",
        "7d",
        10,
    )
    assert key != ui_foundation._host_graph_cache_key(
        {"sub": "analyst-a", "roles": ["analyst"]},
        "web-01.example.test",
        "24h",
        5,
    )


def test_host_graph_route_reuses_short_lived_cached_aggregates(
    isolated_host_database,
    monkeypatch,
):
    calls = []

    def graph_data(hostname, start_time, end_time, **kwargs):
        calls.append((hostname, kwargs["bucket_count"], kwargs["top_n"]))
        return {
            "hostKnown": True,
            "hasTelemetry": False,
            "totalEvents": 0,
            "totalAlerts": 0,
            "series": [],
            "bySource": [],
            "bySeverity": [],
            "topProcesses": [],
            "topSourceIps": [],
            "topDestinationPorts": [],
            "portScanHints": [],
            "alertTimeline": [],
        }

    monkeypatch.setattr(database, "get_host_graphs", graph_data)
    first = client.get("/api/hosts/cache-host/graphs?range=24h")
    second = client.get("/api/hosts/cache-host/graphs?range=24h")
    other_range = client.get("/api/hosts/cache-host/graphs?range=7d")

    assert first.status_code == second.status_code == other_range.status_code == 200
    assert len(calls) == 2
    assert calls[0][1] == 24
    assert calls[1][1] == 28


def test_host_graphs_validate_query_and_report_unknown_hosts(isolated_host_database):
    assert client.get("/api/hosts/unknown-host/graphs").status_code == 404
    assert client.get("/api/hosts/bad%20host/graphs").status_code == 422
    assert client.get("/api/hosts/web-01/graphs?range=2h").status_code == 422
    assert client.get("/api/hosts/web-01/graphs?top_n=26").status_code == 422
    assert client.get("/api/hosts?limit=101").status_code == 422


def test_host_graphs_translate_postgres_statement_timeout_to_504(
    isolated_host_database,
    monkeypatch,
):
    def timeout(*_args, **_kwargs):
        raise OperationalError("SELECT", {}, Exception("statement timeout"))

    monkeypatch.setattr(database, "get_host_graphs", timeout)
    response = client.get("/api/hosts/web-01/graphs?range=30d")
    assert response.status_code == 504


def test_host_inventory_merges_hostname_aliases_and_paginates(isolated_host_database):
    now = datetime.now(timezone.utc)
    with database.SessionLocal() as session:
        session.add_all([
            Agent(agent_id="web-short", hostname="web-01", last_seen=now),
            Agent(agent_id="web-fqdn", hostname="WEB-01.example.test", last_seen=now - timedelta(minutes=1)),
            Agent(agent_id="db-agent", hostname="db-01.example.test", last_seen=now - timedelta(minutes=5)),
        ])
        _insert_event(
            session,
            "web-01.example.test",
            now - timedelta(minutes=2),
            "process",
            {"Image": "whoami.exe"},
        )
        _insert_event(
            session,
            "db-01.example.test",
            now - timedelta(minutes=4),
            "process",
            {"Image": "services.exe"},
        )
        session.add(DetectionAlert(
            agent_id="web-short",
            hostname="web-01",
            rule_id=9002,
            level=13,
            status="new",
            description="Recent alert",
            synthetic=False,
        ))
        _insert_event(
            session,
            "inventory-collector",
            now - timedelta(seconds=1),
            "network_inventory",
            {
                "neighbors": [
                    {"hostname": "web-01", "ip": "192.0.2.20"},
                    {"hostname": "printer-01", "ip": "192.0.2.21"},
                    {"ip": "192.0.2.22"},
                ]
            },
        )
        session.commit()

    response = client.get("/api/hosts?limit=10&sort=hostname&order=asc")
    assert response.status_code == 200
    result = response.json()
    assert result["total"] == 4
    assert len(result["items"]) == 4
    web = next(item for item in result["items"] if item["hostname"].casefold() == "web-01.example.test")
    assert web["agentIds"] == ["web-fqdn", "web-short"]
    assert web["ipAddresses"] == ["192.0.2.20"]
    assert web["eventCount24h"] == 1
    assert web["highestAlertSeverity"] == "critical"
    assert web["hasAlerts"] is True

    filtered = client.get("/api/hosts?has_alerts=true&sort=hostname")
    assert filtered.status_code == 200
    assert [item["hostname"].casefold() for item in filtered.json()["items"]] == [
        "web-01.example.test"
    ]

    second_page = client.get("/api/hosts?limit=2&offset=2&sort=hostname&order=asc")
    assert second_page.status_code == 200
    assert second_page.json()["offset"] == 2
    assert len(second_page.json()["items"]) == 2


@pytest.mark.parametrize("status_code", [401, 403])
def test_host_graph_routes_enforce_analyst_auth(
    isolated_host_database,
    monkeypatch,
    status_code,
):
    def deny():
        raise HTTPException(status_code=status_code, detail="Denied")

    monkeypatch.setitem(app.dependency_overrides, ui_foundation.require_analyst, deny)
    try:
        graphs = client.get("/api/hosts/test-host/graphs")
        hosts = client.get("/api/hosts")
        assert graphs.status_code == status_code
        assert hosts.status_code == status_code
    finally:
        app.dependency_overrides.pop(ui_foundation.require_analyst, None)
