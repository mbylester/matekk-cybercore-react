from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.routes import ui_foundation
from app.api.routes import router as api_router
from app.core import oidc
from app.main import app
from app.main import app
from app.models.database_models import Agent, Base, DetectionAlert, IngestedEvent, SavedSearchNotification
from app.repositories import database

client = TestClient(app)


def isolated_database(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    monkeypatch.setattr(database, "SessionLocal", sessionmaker(bind=engine))
    return engine


def test_collector_and_host_graph_routes_use_persisted_data(monkeypatch):
    engine = isolated_database(monkeypatch)
    now = datetime.now(timezone.utc)
    with database.SessionLocal() as session:
        session.add(Agent(agent_id="agent-1", hostname="test-host", last_seen=now))
        session.add(IngestedEvent(
            agent_id="agent-1",
            hostname="test-host",
            event_time=now - timedelta(minutes=5),
            source_type="process",
            event_id="1",
            synthetic=False,
            normalized_event={
                "fields": {
                    "Image": "powershell.exe",
                    "SourceIp": "192.0.2.10",
                    "DestinationPort": "443",
                }
            },
        ))
        session.add(DetectionAlert(
            agent_id="agent-1",
            hostname="test-host",
            rule_id=4201,
            level=13,
            status="new",
            description="Test alert",
            synthetic=False,
        ))
        session.commit()

    collector = client.get("/api/collector/status")
    assert collector.status_code == 200
    assert collector.json()["mode"] == "live"
    assert collector.json()["state"] == "online"
    assert collector.json()["activeAgents"] == 1

    rules = client.get("/api/detection/rules?environment=dev")
    assert rules.status_code == 200
    assert rules.json()
    assert {"rule_id", "title", "enabled", "environment"} <= rules.json()[0].keys()

    graphs = client.get("/api/hosts/test-host/graphs?range=1h")
    assert graphs.status_code == 200
    result = graphs.json()
    assert result["mode"] == "live"
    assert result["totalEvents"] == 1
    assert result["totalAlerts"] == 1
    assert len(result["series"]) == 12
    assert result["bySource"] == [{"source": "process", "count": 1}]
    assert result["bySeverity"][0] == {"severity": "critical", "count": 1}
    assert result["topProcesses"] == [{"value": "powershell.exe", "count": 1}]
    engine.dispose()


def test_detection_rule_state_accepts_analyst_bearer(monkeypatch):
    monkeypatch.setattr(
        api_router,
        "require_analyst",
        lambda _credentials: {"sub": "test-analyst"},
    )

    response = client.get(
        "/api/detection/rules/state",
        headers={"Authorization": "Bearer test-token"},
    )

    assert response.status_code == 200
    assert response.json()


def test_host_events_returns_database_results(monkeypatch):
    observed = {}

    def search_entity_events(entity_type, value, **kwargs):
        observed["entity_type"] = entity_type
        observed["value"] = value
        observed.update(kwargs)
        return {
            "total": 1,
            "pagination": {"limit": kwargs["limit"], "offset": kwargs["offset"], "next_offset": None},
            "items": [{"id": 9, "hostname": "test-host", "source_type": "process"}],
        }

    monkeypatch.setattr(ui_foundation.database, "search_entity_events", search_entity_events)
    response = client.get("/api/hosts/test-host/events?limit=50&source_type=process")

    assert response.status_code == 200
    assert response.json()["events"] == [
        {"id": 9, "hostname": "test-host", "source_type": "process"}
    ]
    assert observed["entity_type"] == "host"
    assert observed["value"] == "test-host"
    assert observed["source_types"] == ["process"]


def test_saved_search_endpoints_and_pdf_export(monkeypatch):
    engine = isolated_database(monkeypatch)
    saved = client.post(
        "/api/searches/saved",
        json={"name": "Process activity", "query": "powershell"},
    )
    assert saved.status_code == 201
    saved_search = saved.json()
    assert saved_search["mode"] == "live"
    assert any(
        item["id"] == saved_search["id"]
        for item in database.list_saved_searches("test-analyst")
    )
    assert database.list_saved_searches("another-user") == []

    listed = client.get("/api/searches/saved")
    assert listed.status_code == 200
    assert listed.json()["mode"] == "live"
    assert any(item["id"] == saved_search["id"] for item in listed.json()["items"])

    monkeypatch.setattr(
        ui_foundation.database,
        "search_records",
        lambda **_kwargs: {
            "total": 1,
            "limit": 50,
            "offset": 0,
            "next_offset": None,
            "results": [{"id": "event-1"}],
        },
    )
    run = client.post(f"/api/searches/saved/{saved_search['id']}/run")
    assert run.status_code == 200
    assert run.json()["results"] == [{"id": "event-1"}]
    assert client.post("/api/searches/saved/unknown/run").status_code == 404

    pdf = client.post(
        "/api/reports/export",
        json={"title": "Test report", "lines": [f"Line {index}" for index in range(85)]},
    )
    assert pdf.status_code == 200
    assert pdf.headers["content-type"] == "application/pdf"
    assert pdf.content.startswith(b"%PDF-1.4")
    assert b"/Count 3" in pdf.content
    engine.dispose()


def test_structured_search_filters_groups_and_field_suggestions(monkeypatch):
    engine = isolated_database(monkeypatch)
    now = datetime.now(timezone.utc)
    with database.SessionLocal() as session:
        from app.models.database_models import Agent

        session.add(Agent(agent_id="structured-agent", hostname="WIN-STRUCTURED"))
        session.add_all([
            IngestedEvent(
                agent_id="structured-agent",
                hostname="WIN-STRUCTURED",
                event_time=now - timedelta(minutes=2),
                source_type="sysmon",
                event_id="1",
                normalized_event={
                    "event_id": 1,
                    "log": "Process created",
                    "source_ip": "192.0.2.10",
                    "user": "analyst",
                    "action": "process_start",
                },
            ),
            IngestedEvent(
                agent_id="structured-agent",
                hostname="WIN-STRUCTURED",
                event_time=now - timedelta(minutes=1),
                source_type="windows",
                event_id="2",
                normalized_event={
                    "event_id": 2,
                    "log": "Logon succeeded",
                    "source_ip": "192.0.2.11",
                    "user": "operator",
                    "action": "logon",
                },
            ),
        ])
        session.commit()

    response = client.post("/api/search", json={
        "start_time": (now - timedelta(hours=1)).isoformat(),
        "end_time": (now + timedelta(minutes=1)).isoformat(),
        "filters": [
            {"field": "hostname", "operator": "contains", "value": "structured"},
            {"field": "source_type", "operator": "equals", "value": "sysmon"},
        ],
    })
    assert response.status_code == 200, response.text
    assert response.json()["total"] == 1
    assert response.json()["results"][0]["event_id"] == "1"
    assert response.json()["results"][0]["source_ip"] == "192.0.2.10"

    grouped = client.post("/api/search", json={
        "start_time": (now - timedelta(hours=1)).isoformat(),
        "end_time": (now + timedelta(minutes=1)).isoformat(),
        "groups": [{
            "logic": "or",
            "filters": [
                {"field": "user", "operator": "equals", "value": "analyst"},
                {"field": "action", "operator": "equals", "value": "logon"},
            ],
        }],
    })
    assert grouped.status_code == 200, grouped.text
    assert grouped.json()["total"] == 2

    fields = client.get("/api/search/fields")
    assert fields.status_code == 200
    assert any(field["name"] == "source_ip" for field in fields.json()["fields"])
    suggestions = client.get("/api/search/field-values?field=hostname&prefix=WIN")
    assert suggestions.status_code == 200
    assert suggestions.json()["values"] == ["WIN-STRUCTURED"]
    invalid = client.get("/api/search/field-values?field=user")
    assert invalid.status_code == 422
    engine.dispose()


def test_saved_search_update_delete_and_private_notifications(monkeypatch):
    engine = isolated_database(monkeypatch)
    created = client.post(
        "/api/searches/saved",
        json={
            "name": "Scheduled activity",
            "query": {"text": "process", "time_range": "1h"},
            "schedule": {"enabled": True, "interval_minutes": 5, "threshold": 2},
        },
    )
    assert created.status_code == 201, created.text
    saved = created.json()
    assert saved["schedule"]["enabled"] is True
    updated = client.patch(
        f"/api/searches/saved/{saved['id']}",
        json={"name": "Renamed activity", "schedule": {"enabled": False}},
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["name"] == "Renamed activity"
    assert updated.json()["schedule"]["enabled"] is False
    monkeypatch.setitem(
        app.dependency_overrides,
        oidc.require_analyst,
        lambda: {"sub": "another-user", "preferred_username": "another-user"},
    )
    assert client.patch(
        f"/api/searches/saved/{saved['id']}",
        json={"name": "Other user's update"},
    ).status_code == 404
    monkeypatch.setitem(
        app.dependency_overrides,
        oidc.require_analyst,
        lambda: {
            "sub": "test-analyst",
            "preferred_username": "test-analyst",
            "realm_access": {"roles": ["analyst"]},
        },
    )

    schedule = {
        "enabled": True,
        "interval_minutes": 5,
        "threshold": 2,
        "next_run_at": datetime.now(timezone.utc).isoformat(),
    }
    saved_state = database.save_saved_search(
        "test-analyst",
        "Notification search",
        {"text": "activity"},
        schedule,
        {"sub": "test-analyst", "preferred_username": "test-analyst"},
    )
    assert [
        item["id"] for item in database.list_saved_searches("test-analyst")
        if item["schedule"]["enabled"]
    ] == [saved_state["id"]]
    claim_time = datetime.now(timezone.utc) + timedelta(minutes=6)
    claimed = database.claim_due_saved_searches(now=claim_time)
    assert [item["id"] for item in claimed] == [saved_state["id"]]
    assert database.claim_due_saved_searches(now=claim_time) == []
    database.complete_scheduled_search(
        saved_state["id"],
        "test-analyst",
        result_count=3,
    )
    database.complete_scheduled_search(
        saved_state["id"],
        "test-analyst",
        result_count=4,
    )
    assert len(database.list_saved_search_notifications("test-analyst")) == 1
    failed_schedule = database.complete_scheduled_search(
        saved_state["id"],
        "test-analyst",
        result_count=None,
        error="query timeout",
    )
    assert failed_schedule["schedule"]["last_run_status"] == "failed"
    assert failed_schedule["schedule"]["failure_count"] == 1
    audit_actions = {
        item["action"]
        for item in database.get_audit_history("saved_search", saved_state["id"])
    }
    assert "saved_search_created" in audit_actions
    assert "saved_search_scheduled_run" in audit_actions
    own_notifications = client.get("/api/searches/notifications")
    assert own_notifications.status_code == 200
    notification = own_notifications.json()["items"][0]
    assert notification["search_name"] == "Notification search"
    assert client.post(
        f"/api/searches/notifications/{notification['id']}/read"
    ).json()["read"] is True
    assert database.list_saved_search_notifications("another-user") == []

    assert client.delete(f"/api/searches/saved/{saved['id']}").status_code == 204
    assert client.delete(f"/api/searches/saved/{saved['id']}").status_code == 404
    engine.dispose()


def test_saved_search_description_and_optional_any_match_alert(monkeypatch):
    engine = isolated_database(monkeypatch)
    response = client.post(
        "/api/searches/saved",
        json={
            "name": "PowerShell activity",
            "query": "powershell",
            "description": "Review process creation events.",
            "schedule": {"enabled": True, "interval_minutes": 15, "threshold": 1},
        },
    )
    assert response.status_code == 201, response.text
    assert response.json()["description"] == "Review process creation events."
    assert response.json()["schedule"]["threshold"] == 1
    assert client.patch(
        f"/api/searches/saved/{response.json()['id']}",
        json={"description": None},
    ).json()["description"] is None
    invalid_interval = client.post(
        "/api/searches/saved",
        json={
            "name": "Invalid interval",
            "query": "powershell",
            "schedule": {"enabled": True, "interval_minutes": 10, "threshold": 1},
        },
    )
    assert invalid_interval.status_code == 422
    assert "one of 5, 15, 30, 60, 240, or 1440" in invalid_interval.text
    engine.dispose()


def test_saved_search_and_schedule_caps_return_422(monkeypatch):
    engine = isolated_database(monkeypatch)
    monkeypatch.setattr(database, "_MAX_SAVED_SEARCHES_PER_USER", 1)
    first = client.post(
        "/api/searches/saved",
        json={"name": "Manual", "query": "activity"},
    )
    assert first.status_code == 201
    capped_search = client.post(
        "/api/searches/saved",
        json={"name": "Over cap", "query": "activity"},
    )
    assert capped_search.status_code == 422
    assert "at most 1 searches" in capped_search.text

    monkeypatch.setattr(database, "_MAX_SAVED_SEARCHES_PER_USER", 10)
    monkeypatch.setattr(database, "_MAX_SCHEDULED_SEARCHES_PER_USER", 1)
    second = client.post(
        "/api/searches/saved",
        json={"name": "Second manual", "query": "activity"},
    )
    assert second.status_code == 201
    assert client.patch(
        f"/api/searches/saved/{first.json()['id']}",
        json={"schedule": {"enabled": True, "interval_minutes": 5, "threshold": 1}},
    ).status_code == 200
    over_schedule_cap = client.patch(
        f"/api/searches/saved/{second.json()['id']}",
        json={"schedule": {"enabled": True, "interval_minutes": 5, "threshold": 1}},
    )
    assert over_schedule_cap.status_code == 422
    assert "at most 1 searches" in over_schedule_cap.text
    engine.dispose()


def test_saved_search_schedule_pause_reason_is_exposed(monkeypatch):
    engine = isolated_database(monkeypatch)
    saved = client.post(
        "/api/searches/saved",
        json={
            "name": "Scheduled",
            "query": "activity",
            "schedule": {"enabled": True, "interval_minutes": 15, "threshold": 1},
        },
    )
    assert saved.status_code == 201
    monkeypatch.setattr(ui_foundation, "get_keycloak_assignment_directory", lambda: None)
    missing_directory = client.get("/api/searches/saved").json()["items"][0]
    assert missing_directory["schedule"]["pause_reason"] == "user_directory_not_configured"

    monkeypatch.setattr(
        ui_foundation,
        "get_keycloak_assignment_directory",
        lambda: {"users": [{"sub": "test-analyst", "enabled": False}]},
    )
    disabled_owner = client.get("/api/searches/saved").json()["items"][0]
    assert disabled_owner["schedule"]["pause_reason"] == "owner_disabled"
    engine.dispose()


def test_mark_all_search_notifications_read_is_owner_scoped(monkeypatch):
    engine = isolated_database(monkeypatch)
    with database.SessionLocal() as session:
        session.add_all([
            SavedSearchNotification(
                id="notice-one",
                owner_sub="test-analyst",
                saved_search_id="search-one",
                search_name="One",
                result_count=1,
                threshold=1,
            ),
            SavedSearchNotification(
                id="notice-two",
                owner_sub="test-analyst",
                saved_search_id="search-two",
                search_name="Two",
                result_count=2,
                threshold=1,
            ),
            SavedSearchNotification(
                id="notice-other",
                owner_sub="another-analyst",
                saved_search_id="search-other",
                search_name="Other",
                result_count=1,
                threshold=1,
            ),
        ])
        session.commit()
    response = client.post("/api/searches/notifications/read-all")
    assert response.status_code == 200
    assert response.json()["updated"] == 2
    assert all(
        item["read_at"] is not None
        for item in database.list_saved_search_notifications("test-analyst")
    )
    assert database.list_saved_search_notifications("another-analyst")[0]["read_at"] is None
    engine.dispose()


@pytest.mark.parametrize(
    ("report_type", "expected_text"),
    [
        ("alerts", "Alert report row"),
        ("cases", "Case report row"),
        ("audit", "Audit report row"),
        ("detection_rules", "Rule report row"),
    ],
)
def test_pdf_export_builds_each_report_type_from_records(
    monkeypatch, report_type, expected_text
):
    monkeypatch.setattr(
        ui_foundation.database,
        "get_alerts",
        lambda **_kwargs: [{"id": "A-1", "title": expected_text, "status": "open"}],
    )
    monkeypatch.setattr(
        ui_foundation.database,
        "get_cases",
        lambda: [{"id": "C-1", "title": expected_text, "status": "open"}],
    )
    monkeypatch.setattr(
        ui_foundation.database,
        "get_audit_history",
        lambda **_kwargs: [{"id": 1, "action": expected_text}],
    )
    monkeypatch.setattr(
        ui_foundation,
        "list_detection_rule_state",
        lambda _environment: [{"rule_id": 1, "title": expected_text}],
    )

    response = client.post(
        "/api/reports/export",
        json={"report_type": report_type, "filters": {"limit": 10}},
    )

    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert response.headers["x-report-type"] == report_type
    assert b"%PDF-1.4" in response.content
    assert expected_text.encode() in response.content
    assert b"Generated by: test-analyst" in response.content


def test_pdf_export_rejects_unknown_report_type():
    response = client.post("/api/reports/export", json={"report_type": "unknown"})

    assert response.status_code == 422
    assert "report_type must be one of" in response.text


def test_admin_user_roles_are_returned_and_updates_are_audited(monkeypatch):
    engine = isolated_database(monkeypatch)
    admin = {"sub": "test-admin", "preferred_username": "test-admin"}
    monkeypatch.setitem(app.dependency_overrides, oidc.require_analyst, lambda: admin)
    monkeypatch.setitem(app.dependency_overrides, oidc.require_admin, lambda: admin)
    monkeypatch.setattr(
        ui_foundation,
        "get_keycloak_assignment_directory",
        lambda: {
            "users": [{
                "sub": "keycloak-user-1",
                "username": "analyst-one",
                "display_name": "Analyst One",
                "enabled": True,
                "roles": ["analyst"],
            }],
            "roles": ["viewer", "analyst", "admin"],
            "teams": [],
        },
    )
    users = client.get("/api/admin/users")
    assert users.status_code == 200
    assert users.json()["users"][0]["roles"] == ["analyst"]
    assert users.json()["roles"] == ["viewer", "analyst", "admin"]

    monkeypatch.setattr(
        ui_foundation,
        "update_keycloak_user_roles",
        lambda user_id, roles: {
            "id": user_id,
            "username": "analyst-one",
            "enabled": True,
            "roles": roles,
            "previousRoles": ["analyst"],
        },
    )
    updated = client.patch(
        "/api/admin/users/keycloak-user-1",
        json={"roles": ["viewer"]},
    )
    assert updated.status_code == 200
    assert updated.json()["mode"] == "live"
    assert updated.json()["roles"] == ["viewer"]

    audit = database.get_audit_history("identity_user", "keycloak-user-1")
    assert audit[0]["action"] == "realm_roles_updated"
    assert audit[0]["details"]["previousRoles"] == ["analyst"]
    assert audit[0]["details"]["roles"] == ["viewer"]
    engine.dispose()


def test_admin_user_role_write_rejects_analyst():
    response = client.patch(
        "/api/admin/users/keycloak-user-1",
        json={"roles": ["viewer"]},
    )

    assert response.status_code == 403


def test_admin_users_returns_directory_configuration_code(monkeypatch):
    admin = {"sub": "test-admin", "preferred_username": "test-admin"}
    monkeypatch.setitem(app.dependency_overrides, oidc.require_admin, lambda: admin)
    monkeypatch.setattr(ui_foundation, "get_keycloak_assignment_directory", lambda: None)

    response = client.get("/api/admin/users")

    assert response.status_code == 503
    assert response.json()["code"] == "directory_not_configured"
    assert "Keycloak" in response.json()["detail"]


def test_admin_user_updates_reject_self_change_and_extra_fields(monkeypatch):
    admin = {"sub": "local-demo-user", "preferred_username": "test-admin"}
    monkeypatch.setitem(app.dependency_overrides, oidc.require_analyst, lambda: admin)
    monkeypatch.setitem(app.dependency_overrides, oidc.require_admin, lambda: admin)
    called = False

    def update_user(*_args):
        nonlocal called
        called = True
        return {}

    monkeypatch.setattr(ui_foundation, "update_keycloak_user_roles", update_user)
    self_update = client.patch(
        "/api/admin/users/local-demo-user",
        json={"roles": ["analyst"]},
    )
    assert self_update.status_code == 409
    assert not called

    invalid = client.patch(
        "/api/admin/users/keycloak-user-1",
        json={"roles": ["analyst"], "enabled": False},
    )
    assert invalid.status_code == 422
    assert not called
