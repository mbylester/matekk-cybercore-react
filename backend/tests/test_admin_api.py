from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Barrier, BrokenBarrierError, Event, Lock

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import main as main_module
from app.api.routes import admin as admin_routes
from app.core import oidc
from app.main import app
from app.models.database_models import ApplicationState, AuditLog, Base, ReportSchedule
from app.repositories import database

client = TestClient(app)


@pytest.fixture
def isolated_database(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    monkeypatch.setattr(database, "SessionLocal", sessionmaker(bind=engine))
    yield engine
    engine.dispose()


def allow_admin(monkeypatch, actor=None):
    monkeypatch.setitem(
        app.dependency_overrides,
        admin_routes.require_admin_access,
        lambda: actor or {
            "sub": "admin-1",
            "preferred_username": "admin",
            "realm_access": {"roles": ["admin"]},
        },
    )


def audit_rows():
    with database.SessionLocal() as session:
        return session.scalars(
            select(AuditLog).where(AuditLog.entity_type == "admin")
        ).all()


def test_admin_user_search_filters_and_pagination_are_server_side(
    monkeypatch, isolated_database
):
    allow_admin(monkeypatch)
    monkeypatch.setattr(
        admin_routes,
        "get_keycloak_assignment_directory",
        lambda: {
            "users": [
                {
                    "sub": "u1",
                    "username": "alice",
                    "display_name": "Alice Analyst",
                    "email": "alice@example.test",
                    "last_login": None,
                    "enabled": True,
                    "roles": ["analyst", "viewer"],
                },
                {
                    "sub": "u2",
                    "username": "bob",
                    "display_name": "Bob Admin",
                    "email": "bob@example.test",
                    "last_login": None,
                    "enabled": True,
                    "roles": ["admin"],
                },
                {
                    "sub": "u3",
                    "username": "alice-disabled",
                    "display_name": "Alice Disabled",
                    "email": "disabled@example.test",
                    "last_login": None,
                    "enabled": False,
                    "roles": ["analyst"],
                },
            ],
        },
    )

    response = client.get(
        "/api/admin/users?search=ALICE&role=analyst&enabled=true&limit=1&offset=0"
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["total"] == 1
    assert payload["limit"] == 1
    assert payload["offset"] == 0
    assert [user["id"] for user in payload["users"]] == ["u1"]
    assert payload["users"][0]["roles"] == ["analyst"]
    assert payload["roles"] == ["analyst", "admin"]


def test_directory_not_configured_is_not_demo_data(monkeypatch, isolated_database):
    allow_admin(monkeypatch)
    monkeypatch.setattr(admin_routes, "get_keycloak_assignment_directory", lambda: None)

    response = client.get("/api/admin/users")

    assert response.status_code == 503
    assert response.json()["code"] == "directory_not_configured"


def test_directory_unreachable_is_reported_without_demo_fallback(
    monkeypatch, isolated_database
):
    allow_admin(monkeypatch)

    def unreachable():
        raise HTTPException(
            status_code=503,
            detail={
                "code": "directory_unreachable",
                "detail": "Directory request timed out.",
            },
        )

    monkeypatch.setattr(admin_routes, "get_keycloak_assignment_directory", unreachable)

    response = client.get("/api/admin/users")

    assert response.status_code == 503
    assert response.json()["error"]["code"] == "directory_unreachable"
    assert response.json()["error"]["detail"] == "Directory request timed out."


def test_admin_role_allowlist_and_self_guardrails_are_audited(
    monkeypatch, isolated_database
):
    allow_admin(monkeypatch)
    called = []
    monkeypatch.setattr(
        admin_routes,
        "update_keycloak_user_roles",
        lambda user_id, roles: called.append((user_id, roles)),
    )

    invalid = client.patch("/api/admin/users/user-2", json={"roles": ["viewer"]})
    self_change = client.patch(
        "/api/admin/users/admin-1",
        json={"roles": ["analyst"]},
    )
    self_disable = client.patch(
        "/api/admin/users/admin-1",
        json={"enabled": False},
    )

    assert invalid.status_code == 422
    assert invalid.json()["error"]["code"] == "invalid_role"
    assert self_change.status_code == 409
    assert self_disable.status_code == 409
    assert called == []
    assert len(audit_rows()) == 3
    assert all(row.payload["outcome"] == "failed" for row in audit_rows())


def test_last_admin_guardrail_failure_is_audited(monkeypatch, isolated_database):
    allow_admin(monkeypatch)

    def reject_last_admin(_user_id, _roles):
        raise HTTPException(
            status_code=409,
            detail={
                "code": "last_admin_guardrail",
                "detail": "Cannot remove the last administrator.",
            },
        )

    monkeypatch.setattr(admin_routes, "update_keycloak_user_roles", reject_last_admin)
    response = client.patch("/api/admin/users/user-2", json={"roles": ["analyst"]})

    assert response.status_code == 409
    assert response.json()["error"]["code"] == "last_admin_guardrail"
    row = audit_rows()[0]
    assert row.action == "admin_user_update_failed"
    assert row.payload["code"] == "last_admin_guardrail"
    assert row.payload["outcome"] == "failed"


def test_concurrent_admin_demotions_leave_at_least_one_admin(
    monkeypatch, isolated_database
):
    state = {
        "admin-a": ["admin"],
        "admin-b": ["admin"],
    }
    state_lock = Lock()
    simultaneous_guard_checks = Barrier(2)

    def resolve_actor(credentials):
        return {
            "sub": credentials.credentials,
            "preferred_username": credentials.credentials,
            "realm_access": {"roles": ["admin"]},
        }

    def update_roles(user_id, roles):
        with state_lock:
            previous_roles = list(state[user_id])
            admin_count = sum("admin" in current for current in state.values())

        removing_last_admin_role = (
            "admin" in previous_roles and "admin" not in roles
        )
        if removing_last_admin_role:
            if admin_count <= 1:
                raise HTTPException(
                    status_code=409,
                    detail={
                        "code": "last_admin_guardrail",
                        "detail": "Cannot remove the last administrator.",
                    },
                )
            try:
                simultaneous_guard_checks.wait(timeout=0.5)
            except BrokenBarrierError:
                pass

        with state_lock:
            state[user_id] = list(roles)
        return {
            "id": user_id,
            "roles": list(roles),
            "previousRoles": previous_roles,
        }

    monkeypatch.setattr(admin_routes, "require_analyst", resolve_actor)
    monkeypatch.setattr(admin_routes, "update_keycloak_user_roles", update_roles)
    monkeypatch.setattr(admin_routes, "_audit", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(
        admin_routes,
        "_admin_request_times",
        defaultdict(deque),
    )
    start_requests = Barrier(3)

    def demote(actor, target):
        start_requests.wait()
        return client.patch(
            f"/api/admin/users/{target}",
            json={"roles": ["analyst"]},
            headers={"Authorization": f"Bearer {actor}"},
        )

    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(demote, "admin-a", "admin-b")
        second = executor.submit(demote, "admin-b", "admin-a")
        start_requests.wait()
        responses = [first.result(), second.result()]

    assert sorted(response.status_code for response in responses) == [200, 409]
    assert sum("admin" in roles for roles in state.values()) >= 1


def test_admin_rate_limit_returns_429_and_resets(monkeypatch, isolated_database):
    now = [1000.0]
    actor = {
        "sub": "admin-1",
        "preferred_username": "admin",
        "realm_access": {"roles": ["admin"]},
    }
    monkeypatch.setattr(admin_routes, "require_analyst", lambda _credentials: actor)
    monkeypatch.setattr(admin_routes, "_ADMIN_RATE_LIMIT", 2)
    monkeypatch.setattr(admin_routes, "_ADMIN_RATE_WINDOW_SECONDS", 60)
    monkeypatch.setattr(admin_routes, "monotonic", lambda: now[0])
    monkeypatch.setattr(
        admin_routes,
        "_admin_request_times",
        defaultdict(deque),
    )
    monkeypatch.setattr(
        admin_routes,
        "get_keycloak_assignment_directory",
        lambda: {"users": []},
    )

    assert client.get("/api/admin/users").status_code == 200
    assert client.get("/api/admin/users").status_code == 200
    limited = client.get("/api/admin/users")

    assert limited.status_code == 429
    assert limited.json()["error"]["code"] == "admin_rate_limited"
    assert limited.headers["Retry-After"] == "60"
    denied = audit_rows()[0]
    assert denied.action == "admin_access_denied"
    assert denied.payload["status"] == 429
    assert denied.payload["code"] == "admin_rate_limited"

    now[0] += 61
    assert client.get("/api/admin/users").status_code == 200


def test_slow_keycloak_update_returns_503_when_admin_write_lock_times_out(
    monkeypatch, isolated_database
):
    actor = {
        "sub": "admin-1",
        "preferred_username": "admin",
        "realm_access": {"roles": ["admin"]},
    }
    keycloak_started = Event()
    release_keycloak = Event()
    monkeypatch.setattr(admin_routes, "require_analyst", lambda _credentials: actor)
    monkeypatch.setattr(
        database,
        "_IDENTITY_ROLE_WRITE_LOCK_TIMEOUT_SECONDS",
        0.1,
    )
    monkeypatch.setattr(
        admin_routes,
        "_admin_request_times",
        defaultdict(deque),
    )

    def slow_keycloak_update(user_id, roles):
        keycloak_started.set()
        if not release_keycloak.wait(timeout=2):
            raise AssertionError("Test did not release the mocked Keycloak call.")
        return {"id": user_id, "roles": roles, "previousRoles": ["analyst"]}

    monkeypatch.setattr(
        admin_routes,
        "update_keycloak_user_roles",
        slow_keycloak_update,
    )

    with ThreadPoolExecutor(max_workers=1) as executor:
        first_request = executor.submit(
            client.patch,
            "/api/admin/users/user-1",
            json={"roles": ["admin"]},
        )
        assert keycloak_started.wait(timeout=2)

        timed_out = client.patch(
            "/api/admin/users/user-2",
            json={"roles": ["analyst"]},
        )
        release_keycloak.set()
        completed = first_request.result(timeout=3)

    assert timed_out.status_code == 503
    assert timed_out.json()["error"]["code"] == "admin_write_busy"
    assert completed.status_code == 200
    assert any(
        row.action == "admin_user_update_failed"
        and row.payload["code"] == "admin_write_busy"
        for row in audit_rows()
    )


def test_disabling_user_pauses_saved_search_and_report_schedules(
    monkeypatch, isolated_database
):
    allow_admin(monkeypatch)
    now = datetime.now(timezone.utc)
    with database.SessionLocal() as session:
        session.add(ApplicationState(
            state_key="saved-searches",
            payload={
                "items": [
                    {
                        "id": "search-1",
                        "owner_sub": "user-2",
                        "schedule": {
                            "enabled": True,
                            "interval_minutes": 15,
                            "threshold": 1,
                            "next_run_at": (now + timedelta(minutes=15)).isoformat(),
                        },
                    },
                    {
                        "id": "search-2",
                        "owner_sub": "other-user",
                        "schedule": {
                            "enabled": True,
                            "interval_minutes": 15,
                            "threshold": 1,
                            "next_run_at": (now + timedelta(minutes=15)).isoformat(),
                        },
                    },
                ]
            },
        ))
        session.add(ReportSchedule(
            owner_sub="user-2",
            owner_username="user",
            report_type="alerts",
            format="pdf",
            title="Alerts",
            filters={},
            frequency="daily",
            timezone_name="UTC",
            run_hour=0,
            run_minute=0,
            enabled=True,
            next_run=now + timedelta(days=1),
        ))
        session.commit()

    monkeypatch.setattr(
        admin_routes,
        "update_keycloak_user_enabled",
        lambda user_id, enabled: {
            "id": user_id,
            "username": "user",
            "enabled": enabled,
        },
    )

    response = client.patch("/api/admin/users/user-2", json={"enabled": False})

    assert response.status_code == 200
    assert response.json()["enabled"] is False
    assert response.json()["mode"] == "live"
    with database.SessionLocal() as session:
        saved = session.get(ApplicationState, "saved-searches").payload["items"]
        report = session.scalar(select(ReportSchedule))
    assert saved[0]["schedule"]["enabled"] is False
    assert saved[0]["schedule"]["pause_reason"] == "owner_disabled"
    assert saved[1]["schedule"]["enabled"] is True
    assert report.enabled is False
    assert report.pause_reason == "Schedule paused: owner is disabled"
    audit = audit_rows()[0]
    assert audit.action == "admin_user_enabled_updated"
    assert audit.payload["savedSearchSchedulesPaused"] == 1
    assert audit.payload["reportSchedulesPaused"] == 1


def test_admin_api_key_endpoints_never_return_secrets_or_fake_revocation(
    monkeypatch, isolated_database
):
    allow_admin(monkeypatch)

    listed = client.get("/api/admin/api-keys")
    revoked = client.delete("/api/admin/api-keys/key-1")

    assert listed.status_code == 503
    assert listed.json()["code"] == "api_key_management_unavailable"
    assert listed.json()["items"] == []
    assert revoked.status_code == 503
    assert revoked.json()["error"]["code"] == "api_key_management_unavailable"
    response_text = listed.text + revoked.text
    assert "secret" not in response_text.lower()
    assert "hash" not in response_text.lower()
    assert "unconfigured-metrics-value" not in response_text
    assert audit_rows()[0].action == "admin_api_key_revoke_failed"


def test_sessions_list_revoke_and_unavailable_response(
    monkeypatch, isolated_database
):
    allow_admin(monkeypatch)
    monkeypatch.setattr(
        admin_routes,
        "get_keycloak_assignment_directory",
        lambda: {"users": [{"sub": "u1", "username": "alice"}]},
    )
    monkeypatch.setattr(
        admin_routes,
        "list_keycloak_user_sessions",
        lambda _users: [{
            "id": "session-1",
            "user_id": "u1",
            "username": "alice",
            "client": ["cybercore-web"],
            "ip_address": "192.0.2.1",
            "started_at": None,
            "last_seen_at": None,
        }],
    )
    revoked = []
    monkeypatch.setattr(admin_routes, "revoke_keycloak_session", revoked.append)

    listed = client.get("/api/admin/sessions?search=cybercore-web")
    deleted = client.delete("/api/admin/sessions/session-1")

    assert listed.status_code == 200
    assert listed.json()["total"] == 1
    assert listed.json()["items"][0]["id"] == "session-1"
    assert deleted.status_code == 200
    assert deleted.json()["revoked"] is True
    assert revoked == ["session-1"]
    assert any(row.action == "admin_session_revoked" for row in audit_rows())

    revoked_users = []
    monkeypatch.setattr(
        admin_routes,
        "revoke_keycloak_user_sessions",
        revoked_users.append,
    )
    all_deleted = client.delete("/api/admin/users/u1/sessions")
    assert all_deleted.status_code == 200
    assert all_deleted.json()["revoked"] is True
    assert revoked_users == ["u1"]
    assert any(row.action == "admin_user_sessions_revoked" for row in audit_rows())

    def unavailable(_users):
        raise HTTPException(
            status_code=503,
            detail={
                "code": "session_management_unavailable",
                "detail": "Session listing is not supported.",
            },
        )

    monkeypatch.setattr(admin_routes, "list_keycloak_user_sessions", unavailable)
    failed = client.get("/api/admin/sessions")
    assert failed.status_code == 503
    assert failed.json()["error"]["code"] == "session_management_unavailable"


def test_admin_access_denials_are_audited(monkeypatch, isolated_database):
    def unauthorized(_credentials):
        raise HTTPException(status_code=401, detail="Bearer access token required")

    monkeypatch.setattr(admin_routes, "require_analyst", unauthorized)
    unauthorized_response = client.get("/api/admin/users")
    assert unauthorized_response.status_code == 401

    monkeypatch.setattr(
        admin_routes,
        "require_analyst",
        lambda _credentials: {
            "sub": "analyst-1",
            "preferred_username": "analyst",
            "realm_access": {"roles": ["analyst"]},
        },
    )
    forbidden_response = client.get("/api/admin/users")

    assert forbidden_response.status_code == 403
    assert [row.payload["status"] for row in audit_rows()] == [401, 403]
    assert all(row.action == "admin_access_denied" for row in audit_rows())


def test_metrics_fail_closed_when_token_is_unset(monkeypatch, caplog):
    monkeypatch.setattr(main_module, "METRICS_TOKEN", "")
    monkeypatch.setattr(main_module, "_metrics_auth_warning_logged", False)

    response = client.get(
        "/metrics",
        headers={"Authorization": "Bearer unconfigured-metrics-value"},
    )

    assert response.status_code == 503
    assert response.json()["error"]["code"] == "metrics_auth_not_configured"
    assert "Metrics authentication is not configured" in caplog.text


def test_metrics_rejects_invalid_token_when_configured(monkeypatch):
    monkeypatch.setattr(main_module, "METRICS_TOKEN", "test-metrics-token")

    response = client.get("/metrics", headers={"Authorization": "Bearer wrong-token"})

    assert response.status_code == 401
