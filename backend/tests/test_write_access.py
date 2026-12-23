"""Role checks on every API route, using the real authorization dependencies."""
import inspect
import re

import pytest
from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials
from fastapi.testclient import TestClient

from app import main as main_module
from app.api.routes import admin as admin_routes
from app.api.routes import dashboard
from app.core import oidc
from app.main import app

# Every non-GET route under /api (also served under /api/v1) and who may call it.
# A new write route must be added here, or test_every_write_route_is_listed fails.
WRITE_ROUTES = {
    "analyst": """
        PATCH /alerts/{alert_id}
        PATCH /alerts/{alert_id}/case
        POST /assets/{asset_id}/isolate
        POST /block/{value}
        POST /cases
        POST /cases/from-alerts
        PATCH /cases/{case_id}
        PATCH /cases/{case_id}/assignment
        POST /cases/{case_id}/evidence
        POST /cases/{case_id}/evidence-files
        DELETE /cases/{case_id}/evidence-files/{file_id}
        PUT /cases/{case_id}/mitigation-checklist
        POST /cases/{case_id}/recover
        POST /cases/{case_id}/tasks
        PATCH /cases/{case_id}/tasks/{task_id}
        POST /detection-agent/approvals/{source_ip}
        PATCH /detection-agent/mitigations/{source_ip}
        POST /detection-agent/run
        POST /detection/alerts/{alert_id}/feedback
        POST /detection/alerts/{alert_id}/tool-attribution
        POST /detection/case-action-effectiveness/presets
        DELETE /detection/case-action-effectiveness/presets/{preset_id}
        PUT /detection/case-feedback/{feedback_id}/action
        PUT /detection/case-feedback/{feedback_id}/review
        POST /detection/coverage/{technique_id}/test
        POST /detection/evaluations
        PUT /detection/feedback/{feedback_id}/review
        POST /detection/pipeline-validation
        POST /incidents/{incident_id}/case
        POST /integrations/{integration_id}/test
        POST /integrations/{integration_id}/toggle
        POST /playbooks/{playbook_id}/run
        POST /playbooks/{playbook_id}/toggle
        POST /reports/export
        POST /reports/schedules
        PATCH /reports/schedules/{schedule_id}
        DELETE /reports/schedules/{schedule_id}
        DELETE /reports/{report_id}
        POST /response-actions
        POST /searches/notifications/read-all
        POST /searches/notifications/{notification_id}/read
        POST /searches/saved
        PATCH /searches/saved/{search_id}
        DELETE /searches/saved/{search_id}
        POST /searches/saved/{search_id}/run
        POST /soar/workflows
        PUT /soar/workflows/{workflow_id}
        DELETE /soar/workflows/{workflow_id}
        POST /soar/workflows/{workflow_id}/execute
        POST /threat-intel/abuseipdb
        POST /threat-intel/feeds/{feed_id}/sync
        POST /threat-intel/indicators
        POST /threat-intel/virustotal
    """,
    "approver": """
        PATCH /detection-agent/approvals/{source_ip}/{approval_id}
        POST /soar/approvals/{request_id}/decision
    """,
    "admin": """
        DELETE /admin/api-keys/{key_id}
        POST /admin/dead-letters/replay
        DELETE /admin/sessions/{session_id}
        PATCH /admin/users/{user_id}
        DELETE /admin/users/{user_id}/sessions
        POST /agents/enroll
        POST /agents/enroll/bulk
        POST /agents/{agent_id}/disable
        PUT /agents/{agent_id}/owner
        POST /agents/{agent_id}/pki-bundle
        POST /agents/{agent_id}/rotate
        PUT /case-sla/policy
        POST /cases/{case_id}/evidence-access
        PATCH /cases/{case_id}/evidence-files/{file_id}
        POST /collector/inputs
        PUT /collector/inputs/{input_id}/toggle
        POST /collector/restart
        PUT /detection/case-feedback/{feedback_id}/action/override
        POST /detection/evaluations/{run_id}/verify
        PUT /detection/rules/{rule_id}/state
        POST /detection/suppressions
        DELETE /detection/suppressions/{suppression_id}
        PATCH /soar/safety/controls
        POST /soar/safety/protected-assets
        DELETE /soar/safety/protected-assets/{asset_id}
        PUT /soar/connectors/{name}
        POST /soar/connectors/{name}/test
    """,
    # The handler itself requires admin after the analyst check and body validation.
    "analyst, then admin": """
        PUT /detection/case-action-effectiveness/presets/{preset_id}
    """,
    # Machine-to-machine routes: a user token is not a credential here.
    "agent key": """
        POST /agents/heartbeat
        POST /events
        POST /events/fluent-bit
    """,
    "signature": """
        POST /soar/callbacks/response-actions
        POST /soar/callbacks/shuffle
        POST /soar/webhooks/{workflow_id}
    """,
    # Read-only query that uses POST for its request body.
    "viewer": """
        POST /search
    """,
}
ROUTE_ROLES = {
    tuple(line.split(maxsplit=1)): role
    for role, lines in WRITE_ROUTES.items()
    for line in lines.strip().splitlines()
}
USER_WRITES = sorted(
    route
    for route, role in ROUTE_ROLES.items()
    if role not in {"agent key", "signature", "viewer"}
)
# Reads that already needed admin (or approver, for the last one).
RESTRICTED_READS = {
    "/admin/api-keys", "/admin/dead-letters", "/admin/sessions", "/admin/users", "/health/details",
    "/detection/rules/{rule_id}/history", "/soar/approvals",
}


def _operations():
    for path, operations in app.openapi()["paths"].items():
        for method in operations:
            yield method.upper(), path


def _url(path):
    return re.sub(r"\{[^}]+\}", "1", path)


@pytest.fixture
def as_role(monkeypatch):
    """Sign in through the real role checks; only the token signature is stubbed."""

    def claims(token):
        return {
            "sub": f"{token}-1",
            "preferred_username": token,
            "realm_access": {"roles": [token]},
        }

    monkeypatch.setattr(app, "dependency_overrides", {})
    monkeypatch.setattr(oidc, "DEMO_AUTH", False)
    monkeypatch.setattr(oidc, "verify_access_token", claims)
    monkeypatch.setattr(main_module, "verify_access_token", claims)
    monkeypatch.setattr(admin_routes, "_ADMIN_RATE_LIMIT", 10_000)
    monkeypatch.setattr(main_module, "resource_rate_allowed", lambda *_a, **_k: True)
    client = TestClient(app, raise_server_exceptions=False)

    def call(role, method, path, **kwargs):
        return client.request(
            method, path, headers={"Authorization": f"Bearer {role}"}, **kwargs
        )

    return call


def test_every_write_route_is_listed():
    registered = {
        (method, re.sub(r"^/api(/v1)?", "", path))
        for method, path in _operations()
        if method != "GET"
    }
    assert registered == set(ROUTE_ROLES)


@pytest.mark.parametrize("prefix", ["/api", "/api/v1"])
@pytest.mark.parametrize("role", ["viewer", "agent-owner"])
def test_read_only_roles_get_403_on_every_write_route(as_role, role, prefix):
    allowed = {
        f"{method} {path}": status
        for method, path in USER_WRITES
        if (status := as_role(role, method, _url(prefix + path)).status_code) != 403
    }
    assert allowed == {}


def test_viewer_token_is_not_accepted_on_machine_routes(as_role, monkeypatch):
    monkeypatch.setattr("app.core.security.API_KEY", "collector-key")
    monkeypatch.setattr("app.services.safety.SOAR_CALLBACK_SECRET", "secret", raising=False)
    for (method, path), role in ROUTE_ROLES.items():
        if role in {"agent key", "signature"}:
            status = as_role("viewer", method, _url("/api" + path)).status_code
            assert status in {401, 503}, path


def test_analyst_gets_403_on_admin_and_approver_routes(as_role):
    allowed = {
        f"{method} {path}": status
        for (method, path), role in ROUTE_ROLES.items()
        if role in {"admin", "approver"}
        and (status := as_role("analyst", method, _url("/api" + path)).status_code)
        != 403
    }
    assert allowed == {}


@pytest.mark.parametrize("role", ["analyst", "admin"])
def test_analyst_and_admin_can_still_write(as_role, role):
    created = as_role(
        role, "POST", "/api/cases", json={"title": "Role check", "severity": "low"}
    )
    assert created.status_code == 201, created.text


@pytest.mark.parametrize("role", ["viewer", "agent-owner"])
def test_read_only_roles_can_still_read(as_role, role):
    denied = {}
    for method, path in _operations():
        if method != "GET" or not path.startswith("/api/") or path.startswith("/api/v1/"):
            continue
        # The event stream never ends, and normalized events also need a read key.
        if path in {"/api/stream", "/api/events/normalized"}:
            continue
        status = as_role(role, "GET", _url(path)).status_code
        if (status in {401, 403}) != (path.removeprefix("/api") in RESTRICTED_READS):
            denied[path] = status
    assert denied == {}
    search = as_role(role, "POST", "/api/search", json={"query": "powershell"})
    assert search.status_code == 200
    stream_actor = inspect.signature(dashboard.stream).parameters["actor"].default
    assert stream_actor.dependency is oidc.require_scoped_viewer


@pytest.mark.parametrize(
    ("role", "allowed"),
    [("analyst", True), ("admin", True), ("viewer", False), ("agent-owner", False),
     ("approver", False), ("other", False)],
)
def test_require_analyst_accepts_only_analyst_and_admin(as_role, role, allowed):
    credentials = HTTPAuthorizationCredentials(scheme="Bearer", credentials=role)
    if allowed:
        assert oidc.require_analyst(credentials)["preferred_username"] == role
    else:
        with pytest.raises(HTTPException) as error:
            oidc.require_analyst(credentials)
        assert error.value.status_code == 403


def test_denied_viewer_is_named_in_the_admin_audit_log(as_role, monkeypatch):
    # Passes before and after: guards the audit trail against the stricter check.
    actors = []
    monkeypatch.setattr(
        admin_routes, "_audit", lambda actor, *_args, **_kwargs: actors.append(actor)
    )
    assert as_role("viewer", "GET", "/api/admin/users").status_code == 403
    assert [actor["sub"] for actor in actors] == ["viewer-1"]
