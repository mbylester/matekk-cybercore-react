import json

import httpx
import pytest
from fastapi import HTTPException

from app.core import identity_directory


def test_keycloak_directory_uses_enabled_role_users_and_team_groups(monkeypatch):
    monkeypatch.setattr(
        identity_directory,
        "KEYCLOAK_DIRECTORY_ROLE_NAMES",
        ("analyst", "admin"),
    )
    monkeypatch.setattr(
        identity_directory,
        "KEYCLOAK_DIRECTORY_TEAM_GROUP_PREFIX",
        "/CyberCore/Teams",
    )

    def handle(request):
        if request.url.path.endswith("/protocol/openid-connect/token"):
            return httpx.Response(200, json={"access_token": "service-token"})
        if request.url.path.endswith("/cybercore/users"):
            return httpx.Response(200, json=[
                {
                    "id": "analyst-1",
                    "username": "alex",
                    "firstName": "Alex",
                    "lastName": "Morgan",
                    "enabled": True,
                },
                {
                    "id": "disabled-1",
                    "username": "disabled",
                    "enabled": False,
                },
                {
                    "id": "admin-1",
                    "username": "sam",
                    "enabled": True,
                },
            ])
        if request.url.path.endswith("/users/analyst-1/role-mappings/realm"):
            return httpx.Response(200, json=[
                {"id": "role-analyst", "name": "analyst"},
                {"id": "role-admin", "name": "admin"},
            ])
        if request.url.path.endswith("/users/disabled-1/role-mappings/realm"):
            return httpx.Response(200, json=[{"id": "role-analyst", "name": "analyst"}])
        if request.url.path.endswith("/users/admin-1/role-mappings/realm"):
            return httpx.Response(200, json=[{"id": "role-admin", "name": "admin"}])
        if request.url.path.endswith("/groups"):
            return httpx.Response(200, json=[
                {
                    "name": "CyberCore",
                    "subGroups": [
                        {
                            "name": "Teams",
                            "subGroups": [
                                {"name": "Tier 1 Analyst"},
                                {"name": "Incident Response"},
                            ],
                        },
                    ],
                },
                {"name": "Engineering"},
            ])
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handle)) as client:
        directory = identity_directory._load_keycloak_directory(
            client,
            admin_base_url="https://id.example.test",
            realm="cybercore",
            client_id="directory-reader",
            client_secret="not-a-real-secret",
        )

    assert directory == {
        "users": [
            {
                "sub": "analyst-1",
                "username": "alex",
                "display_name": "Alex Morgan",
                "email": "",
                "last_login": None,
                "enabled": True,
                "roles": ["analyst", "admin"],
            },
            {
                "sub": "disabled-1",
                "username": "disabled",
                "display_name": "",
                "email": "",
                "last_login": None,
                "enabled": False,
                "roles": ["analyst"],
            },
            {
                "sub": "admin-1",
                "username": "sam",
                "display_name": "",
                "email": "",
                "last_login": None,
                "enabled": True,
                "roles": ["admin"],
            },
        ],
        "roles": ["analyst", "admin"],
        "teams": ["Incident Response", "Tier 1 Analyst"],
    }


def test_keycloak_directory_surfaces_permission_failures():
    def handle(request):
        if request.url.path.endswith("/protocol/openid-connect/token"):
            return httpx.Response(200, json={"access_token": "service-token"})
        return httpx.Response(403)

    with httpx.Client(transport=httpx.MockTransport(handle)) as client:
        with pytest.raises(HTTPException) as error:
            identity_directory._load_keycloak_directory(
                client,
                admin_base_url="https://id.example.test",
                realm="cybercore",
                client_id="directory-reader",
                client_secret="not-a-real-secret",
            )

    assert error.value.status_code == 503
    assert error.value.detail["code"] == "directory_unreachable"
    assert "realm-management permissions" in error.value.detail["detail"]


def _configure_role_update(monkeypatch, *, writes_enabled=True):
    monkeypatch.setattr(identity_directory, "KEYCLOAK_DIRECTORY_ADMIN_BASE_URL", "http://keycloak")
    monkeypatch.setattr(identity_directory, "KEYCLOAK_DIRECTORY_WRITE_CLIENT_ID", "directory-write-client")
    monkeypatch.setattr(identity_directory, "KEYCLOAK_DIRECTORY_WRITE_CLIENT_SECRET", "test-secret")
    monkeypatch.setattr(identity_directory, "KEYCLOAK_DIRECTORY_REALM", "cybercore")
    monkeypatch.setattr(
        identity_directory,
        "KEYCLOAK_DIRECTORY_ROLE_NAMES",
        ("viewer", "analyst", "admin"),
    )
    monkeypatch.setattr(identity_directory, "KEYCLOAK_DIRECTORY_WRITES_ENABLED", writes_enabled)
    monkeypatch.setattr(identity_directory, "OIDC_ISSUER_URL", "http://keycloak/realms/cybercore")


def _install_role_update_transport(monkeypatch, handler):
    real_client = httpx.Client

    def client_factory(*, timeout):
        return real_client(transport=httpx.MockTransport(handler), timeout=timeout)

    monkeypatch.setattr(identity_directory.httpx, "Client", client_factory)


def test_role_update_replaces_only_configured_realm_roles(monkeypatch):
    _configure_role_update(monkeypatch)
    requests = []
    roles = {
        "viewer": {"id": "role-viewer", "name": "viewer"},
        "analyst": {"id": "role-analyst", "name": "analyst"},
        "admin": {"id": "role-admin", "name": "admin"},
    }

    def handle(request):
        requests.append(request)
        path = request.url.path
        if path.endswith("/protocol/openid-connect/token"):
            return httpx.Response(200, json={"access_token": "service-token"})
        if path.endswith("/users/user-1"):
            return httpx.Response(
                200,
                json={"id": "user-1", "username": "analyst-one", "enabled": True},
            )
        if path.endswith("/roles/viewer"):
            return httpx.Response(200, json=roles["viewer"])
        if path.endswith("/roles/analyst"):
            return httpx.Response(200, json=roles["analyst"])
        if path.endswith("/roles/admin"):
            return httpx.Response(200, json=roles["admin"])
        if path.endswith("/users/user-1/role-mappings/realm"):
            if request.method == "GET":
                return httpx.Response(
                    200,
                    json=[
                        roles["analyst"],
                        {"id": "custom-role", "name": "custom"},
                    ],
                )
            if request.method in {"DELETE", "POST"}:
                return httpx.Response(204)
        raise AssertionError(f"Unexpected Keycloak request: {request.method} {path}")

    _install_role_update_transport(monkeypatch, handle)
    result = identity_directory.update_keycloak_user_roles("user-1", ["admin"])

    assert result == {
        "id": "user-1",
        "username": "analyst-one",
        "enabled": True,
        "roles": ["admin"],
        "previousRoles": ["analyst"],
    }
    deletes = [request for request in requests if request.method == "DELETE"]
    additions = [
        request
        for request in requests
        if request.method == "POST"
        and request.url.path.endswith("/role-mappings/realm")
    ]
    assert json.loads(deletes[0].content) == [roles["analyst"]]
    assert json.loads(additions[0].content) == [roles["admin"]]


def test_role_updates_are_disabled_by_default(monkeypatch):
    _configure_role_update(monkeypatch, writes_enabled=False)

    with pytest.raises(HTTPException) as error:
        identity_directory.update_keycloak_user_roles("user-1", ["analyst"])

    assert error.value.status_code == 503


def test_role_update_rejects_unconfigured_roles_before_network(monkeypatch):
    _configure_role_update(monkeypatch)

    with pytest.raises(HTTPException) as error:
        identity_directory.update_keycloak_user_roles("user-1", ["superuser"])

    assert error.value.status_code == 422


def test_role_update_rejects_viewer_even_when_present_in_directory_config(monkeypatch):
    _configure_role_update(monkeypatch)

    with pytest.raises(HTTPException) as error:
        identity_directory.update_keycloak_user_roles("user-1", ["viewer"])

    assert error.value.status_code == 422


def test_last_admin_role_cannot_be_removed(monkeypatch):
    _configure_role_update(monkeypatch)
    requests = []
    roles = {
        "viewer": {"id": "role-viewer", "name": "viewer"},
        "analyst": {"id": "role-analyst", "name": "analyst"},
        "admin": {"id": "role-admin", "name": "admin"},
    }

    def handle(request):
        requests.append(request)
        path = request.url.path
        if path.endswith("/protocol/openid-connect/token"):
            return httpx.Response(200, json={"access_token": "service-token"})
        if path.endswith("/users/user-1"):
            return httpx.Response(
                200,
                json={"id": "user-1", "username": "admin-one", "enabled": True},
            )
        if path.endswith("/roles/viewer"):
            return httpx.Response(200, json=roles["viewer"])
        if path.endswith("/roles/analyst"):
            return httpx.Response(200, json=roles["analyst"])
        if path.endswith("/roles/admin/users"):
            return httpx.Response(200, json=[{"id": "user-1", "enabled": True}])
        if path.endswith("/roles/admin"):
            return httpx.Response(200, json=roles["admin"])
        if path.endswith("/users/user-1/role-mappings/realm"):
            return httpx.Response(200, json=[roles["admin"]])
        raise AssertionError(f"Unexpected Keycloak request: {request.method} {path}")

    _install_role_update_transport(monkeypatch, handle)
    with pytest.raises(HTTPException) as error:
        identity_directory.update_keycloak_user_roles("user-1", [])

    assert error.value.status_code == 409
    assert not any(request.method == "DELETE" for request in requests)


def test_last_enabled_admin_cannot_be_disabled(monkeypatch):
    _configure_role_update(monkeypatch)
    requests = []

    def handle(request):
        requests.append(request)
        path = request.url.path
        if path.endswith("/protocol/openid-connect/token"):
            return httpx.Response(200, json={"access_token": "service-token"})
        if path.endswith("/users/user-1") and request.method == "GET":
            return httpx.Response(
                200,
                json={"id": "user-1", "username": "admin-one", "enabled": True},
            )
        if path.endswith("/users/user-1/role-mappings/realm"):
            return httpx.Response(200, json=[{"name": "admin"}])
        if path.endswith("/roles/admin/users"):
            return httpx.Response(
                200,
                json=[{"id": "user-1", "enabled": True}],
            )
        raise AssertionError(f"Unexpected Keycloak request: {request.method} {path}")

    _install_role_update_transport(monkeypatch, handle)
    with pytest.raises(HTTPException) as error:
        identity_directory.update_keycloak_user_enabled("user-1", False)

    assert error.value.status_code == 409
    assert error.value.detail["code"] == "last_admin_guardrail"
    assert not any(request.url.path.endswith("/logout") for request in requests)
    assert not any(
        request.method == "PUT" and request.url.path.endswith("/users/user-1")
        for request in requests
    )


def test_disabling_user_revokes_sessions_before_updating_enabled_state(monkeypatch):
    _configure_role_update(monkeypatch)
    requests = []

    def handle(request):
        requests.append(request)
        path = request.url.path
        if path.endswith("/protocol/openid-connect/token"):
            return httpx.Response(200, json={"access_token": "service-token"})
        if path.endswith("/users/user-1") and request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "id": "user-1",
                    "username": "analyst-one",
                    "enabled": True,
                    "email": "analyst@example.test",
                },
            )
        if path.endswith("/users/user-1/role-mappings/realm"):
            return httpx.Response(200, json=[{"name": "analyst"}])
        if path.endswith("/users/user-1/logout"):
            return httpx.Response(204)
        if path.endswith("/users/user-1") and request.method == "PUT":
            payload = json.loads(request.content)
            assert payload["email"] == "analyst@example.test"
            assert payload["enabled"] is False
            return httpx.Response(204)
        raise AssertionError(f"Unexpected Keycloak request: {request.method} {path}")

    _install_role_update_transport(monkeypatch, handle)
    result = identity_directory.update_keycloak_user_enabled("user-1", False)

    assert result == {"id": "user-1", "username": "analyst-one", "enabled": False}
    assert [request.method for request in requests if request.url.path.endswith("/logout")] == ["POST"]
    assert next(i for i, request in enumerate(requests) if request.url.path.endswith("/logout")) < next(
        i for i, request in enumerate(requests)
        if request.method == "PUT" and request.url.path.endswith("/users/user-1")
    )


def test_keycloak_session_listing_returns_metadata_without_tokens(monkeypatch):
    monkeypatch.setattr(identity_directory, "KEYCLOAK_DIRECTORY_ADMIN_BASE_URL", "http://keycloak")
    monkeypatch.setattr(identity_directory, "KEYCLOAK_DIRECTORY_CLIENT_ID", "directory-read-client")
    monkeypatch.setattr(identity_directory, "KEYCLOAK_DIRECTORY_CLIENT_SECRET", "test-secret")
    monkeypatch.setattr(identity_directory, "KEYCLOAK_DIRECTORY_REALM", "cybercore")
    monkeypatch.setattr(identity_directory, "OIDC_ISSUER_URL", "http://keycloak/realms/cybercore")

    def handle(request):
        if request.url.path.endswith("/protocol/openid-connect/token"):
            return httpx.Response(200, json={"access_token": "service-token"})
        if request.url.path.endswith("/users/user-1/sessions"):
            return httpx.Response(200, json=[{
                "id": "session-1",
                "username": "analyst-one",
                "ipAddress": "192.0.2.1",
                "start": 1_700_000_000_000,
                "lastAccess": 1_700_000_060_000,
                "clients": {"client-uuid": "cybercore-web"},
                "accessToken": "must-not-be-returned",
            }])
        return httpx.Response(404)

    _install_role_update_transport(monkeypatch, handle)
    sessions = identity_directory.list_keycloak_user_sessions([{
        "sub": "user-1",
        "username": "analyst-one",
    }])

    assert sessions == [{
        "id": "session-1",
        "user_id": "user-1",
        "username": "analyst-one",
        "client": ["cybercore-web"],
        "ip_address": "192.0.2.1",
        "started_at": "2023-11-14T22:13:20+00:00",
        "last_seen_at": "2023-11-14T22:14:20+00:00",
    }]
    assert "must-not-be-returned" not in repr(sessions)


def test_keycloak_session_listing_marks_unsupported_directory(monkeypatch):
    monkeypatch.setattr(identity_directory, "KEYCLOAK_DIRECTORY_ADMIN_BASE_URL", "http://keycloak")
    monkeypatch.setattr(identity_directory, "KEYCLOAK_DIRECTORY_CLIENT_ID", "directory-read-client")
    monkeypatch.setattr(identity_directory, "KEYCLOAK_DIRECTORY_CLIENT_SECRET", "test-secret")
    monkeypatch.setattr(identity_directory, "KEYCLOAK_DIRECTORY_REALM", "cybercore")
    monkeypatch.setattr(identity_directory, "OIDC_ISSUER_URL", "http://keycloak/realms/cybercore")

    def handle(request):
        if request.url.path.endswith("/protocol/openid-connect/token"):
            return httpx.Response(200, json={"access_token": "service-token"})
        return httpx.Response(404)

    _install_role_update_transport(monkeypatch, handle)
    with pytest.raises(HTTPException) as error:
        identity_directory.list_keycloak_user_sessions([{"sub": "user-1", "username": "alex"}])

    assert error.value.status_code == 503
    assert error.value.detail["code"] == "session_management_unavailable"
