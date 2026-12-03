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
        if request.url.path.endswith("/roles/analyst/users"):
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
            ])
        if request.url.path.endswith("/roles/admin/users"):
            return httpx.Response(200, json=[
                {
                    "id": "analyst-1",
                    "username": "alex",
                    "enabled": True,
                },
                {
                    "id": "admin-1",
                    "username": "sam",
                    "enabled": True,
                },
            ])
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
            },
            {
                "sub": "admin-1",
                "username": "sam",
                "display_name": "",
            },
        ],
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
    assert "realm-management permissions" in error.value.detail
