"""Read analyst and team assignment options from Keycloak's Admin API."""
from threading import Lock
from time import monotonic
from typing import Any
from urllib.parse import quote, unquote, urlsplit, urlunsplit

import httpx
from fastapi import HTTPException, status

from .config import (
    KEYCLOAK_DIRECTORY_ADMIN_BASE_URL,
    KEYCLOAK_DIRECTORY_CLIENT_ID,
    KEYCLOAK_DIRECTORY_CLIENT_SECRET,
    KEYCLOAK_DIRECTORY_REALM,
    KEYCLOAK_DIRECTORY_ROLE_NAMES,
    KEYCLOAK_DIRECTORY_TEAM_GROUP_PREFIX,
    OIDC_ISSUER_URL,
)

_CACHE_TTL_SECONDS = 30
_cache_lock = Lock()
_directory_cache: dict[str, Any] | None = None
_directory_cache_key: tuple[Any, ...] | None = None
_directory_cache_expires_at = 0.0


def _directory_configuration() -> tuple[str, str, str, str] | None:
    if not KEYCLOAK_DIRECTORY_CLIENT_ID and not KEYCLOAK_DIRECTORY_CLIENT_SECRET:
        return None
    if not KEYCLOAK_DIRECTORY_CLIENT_ID or not KEYCLOAK_DIRECTORY_CLIENT_SECRET:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Keycloak directory client ID and secret must both be configured.",
        )

    issuer = urlsplit(OIDC_ISSUER_URL)
    if not issuer.scheme or not issuer.netloc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Configure OIDC_ISSUER_URL before enabling the Keycloak directory.",
        )
    issuer_path_parts = [part for part in issuer.path.split("/") if part]
    realm = KEYCLOAK_DIRECTORY_REALM
    if not realm:
        if len(issuer_path_parts) < 2 or issuer_path_parts[-2] != "realms":
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Set KEYCLOAK_DIRECTORY_REALM to the Keycloak application realm.",
            )
        realm = unquote(issuer_path_parts[-1])
    admin_path = ""
    if len(issuer_path_parts) >= 2 and issuer_path_parts[-2] == "realms":
        prefix_parts = issuer_path_parts[:-2]
        if prefix_parts:
            admin_path = "/" + "/".join(prefix_parts)
    admin_base_url = KEYCLOAK_DIRECTORY_ADMIN_BASE_URL or urlunsplit(
        (issuer.scheme, issuer.netloc, admin_path, "", "")
    )
    return admin_base_url, realm, KEYCLOAK_DIRECTORY_CLIENT_ID, KEYCLOAK_DIRECTORY_CLIENT_SECRET


def _check_response(response: httpx.Response) -> None:
    if response.is_error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                f"Keycloak directory request failed (HTTP {response.status_code}). "
                "Check the service-account credentials and realm-management permissions."
            ),
        )


def _json_object(response: httpx.Response) -> dict[str, Any]:
    _check_response(response)
    try:
        payload = response.json()
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Keycloak returned an invalid directory response.",
        ) from exc
    if not isinstance(payload, dict):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Keycloak returned an invalid directory response.",
        )
    return payload


def _json_list(response: httpx.Response) -> list[dict[str, Any]]:
    _check_response(response)
    try:
        payload = response.json()
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Keycloak returned an invalid directory response.",
        ) from exc
    if not isinstance(payload, list) or any(not isinstance(item, dict) for item in payload):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Keycloak returned an invalid directory response.",
        )
    return payload


def _fetch_pages(
    client: httpx.Client,
    url: str,
    *,
    headers: dict[str, str],
    params: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    first = 0
    page_size = 500
    while True:
        page_params = dict(params or {})
        page_params.update({"first": first, "max": page_size})
        items = _json_list(client.get(url, headers=headers, params=page_params))
        results.extend(items)
        if len(items) < page_size:
            return results
        first += len(items)


def _flatten_groups(
    groups: list[dict[str, Any]],
    *,
    parent_path: str = "",
) -> list[tuple[str, str]]:
    flattened: list[tuple[str, str]] = []
    for group in groups:
        name = str(group.get("name") or "").strip()
        if not name:
            continue
        path = f"{parent_path}/{name}"
        flattened.append((name, path))
        subgroups = group.get("subGroups", [])
        if isinstance(subgroups, list):
            flattened.extend(_flatten_groups(subgroups, parent_path=path))
    return flattened


def _load_keycloak_directory(
    client: httpx.Client,
    *,
    admin_base_url: str,
    realm: str,
    client_id: str,
    client_secret: str,
) -> dict[str, Any]:
    encoded_realm = quote(realm, safe="")
    token_url = (
        f"{admin_base_url}/realms/{encoded_realm}/protocol/openid-connect/token"
    )
    token = _json_object(client.post(
        token_url,
        data={
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret,
        },
    )).get("access_token")
    if not isinstance(token, str) or not token:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Keycloak did not issue a directory service-account token.",
        )

    headers = {"Authorization": f"Bearer {token}"}
    realm_admin_url = f"{admin_base_url}/admin/realms/{encoded_realm}"
    users_by_sub: dict[str, dict[str, str]] = {}
    for role in KEYCLOAK_DIRECTORY_ROLE_NAMES:
        role_users = _fetch_pages(
            client,
            f"{realm_admin_url}/roles/{quote(role, safe='')}/users",
            headers=headers,
        )
        for user in role_users:
            sub = str(user.get("id") or "").strip()
            username = str(user.get("username") or "").strip()
            if not sub or not username or user.get("enabled") is not True:
                continue
            display_name = " ".join(
                part.strip()
                for part in (str(user.get("firstName") or ""), str(user.get("lastName") or ""))
                if part.strip()
            )
            users_by_sub.setdefault(sub, {
                "sub": sub,
                "username": username,
                "display_name": display_name,
            })

    groups = _fetch_pages(
        client,
        f"{realm_admin_url}/groups",
        headers=headers,
    )
    prefix = KEYCLOAK_DIRECTORY_TEAM_GROUP_PREFIX.casefold()
    teams = {
        name
        for name, path in _flatten_groups(groups)
        if len(name) <= 64
        and (
            not prefix
            or (
                path.casefold() != prefix
                and path.casefold().startswith(f"{prefix}/")
            )
        )
    }
    return {
        "users": sorted(
            users_by_sub.values(),
            key=lambda user: user["username"].casefold(),
        ),
        "teams": sorted(teams, key=str.casefold),
    }


def get_keycloak_assignment_directory() -> dict[str, Any] | None:
    global _directory_cache, _directory_cache_key, _directory_cache_expires_at
    configuration = _directory_configuration()
    if configuration is None:
        return None
    cache_key = (
        configuration[:3],
        KEYCLOAK_DIRECTORY_ROLE_NAMES,
        KEYCLOAK_DIRECTORY_TEAM_GROUP_PREFIX,
    )
    with _cache_lock:
        if (
            _directory_cache is not None
            and _directory_cache_key == cache_key
            and monotonic() < _directory_cache_expires_at
        ):
            return _directory_cache

    admin_base_url, realm, client_id, client_secret = configuration
    try:
        with httpx.Client(timeout=5.0) as client:
            directory = _load_keycloak_directory(
                client,
                admin_base_url=admin_base_url,
                realm=realm,
                client_id=client_id,
                client_secret=client_secret,
            )
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Could not connect to the configured Keycloak directory.",
        ) from exc

    with _cache_lock:
        _directory_cache = directory
        _directory_cache_key = cache_key
        _directory_cache_expires_at = monotonic() + _CACHE_TTL_SECONDS
    return directory
