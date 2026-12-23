"""Read the Keycloak directory and perform guarded realm-role updates."""
from concurrent.futures import ThreadPoolExecutor
from threading import Lock
from time import monotonic
from typing import Any
from urllib.parse import quote, unquote, urlsplit, urlunsplit

import httpx
from fastapi import HTTPException, status
from datetime import datetime, timezone

from .config import (
    KEYCLOAK_DIRECTORY_ADMIN_BASE_URL,
    KEYCLOAK_DIRECTORY_CLIENT_ID,
    KEYCLOAK_DIRECTORY_CLIENT_SECRET,
    KEYCLOAK_DIRECTORY_REALM,
    KEYCLOAK_DIRECTORY_ROLE_NAMES,
    KEYCLOAK_DIRECTORY_TEAM_GROUP_PREFIX,
    KEYCLOAK_DIRECTORY_WRITE_CLIENT_ID,
    KEYCLOAK_DIRECTORY_WRITE_CLIENT_SECRET,
    KEYCLOAK_DIRECTORY_WRITES_ENABLED,
    OIDC_ISSUER_URL,
)

_CACHE_TTL_SECONDS = 30
_cache_lock = Lock()
_directory_cache: dict[str, Any] | None = None
_directory_cache_key: tuple[Any, ...] | None = None
_directory_cache_expires_at = 0.0
_ADMIN_ASSIGNABLE_ROLES = frozenset({"analyst", "admin"})


def _directory_error(
    code: str,
    detail: str,
    *,
    status_code: int = status.HTTP_503_SERVICE_UNAVAILABLE,
) -> HTTPException:
    return HTTPException(
        status_code=status_code,
        detail={"code": code, "detail": detail},
    )


def _directory_configuration(
    *,
    writes: bool = False,
) -> tuple[str, str, str, str] | None:
    client_id = (
        KEYCLOAK_DIRECTORY_WRITE_CLIENT_ID
        if writes
        else KEYCLOAK_DIRECTORY_CLIENT_ID
    )
    client_secret = (
        KEYCLOAK_DIRECTORY_WRITE_CLIENT_SECRET
        if writes
        else KEYCLOAK_DIRECTORY_CLIENT_SECRET
    )
    if not client_id and not client_secret:
        if writes:
            raise _directory_error(
                "directory_write_not_configured",
                "Configure a dedicated Keycloak write service account before enabling user updates.",
            )
        return None
    if not client_id or not client_secret:
        raise _directory_error(
            "directory_not_configured",
            "Both Keycloak directory client ID and secret must be configured.",
        )

    issuer = urlsplit(OIDC_ISSUER_URL)
    if not issuer.scheme or not issuer.netloc:
        raise _directory_error(
            "directory_not_configured",
            "Configure OIDC_ISSUER_URL before enabling the Keycloak directory.",
        )
    issuer_path_parts = [part for part in issuer.path.split("/") if part]
    realm = KEYCLOAK_DIRECTORY_REALM
    if not realm:
        if len(issuer_path_parts) < 2 or issuer_path_parts[-2] != "realms":
            raise _directory_error(
                "directory_not_configured",
                "Set KEYCLOAK_DIRECTORY_REALM to the Keycloak application realm.",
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
    return admin_base_url, realm, client_id, client_secret


def _check_response(response: httpx.Response) -> None:
    if response.is_error:
        raise _directory_error(
            "directory_unreachable",
            (
                f"Keycloak directory request failed (HTTP {response.status_code}). "
                "Check the service-account credentials and realm-management permissions."
            ),
        )


def _json_object(response: httpx.Response) -> dict[str, Any]:
    _check_response(response)
    try:
        payload = response.json()
    except ValueError as exc:
        raise _directory_error(
            "directory_unreachable",
            "Keycloak returned an invalid directory response.",
        ) from exc
    if not isinstance(payload, dict):
        raise _directory_error(
            "directory_unreachable",
            "Keycloak returned an invalid directory response.",
        )
    return payload


def _json_list(response: httpx.Response) -> list[dict[str, Any]]:
    _check_response(response)
    try:
        payload = response.json()
    except ValueError as exc:
        raise _directory_error(
            "directory_unreachable",
            "Keycloak returned an invalid directory response.",
        ) from exc
    if not isinstance(payload, list) or any(not isinstance(item, dict) for item in payload):
        raise _directory_error(
            "directory_unreachable",
            "Keycloak returned an invalid directory response.",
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


def _user_realm_roles(
    client: httpx.Client,
    *,
    realm_admin_url: str,
    headers: dict[str, str],
    user_id: str,
    allowed_roles: tuple[str, ...],
) -> tuple[str, list[str]]:
    response = client.get(
        f"{realm_admin_url}/users/{quote(user_id, safe='')}/role-mappings/realm",
        headers=headers,
    )
    mappings = _json_list(response)
    mapped_names = {role.get("name") for role in mappings}
    roles = [role for role in allowed_roles if role in mapped_names]
    return user_id, roles


def _load_keycloak_directory(
    client: httpx.Client,
    *,
    admin_base_url: str,
    realm: str,
    client_id: str,
    client_secret: str,
) -> dict[str, Any]:
    encoded_realm = quote(realm, safe="")
    headers = _service_account_headers(
        client,
        admin_base_url=admin_base_url,
        realm=realm,
        client_id=client_id,
        client_secret=client_secret,
    )
    realm_admin_url = f"{admin_base_url}/admin/realms/{encoded_realm}"
    users = _fetch_pages(
        client,
        f"{realm_admin_url}/users",
        headers=headers,
        params={"briefRepresentation": "true"},
    )
    users_by_sub: dict[str, dict[str, Any]] = {}
    for user in users:
        sub = str(user.get("id") or "").strip()
        username = str(user.get("username") or "").strip()
        if not sub or not username:
            continue
        display_name = " ".join(
            part.strip()
            for part in (str(user.get("firstName") or ""), str(user.get("lastName") or ""))
            if part.strip()
        )
        users_by_sub[sub] = {
            "sub": sub,
            "username": username,
            "display_name": display_name,
            "email": str(user.get("email") or ""),
            "last_login": user.get("lastLogin"),
            "enabled": user.get("enabled") is True,
            "roles": [],
        }

    if users_by_sub:
        with ThreadPoolExecutor(max_workers=8) as executor:
            role_memberships = executor.map(
                lambda user_id: _user_realm_roles(
                    client,
                    realm_admin_url=realm_admin_url,
                    headers=headers,
                    user_id=user_id,
                    allowed_roles=KEYCLOAK_DIRECTORY_ROLE_NAMES,
                ),
                users_by_sub,
            )
            for sub, roles in role_memberships:
                users_by_sub[sub]["roles"] = roles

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
        "roles": list(KEYCLOAK_DIRECTORY_ROLE_NAMES),
        "teams": sorted(teams, key=str.casefold),
    }


def _service_account_headers(
    client: httpx.Client,
    *,
    admin_base_url: str,
    realm: str,
    client_id: str,
    client_secret: str,
) -> dict[str, str]:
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
        raise _directory_error(
            "directory_unreachable",
            "Keycloak did not issue a directory service-account token.",
        )
    return {"Authorization": f"Bearer {token}"}


def update_keycloak_user_roles(
    user_id: str,
    roles: list[str],
) -> dict[str, Any]:
    if not KEYCLOAK_DIRECTORY_WRITES_ENABLED:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Keycloak user writes are disabled; enable them explicitly after granting the service account role-management permissions.",
        )
    configuration = _directory_configuration(writes=True)
    if configuration is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Configure the Keycloak write service account before enabling user updates.",
        )
    allowed_roles = _ADMIN_ASSIGNABLE_ROLES
    if len(set(roles)) != len(roles) or any(role not in allowed_roles for role in roles):
        raise HTTPException(
            status_code=422,
            detail="Only the analyst and admin roles may be assigned.",
        )

    admin_base_url, realm, client_id, client_secret = configuration
    encoded_realm = quote(realm, safe="")
    encoded_user_id = quote(user_id, safe="")
    realm_admin_url = f"{admin_base_url}/admin/realms/{encoded_realm}"
    try:
        with httpx.Client(timeout=5.0) as client:
            headers = _service_account_headers(
                client,
                admin_base_url=admin_base_url,
                realm=realm,
                client_id=client_id,
                client_secret=client_secret,
            )
            user_response = client.get(
                f"{realm_admin_url}/users/{encoded_user_id}",
                headers=headers,
            )
            if user_response.status_code == 404:
                raise _directory_error(
                    "directory_user_not_found",
                    "Keycloak user not found.",
                    status_code=status.HTTP_404_NOT_FOUND,
                )
            user = _json_object(user_response)
            if user.get("id") != user_id:
                raise _directory_error(
                    "directory_user_not_found",
                    "Keycloak user not found.",
                    status_code=status.HTTP_404_NOT_FOUND,
                )

            role_representations = {
                role: _json_object(client.get(
                    f"{realm_admin_url}/roles/{quote(role, safe='')}",
                    headers=headers,
                ))
                for role in _ADMIN_ASSIGNABLE_ROLES
            }
            current_roles = _json_list(client.get(
                f"{realm_admin_url}/users/{encoded_user_id}/role-mappings/realm",
                headers=headers,
            ))
            current_by_name = {
                str(role.get("name")): role
                for role in current_roles
                if role.get("name") in allowed_roles
            }
            desired_names = set(roles)
            to_remove = [
                role
                for name, role in current_by_name.items()
                if name not in desired_names
            ]
            to_add = [
                role_representations[name]
                for name in desired_names
                if name not in current_by_name
            ]
            if "admin" in {role.get("name") for role in to_remove}:
                admin_members = _fetch_pages(
                    client,
                    f"{realm_admin_url}/roles/admin/users",
                    headers=headers,
                )
                if not any(
                    member.get("id") != user_id and member.get("enabled") is True
                    for member in admin_members
                ):
                    raise _directory_error(
                        "last_admin_guardrail",
                        "Cannot remove the last Keycloak admin role assignment.",
                        status_code=status.HTTP_409_CONFLICT,
                    )

            if to_remove:
                _check_response(client.request(
                    "DELETE",
                    f"{realm_admin_url}/users/{encoded_user_id}/role-mappings/realm",
                    headers=headers,
                    json=to_remove,
                ))
            if to_add:
                _check_response(client.post(
                    f"{realm_admin_url}/users/{encoded_user_id}/role-mappings/realm",
                    headers=headers,
                    json=to_add,
                ))
    except httpx.HTTPError as exc:
        raise _directory_error(
            "directory_unreachable",
            "Could not update the Keycloak user role mapping.",
        ) from exc

    global _directory_cache, _directory_cache_key, _directory_cache_expires_at
    with _cache_lock:
        _directory_cache = None
        _directory_cache_key = None
        _directory_cache_expires_at = 0.0
    return {
        "id": user_id,
        "username": str(user.get("username") or ""),
        "enabled": user.get("enabled") is True,
        "roles": sorted(desired_names),
        "previousRoles": sorted(current_by_name),
    }


def update_keycloak_user_enabled(user_id: str, enabled: bool) -> dict[str, Any]:
    if not KEYCLOAK_DIRECTORY_WRITES_ENABLED:
        raise _directory_error(
            "directory_write_not_configured",
            "Keycloak user writes are disabled; enable them explicitly after granting the service account user-management permissions.",
        )
    configuration = _directory_configuration(writes=True)
    if configuration is None:
        raise _directory_error(
            "directory_write_not_configured",
            "Configure the Keycloak write service account before enabling user updates.",
        )

    admin_base_url, realm, client_id, client_secret = configuration
    encoded_realm = quote(realm, safe="")
    encoded_user_id = quote(user_id, safe="")
    realm_admin_url = f"{admin_base_url}/admin/realms/{encoded_realm}"
    try:
        with httpx.Client(timeout=5.0) as client:
            headers = _service_account_headers(
                client,
                admin_base_url=admin_base_url,
                realm=realm,
                client_id=client_id,
                client_secret=client_secret,
            )
            user_url = f"{realm_admin_url}/users/{encoded_user_id}"
            response = client.get(user_url, headers=headers)
            if response.status_code == 404:
                raise _directory_error(
                    "directory_user_not_found",
                    "Keycloak user not found.",
                    status_code=status.HTTP_404_NOT_FOUND,
                )
            user = _json_object(response)
            if user.get("id") != user_id:
                raise _directory_error(
                    "directory_user_not_found",
                    "Keycloak user not found.",
                    status_code=status.HTTP_404_NOT_FOUND,
                )

            if not enabled and user.get("enabled") is True:
                roles = _json_list(client.get(
                    f"{user_url}/role-mappings/realm",
                    headers=headers,
                ))
                if "admin" in {role.get("name") for role in roles}:
                    admins = _fetch_pages(
                        client,
                        f"{realm_admin_url}/roles/admin/users",
                        headers=headers,
                    )
                    if not any(
                        member.get("id") != user_id and member.get("enabled") is True
                        for member in admins
                    ):
                        raise _directory_error(
                            "last_admin_guardrail",
                            "Cannot disable the last enabled Keycloak administrator.",
                            status_code=status.HTTP_409_CONFLICT,
                        )
                _check_response(client.post(f"{user_url}/logout", headers=headers))

            user["enabled"] = enabled
            _check_response(client.put(user_url, headers=headers, json=user))
    except httpx.HTTPError as exc:
        raise _directory_error(
            "directory_unreachable",
            "Could not update the Keycloak user's enabled state.",
        ) from exc

    _clear_directory_cache()
    return {
        "id": user_id,
        "username": str(user.get("username") or ""),
        "enabled": enabled,
    }


def _clear_directory_cache() -> None:
    global _directory_cache, _directory_cache_key, _directory_cache_expires_at
    with _cache_lock:
        _directory_cache = None
        _directory_cache_key = None
        _directory_cache_expires_at = 0.0


def _timestamp_from_epoch_millis(value: Any) -> str | None:
    if not isinstance(value, (int, float)):
        return None
    try:
        return datetime.fromtimestamp(value / 1000, timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def list_keycloak_user_sessions(users: list[dict[str, Any]]) -> list[dict[str, Any]]:
    configuration = _directory_configuration()
    if configuration is None:
        raise _directory_error(
            "directory_not_configured",
            "User directory is not configured.",
        )
    admin_base_url, realm, client_id, client_secret = configuration
    encoded_realm = quote(realm, safe="")
    realm_admin_url = f"{admin_base_url}/admin/realms/{encoded_realm}"

    try:
        with httpx.Client(timeout=5.0) as client:
            headers = _service_account_headers(
                client,
                admin_base_url=admin_base_url,
                realm=realm,
                client_id=client_id,
                client_secret=client_secret,
            )

            def fetch_user_sessions(user: dict[str, Any]) -> list[dict[str, Any]]:
                user_id = str(user["sub"])
                response = client.get(
                    f"{realm_admin_url}/users/{quote(user_id, safe='')}/sessions",
                    headers=headers,
                )
                if response.status_code in {404, 405, 501}:
                    raise _directory_error(
                        "session_management_unavailable",
                        "The configured identity directory does not provide session listing.",
                    )
                sessions = _json_list(response)
                return [
                    {
                        "id": str(item.get("id") or ""),
                        "user_id": user_id,
                        "username": str(user.get("username") or ""),
                        "client": sorted(
                            str(value)
                            for value in (item.get("clients") or {}).values()
                        ) if isinstance(item.get("clients"), dict) else [],
                        "ip_address": str(item.get("ipAddress") or ""),
                        "started_at": _timestamp_from_epoch_millis(item.get("start")),
                        "last_seen_at": _timestamp_from_epoch_millis(item.get("lastAccess")),
                    }
                    for item in sessions
                    if isinstance(item.get("id"), str) and item.get("id")
                ]

            with ThreadPoolExecutor(max_workers=8) as executor:
                pages = executor.map(fetch_user_sessions, users)
                return [item for page in pages for item in page]
    except httpx.HTTPError as exc:
        raise _directory_error(
            "directory_unreachable",
            "Could not retrieve sessions from the configured identity directory.",
        ) from exc


def revoke_keycloak_session(session_id: str) -> None:
    configuration = _directory_configuration(writes=True)
    if not KEYCLOAK_DIRECTORY_WRITES_ENABLED or configuration is None:
        raise _directory_error(
            "directory_write_not_configured",
            "Keycloak session revocation is not configured.",
        )
    admin_base_url, realm, client_id, client_secret = configuration
    realm_admin_url = f"{admin_base_url}/admin/realms/{quote(realm, safe='')}"
    try:
        with httpx.Client(timeout=5.0) as client:
            headers = _service_account_headers(
                client,
                admin_base_url=admin_base_url,
                realm=realm,
                client_id=client_id,
                client_secret=client_secret,
            )
            response = client.delete(
                f"{realm_admin_url}/sessions/{quote(session_id, safe='')}",
                headers=headers,
            )
            if response.status_code == 404:
                raise _directory_error(
                    "session_not_found",
                    "Session not found.",
                    status_code=status.HTTP_404_NOT_FOUND,
                )
            _check_response(response)
    except httpx.HTTPError as exc:
        raise _directory_error(
            "directory_unreachable",
            "Could not revoke the Keycloak session.",
        ) from exc


def revoke_keycloak_user_sessions(user_id: str) -> None:
    configuration = _directory_configuration(writes=True)
    if not KEYCLOAK_DIRECTORY_WRITES_ENABLED or configuration is None:
        raise _directory_error(
            "directory_write_not_configured",
            "Keycloak session revocation is not configured.",
        )
    admin_base_url, realm, client_id, client_secret = configuration
    realm_admin_url = f"{admin_base_url}/admin/realms/{quote(realm, safe='')}"
    user_url = f"{realm_admin_url}/users/{quote(user_id, safe='')}"
    try:
        with httpx.Client(timeout=5.0) as client:
            headers = _service_account_headers(
                client,
                admin_base_url=admin_base_url,
                realm=realm,
                client_id=client_id,
                client_secret=client_secret,
            )
            response = client.post(f"{user_url}/logout", headers=headers)
            if response.status_code == 404:
                raise _directory_error(
                    "directory_user_not_found",
                    "Keycloak user not found.",
                    status_code=status.HTTP_404_NOT_FOUND,
                )
            _check_response(response)
    except httpx.HTTPError as exc:
        raise _directory_error(
            "directory_unreachable",
            "Could not revoke the Keycloak user's sessions.",
        ) from exc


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


def require_enabled_directory_user(user_id: str) -> None:
    """Raise unless this Keycloak user ID belongs to a user who can sign in."""
    def find() -> dict[str, Any] | None:
        directory = get_keycloak_assignment_directory()
        if directory is None:
            raise _directory_error(
                "directory_not_configured",
                "User directory is not configured, so the user cannot be checked; "
                "set the Keycloak directory service-account credentials.",
            )
        return next((user for user in directory["users"] if user["sub"] == user_id), None)

    user = find()
    if user is None:
        # The user may have been created since the list was cached.
        _clear_directory_cache()
        user = find()
    if user is None:
        raise _directory_error(
            "unknown_owner", "No user has this ID.",
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        )
    if user["enabled"] is not True:
        raise _directory_error(
            "owner_disabled", "This user's account is disabled.",
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        )
