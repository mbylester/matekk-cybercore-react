"""Administration APIs backed by the configured identity directory."""
from collections import defaultdict, deque
from threading import Lock
from time import monotonic
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field, StrictBool, model_validator
from redis.exceptions import RedisError

from ...core.identity_directory import (
    get_keycloak_assignment_directory,
    list_keycloak_user_sessions,
    revoke_keycloak_session,
    revoke_keycloak_user_sessions,
    update_keycloak_user_enabled,
    update_keycloak_user_roles,
)
from ...core.oidc import require_admin, require_viewer
from ...core.rate_limit import client_identity
from ...queue.redis_stream import (
    REDIS_EVENT_QUEUE_ENABLED,
    dead_letter_counts,
    replay_dead_letters,
)
from ...repositories import database
from ...services.entity_evidence_redaction import redact_sensitive_text

router = APIRouter()
_bearer_scheme = HTTPBearer(auto_error=False)
_ADMIN_RATE_LIMIT = 120
_ADMIN_RATE_WINDOW_SECONDS = 60
_admin_rate_lock = Lock()
_admin_request_times: dict[str, deque[float]] = defaultdict(deque)
_ASSIGNABLE_ROLES = ("analyst", "admin")


class AdminUserUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    roles: list[str] | None = Field(default=None, max_length=2)
    enabled: StrictBool | None = None

    @model_validator(mode="after")
    def validate_changes(self):
        if not self.model_fields_set:
            raise ValueError("Provide roles or enabled to update.")
        if "roles" in self.model_fields_set and self.roles is None:
            raise ValueError("roles cannot be null.")
        if "enabled" in self.model_fields_set and self.enabled is None:
            raise ValueError("enabled cannot be null.")
        if self.roles is not None and len(set(self.roles)) != len(self.roles):
            raise ValueError("roles cannot contain duplicates.")
        return self


class DeadLetterReplay(BaseModel):
    model_config = ConfigDict(extra="forbid")

    limit: int = Field(default=100, ge=1, le=1000)


def _redact(value: Any) -> Any:
    if isinstance(value, str):
        return redact_sensitive_text(value)[0]
    return value


def _audit(
    actor: dict[str, Any],
    action: str,
    target: str,
    outcome: str,
    details: dict[str, Any] | None = None,
) -> None:
    database.record_audit_event(
        "admin",
        target or "admin",
        action,
        actor,
        {"outcome": outcome, **(details or {})},
    )


def _anonymous_actor() -> dict[str, str]:
    return {"sub": "unknown", "preferred_username": "unknown"}


def _enforce_rate_limit(request: Request) -> None:
    now = monotonic()
    client = client_identity(request)
    with _admin_rate_lock:
        events = _admin_request_times[client]
        cutoff = now - _ADMIN_RATE_WINDOW_SECONDS
        while events and events[0] <= cutoff:
            events.popleft()
        if len(events) >= _ADMIN_RATE_LIMIT:
            raise HTTPException(
                status_code=429,
                detail={
                    "code": "admin_rate_limited",
                    "detail": "Administration request limit exceeded; retry shortly.",
                },
                headers={"Retry-After": str(_ADMIN_RATE_WINDOW_SECONDS)},
            )
        events.append(now)


def require_admin_access(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
) -> dict[str, Any]:
    target = str(
        request.path_params.get("user_id")
        or request.path_params.get("session_id")
        or request.path_params.get("key_id")
        or request.url.path
    )
    try:
        _enforce_rate_limit(request)
    except HTTPException as exc:
        detail = exc.detail if isinstance(exc.detail, dict) else {}
        _audit(
            _anonymous_actor(),
            "admin_access_denied",
            target,
            "failed",
            {
                "method": request.method,
                "status": exc.status_code,
                "code": detail.get("code") or "request_failed",
            },
        )
        raise

    try:
        # Identify the caller first so a denied viewer is audited by name.
        actor = require_viewer(credentials)
    except HTTPException as exc:
        _audit(
            _anonymous_actor(),
            "admin_access_denied",
            target,
            "failed",
            {"method": request.method, "status": exc.status_code},
        )
        raise

    request.state.admin_actor = actor
    try:
        return require_admin(actor)
    except HTTPException as exc:
        _audit(
            actor,
            "admin_access_denied",
            target,
            "failed",
            {"method": request.method, "status": exc.status_code},
        )
        raise


def _record_failure(
    actor: dict[str, Any],
    action: str,
    target: str,
    exc: HTTPException,
) -> None:
    detail = exc.detail if isinstance(exc.detail, dict) else {}
    _audit(
        actor,
        action,
        target,
        "failed",
        {
            "status": exc.status_code,
            "code": detail.get("code") or "request_failed",
        },
    )


@router.get("/admin/users")
def list_admin_users(
    search: str = Query(default="", max_length=256),
    role: Literal["analyst", "admin"] | None = None,
    enabled: bool | None = None,
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=1_000_000),
    _actor: dict[str, Any] = Depends(require_admin_access),
):
    directory = get_keycloak_assignment_directory()
    if directory is None:
        return JSONResponse(
            status_code=503,
            content={
                "code": "directory_not_configured",
                "detail": "User directory is not configured; set the Keycloak directory service-account credentials.",
            },
        )

    needle = search.strip().casefold()
    users = []
    for user in directory.get("users", []):
        roles = [item for item in user.get("roles", []) if item in _ASSIGNABLE_ROLES]
        if role and role not in roles:
            continue
        if enabled is not None and user.get("enabled") is not enabled:
            continue
        if needle and not any(
            needle in str(user.get(field) or "").casefold()
            for field in ("username", "display_name", "email")
        ):
            continue
        users.append({
            "id": str(user["sub"]),
            "sub": str(user["sub"]),
            "username": _redact(str(user.get("username") or "")),
            "display_name": _redact(str(user.get("display_name") or "")),
            "email": _redact(str(user.get("email") or "")),
            "last_login": _redact(user.get("last_login")),
            "enabled": user.get("enabled") is True,
            "roles": roles,
        })

    return {
        "users": users[offset:offset + limit],
        "roles": list(_ASSIGNABLE_ROLES),
        "total": len(users),
        "limit": limit,
        "offset": offset,
        "mode": "live",
    }


@router.patch("/admin/users/{user_id}")
def update_admin_user(
    user_id: str = Path(min_length=1, max_length=128),
    body: AdminUserUpdate = ...,
    actor: dict[str, Any] = Depends(require_admin_access),
):
    if body.roles is not None and any(role not in _ASSIGNABLE_ROLES for role in body.roles):
        exc = HTTPException(
            status_code=422,
            detail={
                "code": "invalid_role",
                "detail": "Only the analyst and admin roles may be assigned.",
            },
        )
        _record_failure(actor, "admin_user_update_denied", user_id, exc)
        raise exc
    if user_id == str(actor.get("sub")) and body.roles is not None:
        exc = HTTPException(
            status_code=409,
            detail={
                "code": "self_role_change",
                "detail": "Administrators cannot change their own roles.",
            },
        )
        _record_failure(actor, "admin_user_update_denied", user_id, exc)
        raise exc
    if user_id == str(actor.get("sub")) and body.enabled is False:
        exc = HTTPException(
            status_code=409,
            detail={
                "code": "self_disable",
                "detail": "Administrators cannot disable their own account.",
            },
        )
        _record_failure(actor, "admin_user_update_denied", user_id, exc)
        raise exc

    result: dict[str, Any] = {"id": user_id}
    try:
        with database.identity_role_write_lock():
            if body.roles is not None:
                updated_roles = update_keycloak_user_roles(user_id, body.roles)
                result.update(updated_roles)
                _audit(
                    actor,
                    "admin_user_roles_updated",
                    user_id,
                    "success",
                    {
                        "roles": updated_roles.get("roles", []),
                        "previousRoles": updated_roles.get("previousRoles", []),
                    },
                )
            if body.enabled is not None:
                updated_enabled = update_keycloak_user_enabled(user_id, body.enabled)
                result.update(updated_enabled)
                paused = {"saved_searches": 0, "report_schedules": 0}
                if body.enabled is False:
                    paused = database.pause_user_schedules(user_id)
                _audit(
                    actor,
                    "admin_user_enabled_updated",
                    user_id,
                    "success",
                    {
                        "enabled": body.enabled,
                        "sessionsRevoked": body.enabled is False,
                        "savedSearchSchedulesPaused": paused["saved_searches"],
                        "reportSchedulesPaused": paused["report_schedules"],
                    },
                )
    except database.IdentityRoleWriteLockTimeout as exc:
        timeout = HTTPException(
            status_code=503,
            detail={
                "code": "admin_write_busy",
                "detail": "Another administrator update is still in progress; retry shortly.",
            },
        )
        _record_failure(actor, "admin_user_update_failed", user_id, timeout)
        raise timeout from exc
    except HTTPException as exc:
        _record_failure(actor, "admin_user_update_failed", user_id, exc)
        raise
    result["mode"] = "live"
    return result


@router.get("/admin/api-keys")
def list_admin_api_keys(actor: dict[str, Any] = Depends(require_admin_access)):
    return JSONResponse(
        status_code=503,
        content={
            "code": "api_key_management_unavailable",
            "detail": "This deployment uses a single process-wide API key and has no per-user key store.",
            "items": [],
            "available": False,
        },
    )


@router.delete("/admin/api-keys/{key_id}")
def revoke_admin_api_key(
    key_id: str = Path(min_length=1, max_length=128),
    actor: dict[str, Any] = Depends(require_admin_access),
):
    exc = HTTPException(
        status_code=503,
        detail={
            "code": "api_key_management_unavailable",
            "detail": "This deployment has no per-user API-key store to revoke from.",
        },
    )
    _record_failure(actor, "admin_api_key_revoke_failed", key_id, exc)
    raise exc


def _redis_unavailable(exc: Exception) -> HTTPException:
    return HTTPException(
        status_code=503,
        detail={
            "code": "event_queue_unavailable",
            "detail": f"The event queue could not be reached ({type(exc).__name__}).",
        },
    )


@router.get("/admin/dead-letters")
def get_dead_letters(actor: dict[str, Any] = Depends(require_admin_access)):
    """Count the event batches that ran out of retries."""
    try:
        counts = dead_letter_counts()
    except RedisError as exc:
        raise _redis_unavailable(exc) from exc
    return {
        "count": sum(counts.values()),
        "queues": [{"name": name, "count": count} for name, count in counts.items()],
    }


@router.post("/admin/dead-letters/replay")
def replay_admin_dead_letters(
    payload: DeadLetterReplay | None = None,
    actor: dict[str, Any] = Depends(require_admin_access),
):
    """Send the oldest dead-lettered event batches back through processing."""
    if not REDIS_EVENT_QUEUE_ENABLED:
        raise HTTPException(
            status_code=409,
            detail={
                "code": "event_queue_disabled",
                "detail": "Replay needs the event queue, which is disabled.",
            },
        )
    try:
        result = replay_dead_letters((payload or DeadLetterReplay()).limit)
    except RedisError as exc:
        unavailable = _redis_unavailable(exc)
        _record_failure(actor, "dead_letters_replay_failed", "events", unavailable)
        raise unavailable from exc
    _audit(actor, "dead_letters_replayed", "events", "success", result)
    return result


@router.get("/admin/sessions")
def list_admin_sessions(
    search: str = Query(default="", max_length=256),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=1_000_000),
    actor: dict[str, Any] = Depends(require_admin_access),
):
    directory = get_keycloak_assignment_directory()
    if directory is None:
        return JSONResponse(
            status_code=503,
            content={
                "code": "directory_not_configured",
                "detail": "User directory is not configured; session management is unavailable.",
            },
        )
    try:
        sessions = list_keycloak_user_sessions(directory.get("users", []))
    except HTTPException as exc:
        _record_failure(actor, "admin_sessions_list_failed", "sessions", exc)
        raise

    needle = search.strip().casefold()
    if needle:
        sessions = [
            item
            for item in sessions
            if needle in str(item.get("username") or "").casefold()
            or needle in str(item.get("ip_address") or "").casefold()
            or any(needle in client.casefold() for client in item.get("client", []))
        ]
    return {
        "items": sessions[offset:offset + limit],
        "total": len(sessions),
        "limit": limit,
        "offset": offset,
        "mode": "live",
    }


@router.delete("/admin/sessions/{session_id}")
def revoke_admin_session(
    session_id: str = Path(min_length=1, max_length=255),
    actor: dict[str, Any] = Depends(require_admin_access),
):
    try:
        revoke_keycloak_session(session_id)
    except HTTPException as exc:
        _record_failure(actor, "admin_session_revoke_failed", session_id, exc)
        raise
    _audit(actor, "admin_session_revoked", session_id, "success")
    return {"id": session_id, "revoked": True, "mode": "live"}


@router.delete("/admin/users/{user_id}/sessions")
def revoke_admin_user_sessions(
    user_id: str = Path(min_length=1, max_length=128),
    actor: dict[str, Any] = Depends(require_admin_access),
):
    try:
        revoke_keycloak_user_sessions(user_id)
    except HTTPException as exc:
        _record_failure(actor, "admin_user_sessions_revoke_failed", user_id, exc)
        raise
    _audit(actor, "admin_user_sessions_revoked", user_id, "success")
    return {"user_id": user_id, "revoked": True, "mode": "live"}
