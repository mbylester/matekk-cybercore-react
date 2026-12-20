"""API-key authentication dependency."""
import hmac

from fastapi import Header, HTTPException, Request

from .config import ALLOW_LEGACY_AGENT_KEY, API_KEY, EVENT_READ_KEY


def require_key(x_api_key: str = Header(default="")):
    if not API_KEY:
        raise HTTPException(503, "SIEM_KEY is not configured")
    if not hmac.compare_digest(x_api_key, API_KEY):
        raise HTTPException(401, "invalid api key")


def require_event_read_key(x_event_read_key: str = Header(default="")):
    """Protect retained raw event access with a secret separate from agents."""
    if not EVENT_READ_KEY:
        raise HTTPException(503, "EVENT_READ_KEY is not configured")
    if not hmac.compare_digest(x_event_read_key, EVENT_READ_KEY):
        raise HTTPException(401, "invalid event read key")


def require_agent_key(request: Request, x_api_key: str = Header(default=""), x_agent_key: str = Header(default=""), authorization: str = Header(default="")):
    """Authenticate enrolled agents, with SIEM key compatibility for migration."""
    from ..repositories import database
    candidate = x_agent_key
    if not candidate and authorization.lower().startswith("bearer "):
        candidate = authorization[7:].strip()
    identity = database.authenticate_agent_token(candidate, request.client.host if request.client else None)
    if identity:
        return identity
    if not ALLOW_LEGACY_AGENT_KEY:
        raise HTTPException(401, "an enrolled per-agent key is required")
    if not API_KEY:
        raise HTTPException(503, "SIEM_KEY is not configured")
    if not hmac.compare_digest(x_api_key or candidate, API_KEY):
        raise HTTPException(401, "invalid agent key")
    return {"hostname": "", "per_agent": False, "agent_id": ""}
