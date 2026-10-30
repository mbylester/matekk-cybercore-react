"""API-key authentication dependency."""
import hmac

from fastapi import Header, HTTPException

from .config import API_KEY, EVENT_READ_KEY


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
