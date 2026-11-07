"""API-key authentication dependency."""
import hmac

from fastapi import Header, HTTPException

from .config import API_KEY


def require_key(x_api_key: str = Header(default="")):
    if not API_KEY:
        raise HTTPException(503, "SIEM_KEY is not configured")
    if not hmac.compare_digest(x_api_key, API_KEY):
        raise HTTPException(401, "invalid api key")