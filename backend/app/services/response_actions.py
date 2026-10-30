"""Explicitly confirmed shuffle response-action dispatch."""
from urllib.parse import urlsplit

import httpx
from fastapi import HTTPException

from ..core.config import SHUFFLE_WEBHOOK_TOKEN, SHUFFLE_WEBHOOK_URL


def shuffle_configuration_error() -> str | None:
    if not SHUFFLE_WEBHOOK_URL:
        return "SHUFFLE_WEBHOOK_URL is not configured"
    try:
        parsed = urlsplit(SHUFFLE_WEBHOOK_URL)
        hostname = parsed.hostname
        if (
            parsed.scheme not in {"http", "https"}
            or not hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.fragment
        ):
            raise ValueError
        if parsed.scheme == "http" and hostname not in {
            "localhost",
            "127.0.0.1",
            "::1",
        }:
            raise ValueError
    except ValueError:
        return "SHUFFLE_WEBHOOK_URL must use HTTPS (or localhost HTTP) without embedded credentials"
    return None


async def dispatch_shuffle_action(
    payload: dict,
    request_id: str,
) -> int:
    configuration_error = shuffle_configuration_error()
    if configuration_error:
        raise HTTPException(status_code=503, detail=configuration_error)

    headers = {
        "Content-Type": "application/json",
        "Idempotency-Key": request_id,
    }
    if SHUFFLE_WEBHOOK_TOKEN:
        headers["Authorization"] = f"Bearer {SHUFFLE_WEBHOOK_TOKEN}"

    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
            response = await client.post(
                SHUFFLE_WEBHOOK_URL,
                json=payload,
                headers=headers,
            )
    except httpx.TimeoutException as exc:
        raise HTTPException(
            status_code=504, detail="shuffle response request timed out"
        ) from exc
    except httpx.RequestError as exc:
        raise HTTPException(
            status_code=502, detail="shuffle response request could not reach the webhook"
        ) from exc
    if response.status_code < 200 or response.status_code >= 300:
        raise HTTPException(
            status_code=502,
            detail=f"shuffle rejected the response request (HTTP {response.status_code})",
        )
    return response.status_code
