"""Explicitly confirmed n8n response-action dispatch."""
from urllib.parse import urlsplit

import httpx
from fastapi import HTTPException

from ..core.config import N8N_WEBHOOK_TOKEN, N8N_WEBHOOK_URL


def n8n_configuration_error() -> str | None:
    if not N8N_WEBHOOK_URL:
        return "N8N_WEBHOOK_URL is not configured"
    try:
        parsed = urlsplit(N8N_WEBHOOK_URL)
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
        return "N8N_WEBHOOK_URL must use HTTPS (or localhost HTTP) without embedded credentials"
    return None


async def dispatch_n8n_action(
    payload: dict,
    request_id: str,
) -> int:
    configuration_error = n8n_configuration_error()
    if configuration_error:
        raise HTTPException(status_code=503, detail=configuration_error)

    headers = {
        "Content-Type": "application/json",
        "Idempotency-Key": request_id,
    }
    if N8N_WEBHOOK_TOKEN:
        headers["Authorization"] = f"Bearer {N8N_WEBHOOK_TOKEN}"

    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
            response = await client.post(
                N8N_WEBHOOK_URL,
                json=payload,
                headers=headers,
            )
    except httpx.TimeoutException as exc:
        raise HTTPException(
            status_code=504, detail="n8n response request timed out"
        ) from exc
    except httpx.RequestError as exc:
        raise HTTPException(
            status_code=502, detail="n8n response request could not reach the webhook"
        ) from exc
    if response.status_code < 200 or response.status_code >= 300:
        raise HTTPException(
            status_code=502,
            detail=f"n8n rejected the response request (HTTP {response.status_code})",
        )
    return response.status_code
