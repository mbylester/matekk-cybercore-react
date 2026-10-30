"""Threat-intelligence and response integrations kept separate from detection."""
import ipaddress
import re
import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ...core.config import ABUSEIPDB_API_KEY
from ...core.oidc import require_analyst
from ...repositories import database
from ...services.response_actions import (
    dispatch_n8n_action,
    n8n_configuration_error,
)
from ...services.threat_intel import lookup_abuseipdb

router = APIRouter()


class AbuseIPDBLookupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    indicator: str = Field(min_length=1, max_length=45)


class ResponseActionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Literal["block_ip", "isolate_host"]
    target: str = Field(min_length=1, max_length=128)
    reason: str = Field(min_length=10, max_length=1000)
    confirmation: Literal["EXECUTE"]

    @field_validator("target", mode="before")
    @classmethod
    def normalize_target(cls, value: str) -> str:
        return value.strip() if isinstance(value, str) else value

    @field_validator("reason")
    @classmethod
    def normalize_reason(cls, value: str) -> str:
        normalized = value.strip()
        if len(normalized) < 10:
            raise ValueError("reason must be at least 10 characters")
        return normalized

    @model_validator(mode="after")
    def validate_action_target(self):
        if self.action == "block_ip":
            try:
                address = ipaddress.ip_address(self.target)
            except ValueError as exc:
                raise ValueError("block_ip requires a valid IP address") from exc
            self.target = str(address)
        elif not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", self.target):
            raise ValueError("isolate_host requires a valid hostname")
        return self


@router.get("/integrations/status", dependencies=[Depends(require_analyst)])
def integrations_status():
    return {
        "threatIntel": {
            "provider": "AbuseIPDB",
            "configured": bool(ABUSEIPDB_API_KEY),
        },
        "response": {
            "provider": "n8n",
            "configured": n8n_configuration_error() is None,
            "configurationError": n8n_configuration_error(),
        },
    }


@router.post("/threat-intel/abuseipdb", dependencies=[Depends(require_analyst)])
async def enrich_public_ip(
    body: AbuseIPDBLookupRequest,
    actor: dict[str, Any] = Depends(require_analyst),
):
    return await lookup_abuseipdb(body.indicator, actor)


@router.post("/response-actions", dependencies=[Depends(require_analyst)])
async def submit_response_action(
    body: ResponseActionRequest,
    actor: dict[str, Any] = Depends(require_analyst),
):
    if body.action == "block_ip" and not database.is_alert_indicator(body.target):
        raise HTTPException(
            status_code=422,
            detail="Only IP indicators present in a recorded detection alert can be submitted",
        )
    if body.action == "isolate_host" and not database.is_managed_agent_hostname(body.target):
        raise HTTPException(
            status_code=422,
            detail="Only hosts with a registered detection agent can be submitted",
        )
    request_id = uuid.uuid4().hex
    database.record_response_action(
        actor,
        body.action,
        body.target,
        body.reason,
        "attempted",
        request_id,
    )
    payload = {
        "request_id": request_id,
        "action": body.action,
        "target": body.target,
        "reason": body.reason,
        "actor": {
            "sub": str(actor["sub"]),
            "username": str(
                actor.get("preferred_username") or actor.get("name") or actor["sub"]
            ),
        },
        "confirmation": "EXECUTE",
    }
    try:
        provider_status = await dispatch_n8n_action(payload, request_id)
    except HTTPException:
        database.record_response_action(
            actor,
            body.action,
            body.target,
            body.reason,
            "unconfirmed",
            request_id,
        )
        raise

    database.record_response_action(
        actor,
        body.action,
        body.target,
        body.reason,
        "accepted_by_n8n",
        request_id,
        provider_status,
    )
    return {
        "requestId": request_id,
        "provider": "n8n",
        "status": "submitted",
        "providerStatus": provider_status,
        "message": "n8n accepted the webhook request. Verify the workflow run and target state in n8n.",
    }
