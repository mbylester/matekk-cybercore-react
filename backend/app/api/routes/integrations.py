"""Threat-intelligence and response integrations kept separate from detection."""
import ipaddress
import re
from typing import Any, Literal

from fastapi import APIRouter, Depends, Header, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ...core.config import ABUSEIPDB_API_KEY
from ...core.oidc import require_analyst
from ...services.response_actions import shuffle_configuration_error
from ...services.threat_intel import lookup_abuseipdb
from ...services import safety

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
            "provider": "shuffle",
            "configured": shuffle_configuration_error() is None,
            "configurationError": shuffle_configuration_error(),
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
    request: Request = None,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
):
    source_ip = request.client.host if request and request.client else None
    return safety.request_response_action(actor, body.action, body.target, body.reason,
        body.confirmation, source_ip=source_ip, request_id=idempotency_key)
