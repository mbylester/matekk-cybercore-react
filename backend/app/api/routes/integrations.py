"""Threat-intelligence and response integrations kept separate from detection."""
import asyncio
import ipaddress
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ...core.config import ABUSEIPDB_API_KEY, VIRUSTOTAL_API_KEY
from ...core.oidc import require_analyst, require_scoped_analyst, require_scoped_viewer
from ...repositories import database
from ...services.response_actions import shuffle_configuration_error
from ...services.threat_intel import lookup_abuseipdb, lookup_virustotal
from ...services.threat_intel_feeds import public_feed_status, sync_feed
from ...services.threat_intel_matching import canonicalize_indicator, clear_match_cache
from ...services import safety

router = APIRouter()


class PublicIPLookupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    indicator: str = Field(min_length=1, max_length=45)


class ThreatIntelIndicatorRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["ip", "domain", "url", "hash"]
    value: str = Field(min_length=1, max_length=2048)
    confidence: int = Field(default=50, ge=0, le=100)
    expires_at: datetime | None = None
    tags: list[str] = Field(default_factory=list, max_length=50)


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


@router.get("/integrations/status", dependencies=[Depends(require_scoped_viewer)])
def integrations_status():
    return {
        "threatIntel": {
            "provider": "AbuseIPDB",
            "configured": bool(ABUSEIPDB_API_KEY),
            "providers": {
                "abuseipdb": {"configured": bool(ABUSEIPDB_API_KEY)},
                "virustotal": {"configured": bool(VIRUSTOTAL_API_KEY)},
            },
        },
        "response": {
            "provider": "shuffle",
            "configured": shuffle_configuration_error() is None,
            "configurationError": shuffle_configuration_error(),
        },
    }


@router.post("/threat-intel/abuseipdb", dependencies=[Depends(require_scoped_analyst)])
async def enrich_public_ip(
    body: PublicIPLookupRequest,
    actor: dict[str, Any] = Depends(require_scoped_analyst),
):
    return await lookup_abuseipdb(body.indicator, actor)


@router.post("/threat-intel/virustotal", dependencies=[Depends(require_scoped_analyst)])
async def enrich_public_ip_virustotal(
    body: PublicIPLookupRequest,
    actor: dict[str, Any] = Depends(require_scoped_analyst),
):
    return await lookup_virustotal(body.indicator, actor)


@router.get("/threat-intel/feeds", dependencies=[Depends(require_scoped_viewer)])
def list_threat_intel_feeds():
    return public_feed_status()


@router.post("/threat-intel/feeds/{feed_id}/sync", dependencies=[Depends(require_scoped_analyst)])
async def synchronize_threat_intel_feed(
    feed_id: str,
    actor: dict[str, Any] = Depends(require_scoped_analyst),
):
    return await sync_feed(feed_id, actor)


@router.get("/threat-intel/indicators", dependencies=[Depends(require_scoped_viewer)])
def list_threat_intel_indicators(
    indicator_type: Literal["ip", "domain", "url", "hash"] | None = None,
    limit: int = 100,
):
    return database.list_threat_intel_indicators(indicator_type, limit)


@router.post("/threat-intel/indicators", dependencies=[Depends(require_scoped_analyst)])
def add_threat_intel_indicator(
    body: ThreatIntelIndicatorRequest,
    actor: dict[str, Any] = Depends(require_scoped_analyst),
):
    indicator_type, indicator_value = canonicalize_indicator(body.type, body.value)
    now = datetime.now(timezone.utc)
    expires_at = body.expires_at or now + timedelta(hours=24)
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at <= now or expires_at > now + timedelta(days=365):
        raise HTTPException(
            status_code=422,
            detail="Indicator expiry must be in the future and no more than 365 days away",
        )
    tags = [tag.strip()[:128] for tag in body.tags if tag.strip()]
    item = {
        "indicator_type": indicator_type,
        "indicator_value": indicator_value,
        "source": "analyst_manual",
        "confidence": body.confidence,
        "first_seen": now,
        "last_seen": now,
        "expires_at": expires_at,
        "tags": tags,
        "context": None,
    }
    database.upsert_threat_intel_indicators([item], actor=actor)
    clear_match_cache()
    return {
        "type": indicator_type,
        "value": indicator_value,
        "source": item["source"],
        "confidence": body.confidence,
        "expiresAt": expires_at.isoformat(),
    }


@router.post("/response-actions", dependencies=[Depends(require_scoped_analyst)])
async def submit_response_action(
    body: ResponseActionRequest,
    actor: dict[str, Any] = Depends(require_scoped_analyst),
    request: Request = None,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
):
    source_ip = request.client.host if request and request.client else None
    return await asyncio.to_thread(safety.request_response_action, actor, body.action, body.target, body.reason,
        body.confirmation, source_ip=source_ip, request_id=idempotency_key)
