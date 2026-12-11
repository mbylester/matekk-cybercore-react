"""Explicit, privacy-gated external lookups for public IP indicators."""
import asyncio
import ipaddress
from collections import OrderedDict, deque
from datetime import datetime, timedelta, timezone
import time
from threading import RLock
from typing import Any

import httpx
from fastapi import HTTPException

from ..core.config import ABUSEIPDB_API_KEY, VIRUSTOTAL_API_KEY
from ..repositories import database

ABUSEIPDB_CHECK_URL = "https://api.abuseipdb.com/api/v2/check"
VIRUSTOTAL_IP_URL = "https://www.virustotal.com/api/v3/ip_addresses"
LOOKUP_TTL = timedelta(hours=24)
EXTERNAL_RATE_LIMIT = 10
EXTERNAL_RATE_WINDOW_SECONDS = 60
_external_rate_lock = RLock()
_external_rate_hits: OrderedDict[str, deque[float]] = OrderedDict()


def _validate_public_ip(indicator: str) -> str:
    try:
        address = ipaddress.ip_address(indicator.strip())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="A valid IP address is required") from exc
    if (
        not address.is_global
        or address.is_private
        or address.is_reserved
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_unspecified
    ):
        raise HTTPException(
            status_code=422,
            detail="Private, reserved, and non-public IP indicators are never sent externally",
        )
    return str(address)


def _public_evidence(data: dict[str, Any]) -> dict[str, Any]:
    fields = (
        "isPublic",
        "ipVersion",
        "isWhitelisted",
        "countryCode",
        "usageType",
        "isp",
        "domain",
        "totalReports",
        "lastReportedAt",
    )
    return {field: data[field] for field in fields if field in data}


def _consume_external_lookup_slot(actor_sub: str) -> None:
    now = time.monotonic()
    with _external_rate_lock:
        hits = _external_rate_hits.get(actor_sub)
        if hits is None:
            hits = deque()
            _external_rate_hits[actor_sub] = hits
        while hits and now - hits[0] >= EXTERNAL_RATE_WINDOW_SECONDS:
            hits.popleft()
        if len(hits) >= EXTERNAL_RATE_LIMIT:
            raise HTTPException(
                status_code=429,
                detail="External threat-intelligence lookups are limited to 10 per minute per analyst",
            )
        hits.append(now)
        _external_rate_hits.move_to_end(actor_sub)
        while len(_external_rate_hits) > 10_000:
            _external_rate_hits.popitem(last=False)


async def lookup_abuseipdb(indicator: str, actor: dict[str, Any]) -> dict[str, Any]:
    canonical_ip = _validate_public_ip(indicator)
    if not ABUSEIPDB_API_KEY:
        raise HTTPException(
            status_code=503,
            detail="AbuseIPDB is not configured; set ABUSEIPDB_API_KEY on the backend",
        )

    now = datetime.now(timezone.utc)
    cached = await asyncio.to_thread(database.get_threat_intel_lookup, canonical_ip)
    if cached:
        expires_at = datetime.fromisoformat(cached["expiresAt"])
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        if expires_at > now:
            return {**cached, "cached": True}

    _consume_external_lookup_slot(str(actor["sub"]))
    await asyncio.to_thread(database.record_threat_intel_external_request, canonical_ip, actor)
    try:
        async with httpx.AsyncClient(timeout=8.0, follow_redirects=False) as client:
            response = await client.get(
                ABUSEIPDB_CHECK_URL,
                params={"ipAddress": canonical_ip, "maxAgeInDays": 90},
                headers={
                    "Key": ABUSEIPDB_API_KEY,
                    "Accept": "application/json",
                },
            )
    except httpx.TimeoutException as exc:
        raise HTTPException(
            status_code=504, detail="AbuseIPDB lookup timed out"
        ) from exc
    except httpx.RequestError as exc:
        raise HTTPException(
            status_code=502, detail="AbuseIPDB lookup could not reach the provider"
        ) from exc

    if response.status_code == 429:
        raise HTTPException(
            status_code=503, detail="AbuseIPDB rate limit reached; try again later"
        )
    if response.status_code in {401, 403}:
        raise HTTPException(
            status_code=503, detail="AbuseIPDB rejected the configured server credential"
        )
    if response.status_code != 200:
        raise HTTPException(
            status_code=502,
            detail=f"AbuseIPDB returned HTTP {response.status_code}",
        )

    try:
        provider_data = response.json()["data"]
        confidence = int(provider_data["abuseConfidenceScore"])
    except (ValueError, KeyError, TypeError) as exc:
        raise HTTPException(
            status_code=502, detail="AbuseIPDB returned an invalid response"
        ) from exc
    if confidence < 0 or confidence > 100:
        raise HTTPException(
            status_code=502, detail="AbuseIPDB returned an invalid confidence score"
        )

    looked_up_at = datetime.now(timezone.utc)
    result = await asyncio.to_thread(database.save_threat_intel_lookup,
        canonical_ip,
        confidence,
        looked_up_at,
        looked_up_at + LOOKUP_TTL,
        _public_evidence(provider_data),
        actor,
    )
    from .threat_intel_matching import clear_match_cache

    clear_match_cache()
    return result | {"cached": False}


def _virustotal_evidence(attributes: dict[str, Any]) -> dict[str, Any]:
    stats = attributes.get("last_analysis_stats")
    if not isinstance(stats, dict):
        raise ValueError("VirusTotal returned no analysis statistics")

    evidence: dict[str, Any] = {}
    if "reputation" in attributes:
        reputation = attributes["reputation"]
        if isinstance(reputation, bool) or not isinstance(reputation, int):
            raise ValueError("VirusTotal returned an invalid reputation value")
        evidence["reputation"] = reputation

    allowed_stats = (
        "malicious",
        "suspicious",
        "harmless",
        "undetected",
        "timeout",
        "confirmed-timeout",
        "failure",
        "type-unsupported",
    )
    normalized_stats = {}
    for key in allowed_stats:
        if key not in stats:
            continue
        value = stats[key]
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError("VirusTotal returned invalid analysis statistics")
        normalized_stats[key] = value
    evidence["lastAnalysisStats"] = normalized_stats

    for provider_key, result_key in (
        ("country", "country"),
        ("as_owner", "asOwner"),
        ("network", "network"),
        ("regional_internet_registry", "regionalInternetRegistry"),
    ):
        value = attributes.get(provider_key)
        if isinstance(value, str):
            evidence[result_key] = value[:256]

    asn = attributes.get("asn")
    if isinstance(asn, int) and not isinstance(asn, bool) and asn >= 0:
        evidence["asn"] = asn

    analysis_date = attributes.get("last_analysis_date")
    if isinstance(analysis_date, int) and not isinstance(analysis_date, bool):
        evidence["lastAnalysisDate"] = analysis_date

    tags = attributes.get("tags")
    if isinstance(tags, list):
        evidence["tags"] = [tag[:128] for tag in tags if isinstance(tag, str)][:20]
    return evidence


async def lookup_virustotal(indicator: str, actor: dict[str, Any]) -> dict[str, Any]:
    canonical_ip = _validate_public_ip(indicator)
    if not VIRUSTOTAL_API_KEY:
        raise HTTPException(
            status_code=503,
            detail="VirusTotal is not configured; set VIRUSTOTAL_API_KEY on the backend",
        )

    now = datetime.now(timezone.utc)
    cached = await asyncio.to_thread(database.get_threat_intel_lookup, canonical_ip, "VirusTotal")
    if cached:
        expires_at = datetime.fromisoformat(cached["expiresAt"])
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        if expires_at > now:
            return {**cached, "cached": True}

    _consume_external_lookup_slot(str(actor["sub"]))
    await asyncio.to_thread(database.record_threat_intel_external_request,
        canonical_ip, actor, source="VirusTotal"
    )
    try:
        async with httpx.AsyncClient(timeout=8.0, follow_redirects=False) as client:
            response = await client.get(
                f"{VIRUSTOTAL_IP_URL}/{canonical_ip}",
                headers={
                    "x-apikey": VIRUSTOTAL_API_KEY,
                    "Accept": "application/json",
                },
            )
    except httpx.TimeoutException as exc:
        raise HTTPException(status_code=504, detail="VirusTotal lookup timed out") from exc
    except httpx.RequestError as exc:
        raise HTTPException(
            status_code=502, detail="VirusTotal lookup could not reach the provider"
        ) from exc

    if response.status_code == 429:
        raise HTTPException(
            status_code=503, detail="VirusTotal rate limit reached; try again later"
        )
    if response.status_code in {401, 403}:
        raise HTTPException(
            status_code=503, detail="VirusTotal rejected the configured server credential"
        )
    if response.status_code != 200:
        raise HTTPException(
            status_code=502,
            detail=f"VirusTotal returned HTTP {response.status_code}",
        )

    try:
        attributes = response.json()["data"]["attributes"]
        if not isinstance(attributes, dict):
            raise ValueError("VirusTotal returned an invalid IP report")
        evidence = _virustotal_evidence(attributes)
    except (ValueError, KeyError, TypeError) as exc:
        raise HTTPException(
            status_code=502, detail="VirusTotal returned an invalid IP report"
        ) from exc

    looked_up_at = datetime.now(timezone.utc)
    result = await asyncio.to_thread(database.save_threat_intel_lookup,
        canonical_ip,
        None,
        looked_up_at,
        looked_up_at + LOOKUP_TTL,
        evidence,
        actor,
        source="VirusTotal",
        persist_indicator=False,
    )
    return result | {"cached": False}
