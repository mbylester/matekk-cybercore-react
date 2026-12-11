"""Operator-configured, explicit threat-intelligence feed synchronization."""
from __future__ import annotations

import asyncio
import csv
import ipaddress
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
from fastapi import HTTPException

from ..repositories import database
from .threat_intel_matching import canonicalize_indicator, clear_match_cache

_MAX_FEEDS = 20
_MAX_FEED_BYTES = 10 * 1024 * 1024
_MAX_INDICATORS_PER_SYNC = 10_000
_MAX_INDICATOR_AGE_HOURS = 24 * 365
_SUPPORTED_FORMATS = {
    "normalized_json",
    "otx_json",
    "urlhaus_csv",
    "feodo_csv",
    "malwarebazaar_json",
    "misp_json",
    "plain_text",
}
_FORMAT_AUTH_HEADERS = {
    "otx_json": "X-OTX-API-KEY",
    "misp_json": "Authorization",
    "malwarebazaar_json": "Auth-Key",
}


def _validate_config(raw_config: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_config, list) or len(raw_config) > _MAX_FEEDS:
        raise ValueError("THREAT_INTEL_FEEDS must be a JSON array with at most 20 feeds")
    configs = []
    seen_ids = set()
    for item in raw_config:
        if not isinstance(item, dict):
            raise ValueError("Each threat-intelligence feed must be an object")
        feed_id = item.get("id")
        feed_format = item.get("format")
        if (
            not isinstance(feed_id, str)
            or not feed_id
            or len(feed_id) > 64
            or not feed_id.replace("-", "").replace("_", "").isalnum()
            or feed_id in seen_ids
        ):
            raise ValueError("Feed ids must be unique alphanumeric identifiers")
        if feed_format not in _SUPPORTED_FORMATS:
            raise ValueError(f"Feed {feed_id} uses an unsupported format")
        name = item.get("name", feed_id)
        if not isinstance(name, str) or not name.strip() or len(name) > 128:
            raise ValueError(f"Feed {feed_id} requires a valid name")
        enabled = item.get("enabled", True)
        if not isinstance(enabled, bool):
            raise ValueError(f"Feed {feed_id} enabled must be a boolean")
        token_env = item.get("token_env")
        if token_env is not None and (
            not isinstance(token_env, str)
            or not token_env.replace("_", "").isalnum()
        ):
            raise ValueError(f"Feed {feed_id} token_env must be an environment variable name")
        expiry_hours = item.get("expiry_hours", 24 * 30)
        if (
            not isinstance(expiry_hours, int)
            or isinstance(expiry_hours, bool)
            or expiry_hours < 1
            or expiry_hours > _MAX_INDICATOR_AGE_HOURS
        ):
            raise ValueError(f"Feed {feed_id} expiry_hours is out of range")
        normalized = {
            "id": feed_id,
            "name": name.strip(),
            "format": feed_format,
            "enabled": enabled,
            "expiry_hours": expiry_hours,
            "confidence": item.get("confidence", 70),
            "token_env": token_env,
        }
        confidence = normalized["confidence"]
        if not isinstance(confidence, int) or isinstance(confidence, bool) or not 0 <= confidence <= 100:
            raise ValueError(f"Feed {feed_id} confidence must be between 0 and 100")
        if feed_format == "plain_text":
            path = item.get("path")
            if not isinstance(path, str) or not path.strip():
                raise ValueError(f"Feed {feed_id} plain_text format requires a path")
            normalized["path"] = path
        else:
            url = item.get("url")
            _validate_feed_url(url, feed_id)
            normalized["url"] = url
        if token_env and feed_format not in _FORMAT_AUTH_HEADERS:
            raise ValueError(f"Feed {feed_id} format does not support a token")
        seen_ids.add(feed_id)
        configs.append(normalized)
    return configs


def _validate_feed_url(url: Any, feed_id: str) -> None:
    if not isinstance(url, str) or len(url) > 2048:
        raise ValueError(f"Feed {feed_id} requires a valid HTTPS URL")
    try:
        parsed = urlsplit(url)
        _ = parsed.port
    except ValueError as exc:
        raise ValueError(f"Feed {feed_id} URL is malformed") from exc
    if parsed.scheme.casefold() != "https" or not parsed.hostname:
        raise ValueError(f"Feed {feed_id} URL must use HTTPS")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"Feed {feed_id} URL must not embed credentials")
    try:
        address = ipaddress.ip_address(parsed.hostname)
    except ValueError:
        if parsed.hostname.casefold() in {"localhost", "localhost.localdomain"}:
            raise ValueError(f"Feed {feed_id} URL must not target localhost")
    else:
        if not address.is_global:
            raise ValueError(f"Feed {feed_id} URL must not target a non-public IP")


def configured_feeds() -> list[dict[str, Any]]:
    raw = os.getenv("THREAT_INTEL_FEEDS", "[]")
    try:
        config = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=503, detail="THREAT_INTEL_FEEDS is not valid JSON") from exc
    try:
        return _validate_config(config)
    except ValueError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


def public_feed_status() -> list[dict[str, Any]]:
    states = {item["feedId"]: item for item in database.list_threat_intel_feed_states()}
    return [
        {
            "id": feed["id"],
            "name": feed["name"],
            "format": feed["format"],
            "enabled": feed["enabled"],
            "configured": (
                bool(os.getenv(feed["token_env"]))
                if feed.get("token_env")
                else True
            ),
            **states.get(feed["id"], {}),
        }
        for feed in configured_feeds()
    ]


def _parse_time(value: Any, fallback: datetime) -> datetime:
    if value is None or value == "":
        return fallback
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        parsed = datetime.fromtimestamp(value, tz=timezone.utc)
    elif isinstance(value, str):
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    else:
        raise ValueError("Indicator timestamps must be ISO dates or epoch values")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _iter_otx(payload: Any) -> list[dict[str, Any]]:
    if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
        raise ValueError("OTX response must contain a results array")
    entries = []
    for pulse in payload["results"]:
        if not isinstance(pulse, dict):
            continue
        for item in pulse.get("indicators", []):
            if isinstance(item, dict):
                entries.append(
                    {
                        "type": item.get("type"),
                        "value": item.get("indicator"),
                        "first_seen": item.get("created"),
                        "last_seen": item.get("modified"),
                    }
                )
    return entries


def _iter_urlhaus(text: str) -> list[dict[str, Any]]:
    lines = [line for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    if not lines:
        raise ValueError("URLhaus CSV is empty")
    reader = csv.DictReader(lines)
    if not reader.fieldnames or "url" not in {name.strip('"').strip() for name in reader.fieldnames}:
        raise ValueError("URLhaus CSV is missing the url column")
    return [
        {
            "type": "url",
            "value": row.get("url"),
            "first_seen": row.get("dateadded"),
        }
        for row in reader
    ]


def _iter_feodo(text: str) -> list[dict[str, Any]]:
    lines = [line for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    if not lines:
        raise ValueError("Feodo Tracker CSV is empty")
    reader = csv.DictReader(lines)
    if not reader.fieldnames:
        raise ValueError("Feodo Tracker CSV is missing a header")
    names = {name.strip('"').strip().casefold() for name in reader.fieldnames}
    if "dst_ip" not in names:
        raise ValueError("Feodo Tracker CSV is missing the dst_ip column")
    return [
        {
            "type": "ip",
            "value": row.get("dst_ip") or row.get('"dst_ip"'),
            "first_seen": row.get("first_seen_utc"),
            "last_seen": row.get("last_online"),
        }
        for row in reader
    ]


def _iter_malwarebazaar(payload: Any) -> list[dict[str, Any]]:
    if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
        raise ValueError("MalwareBazaar response must contain a data array")
    return [
        {
            "type": "sha256",
            "value": item.get("sha256_hash"),
            "first_seen": item.get("first_seen_utc"),
            "last_seen": item.get("last_seen"),
            "tags": item.get("tags") or [],
        }
        for item in payload["data"]
        if isinstance(item, dict)
    ]


def _iter_misp(payload: Any) -> list[dict[str, Any]]:
    if not isinstance(payload, dict):
        raise ValueError("MISP response must be an object")
    response = payload.get("response")
    if isinstance(response, dict):
        response = [response]
    if not isinstance(response, list):
        raise ValueError("MISP response must contain an object or array")
    entries = []
    for event in response:
        if not isinstance(event, dict):
            continue
        details = event.get("Event", event)
        if not isinstance(details, dict):
            continue
        for item in details.get("Attribute", []):
            if isinstance(item, dict):
                entries.append(
                    {
                        "type": item.get("type"),
                        "value": item.get("value"),
                        "first_seen": item.get("first_seen") or item.get("timestamp"),
                        "last_seen": item.get("last_seen"),
                        "tags": item.get("Tag") or [],
                    }
                )
    return entries


def _iter_entries(feed: dict[str, Any], content: bytes) -> list[dict[str, Any]]:
    feed_format = feed["format"]
    if feed_format == "plain_text":
        entries = []
        for line in content.decode("utf-8-sig").splitlines():
            value = line.strip()
            if not value or value.startswith("#"):
                continue
            if "://" in value:
                kind = "url"
            else:
                try:
                    ipaddress.ip_address(value)
                    kind = "ip"
                except ValueError:
                    kind = "hash" if len(value) in {32, 40, 64, 128} else "domain"
            entries.append({"type": kind, "value": value})
        return entries

    text = content.decode("utf-8-sig")
    if feed_format in {"urlhaus_csv", "feodo_csv"}:
        return _iter_urlhaus(text) if feed_format == "urlhaus_csv" else _iter_feodo(text)
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError("Feed response is not valid JSON") from exc
    if feed_format == "normalized_json":
        if isinstance(payload, dict):
            payload = payload.get("indicators")
        if not isinstance(payload, list) or not all(
            isinstance(item, dict) for item in payload
        ):
            raise ValueError("Normalized JSON feed must be an array of indicators")
        return payload
    if feed_format == "otx_json":
        return _iter_otx(payload)
    if feed_format == "malwarebazaar_json":
        return _iter_malwarebazaar(payload)
    if feed_format == "misp_json":
        return _iter_misp(payload)
    raise ValueError(f"Unsupported feed format: {feed_format}")


def _normalize_entries(
    feed: dict[str, Any], entries: list[dict[str, Any]], now: datetime
) -> tuple[list[dict[str, Any]], int]:
    original_count = len(entries)
    if len(entries) > _MAX_INDICATORS_PER_SYNC:
        entries = entries[:_MAX_INDICATORS_PER_SYNC]
    normalized = []
    rejected = original_count - len(entries)
    default_expiry = now + timedelta(hours=feed["expiry_hours"])
    for item in entries:
        kind = item.get("type") or item.get("indicator_type")
        value = item.get("value") or item.get("indicator")
        if not isinstance(kind, str) or not isinstance(value, str):
            rejected += 1
            continue
        try:
            canonical_kind, canonical_value = canonicalize_indicator(kind, value)
        except HTTPException:
            rejected += 1
            continue
        try:
            first_seen = _parse_time(item.get("first_seen"), now)
            last_seen = _parse_time(item.get("last_seen"), first_seen)
            expires_at = _parse_time(item.get("expires_at"), default_expiry)
        except (ValueError, OverflowError, OSError):
            rejected += 1
            continue
        if expires_at <= now:
            rejected += 1
            continue
        tags = item.get("tags") or []
        if not isinstance(tags, list):
            tags = [str(tags)]
        tags = [str(tag)[:128] for tag in tags[:50]]
        try:
            confidence = int(item.get("confidence", feed["confidence"]))
        except (ValueError, TypeError):
            rejected += 1
            continue
        if not 0 <= confidence <= 100:
            rejected += 1
            continue
        normalized.append(
            {
                "indicator_type": canonical_kind,
                "indicator_value": canonical_value,
                "source": feed["id"],
                "confidence": confidence,
                "first_seen": first_seen,
                "last_seen": last_seen,
                "expires_at": expires_at,
                "tags": tags,
                "context": {"feedName": feed["name"]},
            }
        )
    deduplicated = {
        (row["indicator_type"], row["indicator_value"], row["source"]): row
        for row in normalized
    }
    return list(deduplicated.values()), rejected


async def _download_feed(feed: dict[str, Any]) -> bytes:
    if feed["format"] == "plain_text":
        path = Path(feed["path"]).expanduser()
        if not path.is_file() or path.stat().st_size > _MAX_FEED_BYTES:
            raise ValueError("Configured local feed is missing or exceeds 10 MiB")
        return path.read_bytes()

    headers = {"Accept": "application/json, text/csv, text/plain"}
    token_env = feed.get("token_env")
    if token_env:
        token = os.getenv(token_env)
        if not token:
            raise ValueError(f"Required credential environment variable {token_env} is not set")
        headers[_FORMAT_AUTH_HEADERS[feed["format"]]] = token
    method = "POST" if feed["format"] in {"misp_json", "malwarebazaar_json"} else "GET"
    request_options: dict[str, Any] = {}
    if feed["format"] == "misp_json":
        request_options["json"] = {"returnFormat": "json"}
    elif feed["format"] == "malwarebazaar_json":
        request_options["data"] = {"query": "get_recent"}
    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
            async with client.stream(
                method, feed["url"], headers=headers, **request_options
            ) as response:
                if response.status_code != 200:
                    raise ValueError(f"Feed provider returned HTTP {response.status_code}")
                content_length = response.headers.get("content-length")
                if content_length and int(content_length) > _MAX_FEED_BYTES:
                    raise ValueError("Feed response exceeds 10 MiB")
                chunks = []
                total = 0
                async for chunk in response.aiter_bytes():
                    total += len(chunk)
                    if total > _MAX_FEED_BYTES:
                        raise ValueError("Feed response exceeds 10 MiB")
                    chunks.append(chunk)
                return b"".join(chunks)
    except httpx.TimeoutException as exc:
        raise ValueError("Feed provider timed out") from exc
    except httpx.RequestError as exc:
        raise ValueError("Feed provider could not be reached") from exc


async def sync_feed(feed_id: str, actor: dict[str, Any]) -> dict[str, Any]:
    feeds = configured_feeds()
    feed = next((item for item in feeds if item["id"] == feed_id), None)
    if feed is None:
        raise HTTPException(status_code=404, detail="Threat-intelligence feed is not configured")
    if not feed["enabled"]:
        raise HTTPException(status_code=409, detail="Threat-intelligence feed is disabled")
    now = datetime.now(timezone.utc)
    prior = await asyncio.to_thread(database.get_threat_intel_feed_state, feed_id)
    if prior and prior.get("lastAttemptAt"):
        previous = _parse_time(prior["lastAttemptAt"], now - timedelta(minutes=2))
        if now - previous < timedelta(minutes=1):
            raise HTTPException(status_code=429, detail="Feed synchronization is rate-limited")
    try:
        content = await _download_feed(feed)
        entries = _iter_entries(feed, content)
        normalized, rejected = _normalize_entries(feed, entries, now)
    except (ValueError, OSError, csv.Error, HTTPException) as exc:
        error = str(exc)[:256] or exc.__class__.__name__
        await asyncio.to_thread(database.record_threat_intel_feed_sync,
            feed_id, actor, now, error=error
        )
        if isinstance(exc, HTTPException):
            raise
        raise HTTPException(status_code=502, detail=f"Threat-intelligence feed sync failed: {error}") from exc
    count = await asyncio.to_thread(database.upsert_threat_intel_indicators, normalized)
    clear_match_cache()
    await asyncio.to_thread(database.record_threat_intel_feed_sync,
        feed_id, actor, now, indicator_count=count
    )
    return {
        "feedId": feed_id,
        "indicatorCount": count,
        "rejectedCount": rejected,
        "syncedAt": now.isoformat(),
    }
