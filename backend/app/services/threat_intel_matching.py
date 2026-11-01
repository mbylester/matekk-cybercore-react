"""Canonicalize event indicators and match them against the local TI store."""
from __future__ import annotations

from collections import OrderedDict
from datetime import datetime, timedelta, timezone
import ipaddress
import re
from threading import RLock
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from fastapi import HTTPException

from ..repositories import database

_CACHE_TTL = timedelta(seconds=60)
_CACHE_MAX_ITEMS = 100_000
_cache_lock = RLock()
_match_cache: OrderedDict[
    tuple[str, str], tuple[datetime, list[dict[str, Any]]]
] = OrderedDict()
_HASH_RE = re.compile(
    r"(?i)\b(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|[a-f0-9]{128})\b"
)
_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_TRAILING_URL_PUNCTUATION = ".,;:!?)\"]}"
_IP_FIELDS = {
    "ip",
    "ipaddress",
    "sourceip",
    "srcip",
    "sourceaddress",
    "sourcenetworkaddress",
    "destinationip",
    "dstip",
    "destinationaddress",
    "destinationnetworkaddress",
    "clientip",
    "remoteip",
}
_DOMAIN_FIELDS = {
    "domain",
    "fqdn",
    "queryname",
    "dnsqueryname",
    "destinationdomain",
    "destinationhostname",
    "querieddomain",
}
_URL_FIELDS = {"url", "uri", "requesturl", "destinationurl", "httpurl"}
_HASH_FIELDS = {"hash", "hashes", "md5", "sha1", "sha256", "sha512"}
_TYPE_ALIASES = {
    "ip": "ip",
    "ipv4": "ip",
    "ipv6": "ip",
    "ip-src": "ip",
    "ip-dst": "ip",
    "ip-src|port": "ip",
    "ip-dst|port": "ip",
    "domain": "domain",
    "hostname": "domain",
    "fqdn": "domain",
    "url": "url",
    "uri": "url",
    "hash": "hash",
    "md5": "hash",
    "sha1": "hash",
    "sha256": "hash",
    "sha512": "hash",
    "filehash-md5": "hash",
    "filehash-sha1": "hash",
    "filehash-sha256": "hash",
    "filehash-sha512": "hash",
    "filename|md5": "hash",
    "filename|sha1": "hash",
    "filename|sha256": "hash",
    "filename|sha512": "hash",
}


def _field_key(value: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value).casefold())


def canonicalize_indicator(indicator_type: str, value: str) -> tuple[str, str]:
    selected_type = _TYPE_ALIASES.get(str(indicator_type).casefold())
    if selected_type is None or not isinstance(value, str):
        raise HTTPException(
            status_code=422, detail="Unsupported threat-intelligence indicator"
        )
    candidate = value.strip()
    if not candidate or len(candidate) > 2048 or any(ord(char) < 32 for char in candidate):
        raise HTTPException(
            status_code=422, detail="Invalid threat-intelligence indicator"
        )
    if str(indicator_type).casefold() in {"ip-src|port", "ip-dst|port"}:
        candidate = candidate.split("|", 1)[0].strip()

    if selected_type == "ip":
        try:
            return selected_type, str(ipaddress.ip_address(candidate))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="Invalid IP indicator") from exc

    if selected_type == "domain":
        if candidate.endswith("."):
            candidate = candidate[:-1]
        try:
            canonical = candidate.encode("idna").decode("ascii").casefold()
        except UnicodeError as exc:
            raise HTTPException(status_code=422, detail="Invalid domain indicator") from exc
        if (
            len(canonical) > 253
            or "." not in canonical
            or any(
                not label
                or len(label) > 63
                or label.startswith("-")
                or label.endswith("-")
                or not re.fullmatch(r"[a-z0-9-]+", label)
                for label in canonical.split(".")
            )
        ):
            raise HTTPException(status_code=422, detail="Invalid domain indicator")
        return selected_type, canonical

    if selected_type == "url":
        try:
            parsed = urlsplit(candidate)
            host = parsed.hostname
            if parsed.scheme.casefold() not in {"http", "https"} or not host:
                raise ValueError("URL must have an HTTP(S) scheme and host")
            if parsed.username is not None or parsed.password is not None:
                raise ValueError("URL credentials are not allowed")
            try:
                address = ipaddress.ip_address(host)
                canonical_host = f"[{address}]" if address.version == 6 else str(address)
            except ValueError:
                _, canonical_host = canonicalize_indicator("domain", host)
            port = parsed.port
            if port and not (
                (parsed.scheme.casefold() == "http" and port == 80)
                or (parsed.scheme.casefold() == "https" and port == 443)
            ):
                canonical_host = f"{canonical_host}:{port}"
            canonical = urlunsplit(
                (
                    parsed.scheme.casefold(),
                    canonical_host,
                    parsed.path or "/",
                    parsed.query,
                    "",
                )
            )
        except (ValueError, UnicodeError) as exc:
            raise HTTPException(status_code=422, detail="Invalid URL indicator") from exc
        return selected_type, canonical

    normalized_hash = candidate.casefold()
    if not re.fullmatch(
        r"(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|[a-f0-9]{128})",
        normalized_hash,
    ):
        raise HTTPException(
            status_code=422,
            detail="Hash indicators must be MD5, SHA-1, SHA-256, or SHA-512",
        )
    return selected_type, normalized_hash


def _add_candidate(candidates: set[tuple[str, str]], kind: str, value: Any) -> None:
    if not isinstance(value, str):
        return
    try:
        canonical_kind, canonical_value = canonicalize_indicator(kind, value)
    except HTTPException:
        return
    candidates.add((canonical_kind, canonical_value))


def extract_event_indicators(event: Any) -> list[tuple[str, str]]:
    candidates: set[tuple[str, str]] = set()
    fields = getattr(event, "fields", None)
    if not isinstance(fields, dict):
        fields = {}

    _add_candidate(candidates, "ip", getattr(event, "src_ip", None))
    _add_candidate(candidates, "ip", getattr(event, "dst_ip", None))
    _add_candidate(candidates, "url", getattr(event, "url", None))
    _add_candidate(candidates, "hash", getattr(event, "hash", None))

    for key, value in fields.items():
        normalized_key = _field_key(key)
        values = value if isinstance(value, list) else [value]
        for item in values:
            if normalized_key in _IP_FIELDS:
                _add_candidate(candidates, "ip", item)
            elif normalized_key in _DOMAIN_FIELDS:
                _add_candidate(candidates, "domain", item)
            elif normalized_key in _URL_FIELDS:
                _add_candidate(candidates, "url", item)
                if isinstance(item, str):
                    _add_url_host(candidates, item)
            elif normalized_key in _HASH_FIELDS and isinstance(item, str):
                hashes = _HASH_RE.findall(item)
                for digest in hashes:
                    _add_candidate(candidates, "hash", digest)

    message = str(getattr(event, "log", "") or "")
    for match in _URL_RE.findall(message):
        url = match.rstrip(_TRAILING_URL_PUNCTUATION)
        _add_candidate(candidates, "url", url)
        _add_url_host(candidates, url)
    for digest in _HASH_RE.findall(message):
        _add_candidate(candidates, "hash", digest)
    return sorted(candidates)


def _add_url_host(candidates: set[tuple[str, str]], value: str) -> None:
    try:
        host = urlsplit(value).hostname
    except ValueError:
        return
    if not host:
        return
    try:
        ipaddress.ip_address(host)
    except ValueError:
        _add_candidate(candidates, "domain", host)
    else:
        _add_candidate(candidates, "ip", host)


def clear_match_cache() -> None:
    with _cache_lock:
        _match_cache.clear()


def match_indicators(indicators: list[tuple[str, str]]) -> list[dict[str, Any]]:
    if not indicators:
        return []
    now = datetime.now(timezone.utc)
    unique = list(dict.fromkeys(indicators))[:100]
    cached: dict[tuple[str, str], list[dict[str, Any]]] = {}
    missing: list[tuple[str, str]] = []
    with _cache_lock:
        for indicator in unique:
            entry = _match_cache.get(indicator)
            if entry is not None and entry[0] > now:
                cached[indicator] = entry[1]
                _match_cache.move_to_end(indicator)
            else:
                if entry is not None:
                    del _match_cache[indicator]
                missing.append(indicator)

    if missing:
        found = database.lookup_threat_intel_indicators(missing, now)
        by_indicator: dict[tuple[str, str], list[dict[str, Any]]] = {
            indicator: [] for indicator in missing
        }
        for match in found:
            by_indicator.setdefault((match["type"], match["value"]), []).append(match)
        with _cache_lock:
            for indicator in missing:
                results = by_indicator.get(indicator, [])
                cache_until = now + _CACHE_TTL
                expiries = [
                    datetime.fromisoformat(item["expiresAt"])
                    for item in results
                    if item.get("expiresAt")
                ]
                if expiries:
                    earliest = min(
                        expiry.replace(tzinfo=timezone.utc)
                        if expiry.tzinfo is None
                        else expiry
                        for expiry in expiries
                    )
                    cache_until = min(cache_until, earliest)
                _match_cache[indicator] = (cache_until, results)
                _match_cache.move_to_end(indicator)
                cached[indicator] = results
            while len(_match_cache) > _CACHE_MAX_ITEMS:
                _match_cache.popitem(last=False)

    return [
        match
        for indicator in unique
        for match in cached.get(indicator, [])
    ]


def match_event_indicators(event: Any) -> list[dict[str, Any]]:
    return match_indicators(extract_event_indicators(event))
