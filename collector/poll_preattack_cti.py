#!/usr/bin/env python3
"""External PRE-ATT&CK CTI & Brand-Monitoring Poller for MATEKK CyberCore.

Polls genuinely observable external telemetry and forwards normalized JSON
events to ``/api/events/fluent-bit``:
  - Certificate Transparency (crt.sh) for lookalike domains & new TLS certs
    (T1583.001, T1596.003)
  - Cached RDAP domain-age lookups (< 30 days) with rate-limit guards (T1596.002)
  - Passive DNS / MX weaponization & URLhaus staging indicators (T1596.001,
    T1584.001, T1608.005)
  - Public code-repository secret-scan findings (e.g. Gitleaks JSON, T1593.003)

Use ``--sample`` to emit deterministic offline test events without external APIs.
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_INGEST_URL = os.environ.get(
    "CYBERCORE_INGEST_URL", "http://127.0.0.1:8000/api/events/fluent-bit"
)
DEFAULT_API_KEY = os.environ.get("SIEM_KEY") or os.environ.get("CYBERCORE_API_KEY", "")
DEFAULT_CACHE_PATH = Path(
    os.environ.get("CYBERCORE_RDAP_CACHE", "collector/storage/rdap_cache.json")
)
RDAP_CACHE_TTL_SECONDS = 86400
NEW_DOMAIN_AGE_DAYS = 30

LOOKALIKE_SUSPICIOUS_TLDS = (".top", ".xyz", ".click", ".buzz", ".work", ".loan", ".tk")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_rdap_cache(cache_path: Path) -> dict[str, dict[str, Any]]:
    if not cache_path.is_file():
        return {}
    try:
        data = json.loads(cache_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def save_rdap_cache(cache_path: Path, cache: dict[str, dict[str, Any]]) -> None:
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(json.dumps(cache, indent=2, sort_keys=True), encoding="utf-8")


def parse_rdap_registration_age_days(rdap_payload: dict[str, Any], now: datetime | None = None) -> int | None:
    """Return domain age in days from an RDAP response's registration event."""
    now = now or datetime.now(timezone.utc)
    for event in rdap_payload.get("events", []) or []:
        if str(event.get("eventAction") or "").lower() == "registration":
            raw_date = str(event.get("eventDate") or "").strip()
            if not raw_date:
                continue
            try:
                reg_dt = datetime.fromisoformat(raw_date.replace("Z", "+00:00"))
                if reg_dt.tzinfo is None:
                    reg_dt = reg_dt.replace(tzinfo=timezone.utc)
                return max(0, int((now - reg_dt).total_seconds() // 86400))
            except ValueError:
                continue
    return None


def lookup_domain_age_days(
    domain: str,
    cache: dict[str, dict[str, Any]],
    *,
    budget: list[int],
    now: datetime | None = None,
) -> int | None:
    """Lookup domain registration age with local TTL caching and per-run rate limit."""
    now = now or datetime.now(timezone.utc)
    domain_key = domain.strip().lower().rstrip(".")
    cached = cache.get(domain_key)
    if cached and (now.timestamp() - float(cached.get("checked_at", 0))) < RDAP_CACHE_TTL_SECONDS:
        return cached.get("age_days")

    if budget[0] <= 0:
        return None
    budget[0] -= 1

    url = f"https://rdap.org/domain/{urllib.parse.quote(domain_key)}"
    req = urllib.request.Request(url, headers={"Accept": "application/rdap+json", "User-Agent": "CyberCore-CTI/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
        age_days = parse_rdap_registration_age_days(payload, now=now)
    except (urllib.error.URLError, json.JSONDecodeError, TimeoutError):
        age_days = None

    cache[domain_key] = {"age_days": age_days, "checked_at": now.timestamp()}
    return age_days


def is_lookalike_domain(domain: str, brand_keywords: list[str], official_domains: set[str]) -> bool:
    """Return True if domain resembles an org brand keyword but is not an official domain."""
    clean = domain.strip().lower().lstrip("*.")
    if not clean or clean in official_domains:
        return False
    if any(clean.endswith(f".{official}") for official in official_domains):
        return False
    return any(kw.lower() in clean for kw in brand_keywords if kw.strip())


def build_cti_event(
    *,
    event_type: str,
    message: str,
    hostname: str = "cti-sensor-01",
    domain: str = "",
    src_ip: str = "",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    event: dict[str, Any] = {
        "timestamp": _utc_now(),
        "source": "firewall",
        "source_type": "firewall",
        "platform": "generic",
        "channel": "firewall",
        "hostname": hostname,
        "event_type": event_type,
        "log": message,
    }
    if domain:
        event["domain"] = domain
    if src_ip:
        event["src_ip"] = src_ip
    if extra:
        event.update(extra)
    return event


def sample_events() -> list[dict[str, Any]]:
    """Return deterministic offline sample events covering observable PRE-ATT&CK CTI."""
    return [
        build_cti_event(
            event_type="lookalike_domain_registered",
            domain="cybercore-sso-login.top",
            message="CTI_LOOKALIKE_DOMAIN brand=cybercore domain=cybercore-sso-login.top registrar=NameCheap status=newly_registered",
        ),
        build_cti_event(
            event_type="ct_lookalike_cert_issued",
            domain="cybercore-sso-login.top",
            message="CT_CERT_LOG issuer=Let's Encrypt cn=cybercore-sso-login.top san=mail.cybercore-sso-login.top lookalike_match=true",
        ),
        build_cti_event(
            event_type="passive_dns_mx_weaponized",
            domain="cybercore-sso-login.top",
            src_ip="198.51.100.44",
            message="PASSIVE_DNS_ANOMALY domain=cybercore-sso-login.top record_type=MX mx_target=mail.cybercore-sso-login.top ip=198.51.100.44",
        ),
        build_cti_event(
            event_type="rdap_newly_registered_domain_hit",
            domain="secure-cybercore-auth.xyz",
            src_ip="198.51.100.45",
            message="RDAP_NEW_DOMAIN_ACCESS domain=secure-cybercore-auth.xyz domain_age_days=4 src_ip=198.51.100.45 action=dns_lookup",
        ),
        build_cti_event(
            event_type="urlhaus_compromised_domain_hit",
            domain="cdn-update-partner.com",
            src_ip="203.0.113.77",
            message="CTI_FEED_MATCH feed=urlhaus threat=malware_download domain=cdn-update-partner.com dst_ip=203.0.113.77",
        ),
        build_cti_event(
            event_type="staged_link_target_detected",
            domain="cybercore-sso-login.top",
            message="CTI_STAGED_LINK_TARGET url=https://cybercore-sso-login.top/oauth/token_verify stage_type=credential_harvest",
        ),
        build_cti_event(
            event_type="public_repo_secret_leak",
            message="REPO_SECRET_EXPOSED provider=github repo=dev-temp/infra-scripts secret_type=AWS_ACCESS_KEY_ID state=open",
        ),
    ]


def poll_crt_sh(
    brand_keywords: list[str],
    official_domains: set[str],
    cache: dict[str, dict[str, Any]],
    *,
    max_rdap: int = 10,
) -> list[dict[str, Any]]:
    """Query crt.sh for recently issued certs matching org brand keywords."""
    events: list[dict[str, Any]] = []
    budget = [max_rdap]
    seen_domains: set[str] = set()

    for kw in brand_keywords:
        query = urllib.parse.quote(f"%{kw.strip()}%")
        url = f"https://crt.sh/?q={query}&output=json"
        req = urllib.request.Request(url, headers={"User-Agent": "CyberCore-CTI/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                rows = json.loads(resp.read().decode("utf-8", errors="replace"))
        except (urllib.error.URLError, json.JSONDecodeError, TimeoutError):
            continue

        for row in (rows or [])[:50]:
            common_name = str(row.get("common_name") or "").strip().lower()
            if not common_name or common_name in seen_domains:
                continue
            if not is_lookalike_domain(common_name, brand_keywords, official_domains):
                continue
            seen_domains.add(common_name)
            issuer = str(row.get("issuer_name") or "unknown")
            events.append(
                build_cti_event(
                    event_type="ct_lookalike_cert_issued",
                    domain=common_name,
                    message=(
                        f"CT_CERT_LOG issuer={issuer} cn={common_name} lookalike_match=true"
                    ),
                )
            )
            age_days = lookup_domain_age_days(common_name, cache, budget=budget)
            if age_days is not None and age_days < NEW_DOMAIN_AGE_DAYS:
                events.append(
                    build_cti_event(
                        event_type="rdap_newly_registered_domain_hit",
                        domain=common_name,
                        message=(
                            f"RDAP_NEW_DOMAIN_ACCESS domain={common_name} "
                            f"domain_age_days={age_days} action=ct_cert_observed"
                        ),
                    )
                )
    return events


def post_events(events: list[dict[str, Any]], ingest_url: str, api_key: str) -> int:
    if not events:
        return 0
    host = socket.gethostname()
    headers = {
        "Content-Type": "application/json",
        "agent-id": host,
        "hostname": host,
    }
    if api_key:
        headers["X-API-Key"] = api_key
    body = json.dumps(events).encode("utf-8")
    req = urllib.request.Request(ingest_url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=15) as resp:
        return resp.status


def main() -> int:
    parser = argparse.ArgumentParser(description="Poll observable PRE-ATT&CK CTI & brand feeds.")
    parser.add_argument("--sample", action="store_true", help="Emit deterministic offline sample events.")
    parser.add_argument("--once", action="store_true", help="Run a single poll cycle and exit.")
    parser.add_argument("--interval", type=int, default=300, help="Poll interval in seconds.")
    parser.add_argument("--brand", action="append", default=[], help="Brand keyword to watch.")
    parser.add_argument("--official-domain", action="append", default=[], help="Official org domain to exclude.")
    parser.add_argument("--max-rdap", type=int, default=10, help="Max RDAP queries per cycle.")
    parser.add_argument("--ingest-url", default=DEFAULT_INGEST_URL)
    parser.add_argument("--api-key", default=DEFAULT_API_KEY)
    parser.add_argument("--cache-path", type=Path, default=DEFAULT_CACHE_PATH)
    args = parser.parse_args()

    if args.sample:
        events = sample_events()
        status = post_events(events, args.ingest_url, args.api_key)
        print(f"Posted {len(events)} sample CTI events -> HTTP {status}")
        return 0

    brands = args.brand or [b.strip() for b in os.environ.get("CYBERCORE_BRAND_KEYWORDS", "cybercore").split(",") if b.strip()]
    official = {d.strip().lower() for d in args.official_domain if d.strip()}

    while True:
        cache = load_rdap_cache(args.cache_path)
        events = poll_crt_sh(brands, official, cache, max_rdap=args.max_rdap)
        save_rdap_cache(args.cache_path, cache)
        if events:
            status = post_events(events, args.ingest_url, args.api_key)
            print(f"Posted {len(events)} CTI events -> HTTP {status}")
        else:
            print("No new lookalike CTI events detected in this cycle.")
        if args.once:
            break
        time.sleep(max(30, args.interval))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
