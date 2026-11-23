#!/usr/bin/env python3
"""Perimeter WAF / Honeypot / Mail-Recon / Internal Canary Watcher for CyberCore.

Watches genuinely observable recon & staging telemetry while filtering out
known benign internet scanners (Shodan, Censys, Qualys, Rapid7, UptimeRobot)
to preserve high signal-to-noise precision:
  - External WAF / Edge IP & port sweep detection (T1590.005)
  - Public DNS AXFR / ANY zone enumeration probing (T1590.002)
  - WAF / Honeypot banner & client-config fingerprinting (T1592.004)
  - Mail-gateway pretext / info-harvesting phishing links & attachments
    (T1598.001, T1598.002)

Use ``--sample`` to emit deterministic offline test events.
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_INGEST_URL = os.environ.get(
    "CYBERCORE_INGEST_URL", "http://127.0.0.1:8000/api/events/fluent-bit"
)
DEFAULT_API_KEY = os.environ.get("SIEM_KEY") or os.environ.get("CYBERCORE_API_KEY", "")

BENIGN_SCANNER_AGENTS = (
    "shodan",
    "censys",
    "qualys",
    "rapid7",
    "uptimerobot",
    "pingdom",
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def is_allowlisted_scanner(user_agent: str = "", org: str = "") -> bool:
    """Return True if traffic belongs to a known benign internet scanner."""
    haystack = f"{user_agent} {org}".lower()
    return any(marker in haystack for marker in BENIGN_SCANNER_AGENTS)


def build_perimeter_event(
    *,
    event_type: str,
    message: str,
    hostname: str = "edge-waf-01",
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
    if src_ip:
        event["src_ip"] = src_ip
    if extra:
        event.update(extra)
    return event


def filter_waf_lines(lines: list[str], hostname: str = "edge-waf-01") -> list[dict[str, Any]]:
    """Parse raw WAF/honeypot log lines while suppressing allowlisted scanners."""
    events: list[dict[str, Any]] = []
    for raw in lines:
        line = raw.strip()
        if not line or is_allowlisted_scanner(user_agent=line):
            continue
        lower = line.lower()
        if any(tok in lower for tok in ("axfr", "qtype=any", "dns_zone_probe")):
            events.append(build_perimeter_event(event_type="dns_zone_probe", message=line, hostname=hostname))
        elif any(tok in lower for tok in ("port_sweep", "masscan", "zmap", "nmap_probe")):
            events.append(build_perimeter_event(event_type="edge_ip_sweep", message=line, hostname=hostname))
        elif any(tok in lower for tok in ("fingerprint", "honeypot_hit", "banner_grab", "wappalyzer")):
            events.append(build_perimeter_event(event_type="waf_honeypot_fingerprint", message=line, hostname=hostname))
    return events


def sample_events() -> list[dict[str, Any]]:
    return [
        build_perimeter_event(
            event_type="dns_zone_probe",
            hostname="edge-dns-01",
            src_ip="198.51.100.90",
            message="EDGE_DNS_PROBE qtype=AXFR zone=cybercore.local src_ip=198.51.100.90 status=REFUSED",
        ),
        build_perimeter_event(
            event_type="edge_ip_sweep",
            hostname="edge-waf-01",
            src_ip="198.51.100.91",
            message="WAF_PORT_SWEEP scanner=unknown src_ip=198.51.100.91 ports_probed=64 allowlisted=false",
        ),
        build_perimeter_event(
            event_type="waf_honeypot_fingerprint",
            hostname="honeypot-dmz-01",
            src_ip="198.51.100.92",
            message="HONEYPOT_HIT service=cowrie_ssh action=banner_grab client_fingerprint=SSH-2.0-libssh src_ip=198.51.100.92",
        ),
        build_perimeter_event(
            event_type="mail_recon_phish_link",
            hostname="mail-gw-01",
            src_ip="203.0.113.81",
            message="MAIL_GW_PRETEXT_PHISH action=quarantined spf=fail dmarc=fail lure_type=credential_survey link=https://cybercore-sso-login.top/verify",
        ),
        build_perimeter_event(
            event_type="mail_recon_phish_attachment",
            hostname="mail-gw-01",
            src_ip="203.0.113.82",
            message="MAIL_GW_RECON_ATTACHMENT action=quarantined filename=IT_Security_Audit_Form.html tracking_beacon=true",
        ),
    ]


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
    parser = argparse.ArgumentParser(description="Watch perimeter WAF/honeypot/canary logs for CyberCore.")
    parser.add_argument("--sample", action="store_true", help="Emit deterministic offline sample events.")
    parser.add_argument("--waf-log", type=Path, help="Path to WAF/honeypot log file to tail.")
    parser.add_argument("--once", action="store_true", help="Read once and exit.")
    parser.add_argument("--interval", type=int, default=15, help="Poll interval in seconds.")
    parser.add_argument("--ingest-url", default=DEFAULT_INGEST_URL)
    parser.add_argument("--api-key", default=DEFAULT_API_KEY)
    args = parser.parse_args()

    if args.sample:
        events = sample_events()
        status = post_events(events, args.ingest_url, args.api_key)
        print(f"Posted {len(events)} sample perimeter/honeypot events -> HTTP {status}")
        return 0

    offset = 0
    while True:
        if args.waf_log and args.waf_log.is_file():
            with args.waf_log.open("r", encoding="utf-8", errors="replace") as f:
                f.seek(offset)
                lines = f.readlines()
                offset = f.tell()
            events = filter_waf_lines(lines)
            if events:
                status = post_events(events, args.ingest_url, args.api_key)
                print(f"Posted {len(events)} perimeter events -> HTTP {status}")
        if args.once:
            break
        time.sleep(max(5, args.interval))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
