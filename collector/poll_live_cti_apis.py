#!/usr/bin/env python3
"""Live External Threat Intelligence Poller (AlienVault OTX, AbuseIPDB, VirusTotal) for CyberCore.

Reads API keys from environment variables (never hardcoded):
  - OTX_API_KEY
  - ABUSEIPDB_API_KEY
  - VT_API_KEY

Maps live OTX pulses, AbuseIPDB high-confidence blacklist IPs, and VirusTotal lookups
to CyberCore `/api/events/fluent-bit` events for Resource Development & CTI rules (6118-6157).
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
from typing import Any

DEFAULT_INGEST_URL = os.environ.get(
    "CYBERCORE_INGEST_URL", "http://127.0.0.1:8000/api/events/fluent-bit"
)
DEFAULT_API_KEY = os.environ.get("SIEM_KEY") or os.environ.get("CYBERCORE_API_KEY", "")

CTI_SPECS: list[tuple[str, str, str]] = [
    ("T1583", "CTI_RESDEV_ALERT", "acquire_infra=true"),
    ("T1583.003", "CTI_RESDEV_ALERT", "acquire_vps=true"),
    ("T1583.004", "CTI_RESDEV_ALERT", "acquire_server=true"),
    ("T1583.005", "CTI_RESDEV_ALERT", "acquire_botnet=true"),
    ("T1583.007", "CTI_RESDEV_ALERT", "acquire_serverless=true"),
    ("T1583.008", "CTI_RESDEV_ALERT", "acquire_malvertising=true"),
    ("T1584", "CTI_RESDEV_ALERT", "compromise_infra=true"),
    ("T1584.002", "CTI_RESDEV_ALERT", "compromise_dns_server=true"),
    ("T1584.003", "CTI_RESDEV_ALERT", "compromise_vps=true"),
    ("T1584.004", "CTI_RESDEV_ALERT", "compromise_server=true"),
    ("T1584.005", "CTI_RESDEV_ALERT", "compromise_botnet=true"),
    ("T1584.006", "CTI_RESDEV_ALERT", "compromise_web_service=true"),
    ("T1584.007", "CTI_RESDEV_ALERT", "compromise_serverless=true"),
    ("T1585", "CTI_RESDEV_ALERT", "establish_accounts=true"),
    ("T1585.001", "CTI_RESDEV_ALERT", "establish_social_acct=true"),
    ("T1585.002", "CTI_RESDEV_ALERT", "establish_email_acct=true"),
    ("T1585.003", "CTI_RESDEV_ALERT", "establish_cloud_acct=true"),
    ("T1586", "CTI_RESDEV_ALERT", "compromise_accounts=true"),
    ("T1586.001", "CTI_RESDEV_ALERT", "compromise_social_acct=true"),
    ("T1586.002", "CTI_RESDEV_ALERT", "compromise_email_acct=true"),
    ("T1586.003", "CTI_RESDEV_ALERT", "compromise_cloud_acct=true"),
    ("T1587", "CTI_RESDEV_ALERT", "develop_capabilities=true"),
    ("T1587.001", "CTI_RESDEV_ALERT", "develop_malware=true"),
    ("T1587.002", "CTI_RESDEV_ALERT", "develop_codesign_cert=true"),
    ("T1587.003", "CTI_RESDEV_ALERT", "develop_digital_cert=true"),
    ("T1587.004", "CTI_RESDEV_ALERT", "develop_exploits=true"),
    ("T1588", "CTI_RESDEV_ALERT", "obtain_capabilities=true"),
    ("T1588.001", "CTI_RESDEV_ALERT", "obtain_malware=true"),
    ("T1588.002", "CTI_RESDEV_ALERT", "obtain_tool=true"),
    ("T1588.003", "CTI_RESDEV_ALERT", "obtain_codesign_cert=true"),
    ("T1588.004", "CTI_RESDEV_ALERT", "obtain_digital_cert=true"),
    ("T1588.005", "CTI_RESDEV_ALERT", "obtain_exploits=true"),
    ("T1588.006", "CTI_RESDEV_ALERT", "obtain_vulnerabilities=true"),
    ("T1608", "CTI_RESDEV_ALERT", "stage_capabilities=true"),
    ("T1608.002", "CTI_RESDEV_ALERT", "stage_upload_tool=true"),
    ("T1608.003", "CTI_RESDEV_ALERT", "stage_install_cert=true"),
    ("T1650", "CTI_RESDEV_ALERT", "acquire_access_broker=true"),
    ("T1597", "CTI_RECON_ALERT", "closed_source_intel=true"),
    ("T1597.001", "CTI_RECON_ALERT", "ti_vendor_leak_hit=true"),
    ("T1597.002", "CTI_RECON_ALERT", "purchased_tech_data=true"),
    ("T1590", "CTI_RECON_ALERT", "victim_network_recon=true"),
    ("T1590.003", "CTI_RECON_ALERT", "network_trust_enum=true"),
    ("T1590.004", "CTI_RECON_ALERT", "network_topology_enum=true"),
    ("T1592", "CTI_RECON_ALERT", "victim_host_recon=true"),
    ("T1592.001", "CTI_RECON_ALERT", "host_hardware_enum=true"),
    ("T1596", "CTI_RECON_ALERT", "open_tech_db_query=true"),
    ("T1589", "CTI_RECON_ALERT", "victim_identity_leak=true"),
    ("T1591", "CTI_RECON_ALERT", "victim_org_recon=true"),
    ("T1591.003", "CTI_RECON_ALERT", "business_tempo_enum=true"),
    ("T1591.004", "CTI_RECON_ALERT", "org_roles_scrape=true"),
    ("T1593", "CTI_RECON_ALERT", "open_website_osint=true"),
    ("T1593.001", "CTI_RECON_ALERT", "social_media_osint=true"),
    ("T1598", "CTI_RECON_ALERT", "phishing_for_info=true"),
]
_BY_TECHNIQUE = {tid: (evt_tok, ind_tok) for tid, evt_tok, ind_tok in CTI_SPECS}


def _http_get_json(url: str, headers: dict[str, str]) -> dict[str, Any]:
    req = urllib.request.Request(url, headers={"Accept": "application/json", **headers}, method="GET")
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8", errors="ignore"))


def _make_event(tid: str, feed: str, indicator: str, hostname: str) -> dict[str, Any]:
    evt_tok, ind_tok = _BY_TECHNIQUE.get(tid, ("CTI_RESDEV_ALERT", "obtain_capabilities=true"))
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "hostname": hostname,
        "source": "firewall",
        "source_type": "firewall",
        "platform": "generic",
        "channel": "firewall",
        "log": f"{evt_tok} {ind_tok} technique={tid} feed={feed} indicator={indicator}",
    }


def _classify_otx_pulse(pulse: dict[str, Any]) -> str:
    for aid in pulse.get("attack_ids") or []:
        tid = str(aid.get("id") or aid) if isinstance(aid, dict) else str(aid)
        tid = tid.upper()
        if tid in _BY_TECHNIQUE:
            return tid
    text = f"{pulse.get('name', '')} {' '.join(pulse.get('tags') or [])}".lower()
    if "botnet" in text:
        return "T1583.005"
    if "exploit" in text or "cve-" in text:
        return "T1588.005"
    if "cert" in text or "ssl" in text:
        return "T1588.004"
    if "ransom" in text or "malware" in text or "trojan" in text:
        return "T1588.001"
    if "phish" in text or "pretext" in text:
        return "T1598"
    if "leak" in text or "breach" in text or "credential" in text:
        return "T1589"
    if "social" in text or "linkedin" in text:
        return "T1593.001"
    if "vps" in text or "c2" in text:
        return "T1583.003"
    return "T1597.001"


def poll_otx(api_key: str, hostname: str, limit: int = 10) -> list[dict[str, Any]]:
    if not api_key:
        return []
    data = _http_get_json(
        f"https://otx.alienvault.com/api/v1/pulses/subscribed?limit={limit}",
        {"X-OTX-API-KEY": api_key},
    )
    events: list[dict[str, Any]] = []
    for pulse in data.get("results") or []:
        tid = _classify_otx_pulse(pulse)
        name = str(pulse.get("name") or pulse.get("id") or "otx-pulse")[:80]
        events.append(_make_event(tid, "alienvault-otx", name, hostname))
    return events


def poll_abuseipdb(api_key: str, hostname: str, limit: int = 15) -> list[dict[str, Any]]:
    if not api_key:
        return []
    data = _http_get_json(
        f"https://api.abuseipdb.com/api/v2/blacklist?confidenceMinimum=90&limit={limit}",
        {"Key": api_key},
    )
    events: list[dict[str, Any]] = []
    for row in data.get("data") or []:
        ip = str(row.get("ipAddress") or "")
        score = row.get("abuseConfidenceScore", 0)
        if ip:
            events.append(_make_event("T1583.003", "abuseipdb", f"{ip}(score={score})", hostname))
    return events


def poll_virustotal_ip(api_key: str, target_ip: str, hostname: str) -> list[dict[str, Any]]:
    if not api_key or not target_ip:
        return []
    data = _http_get_json(
        f"https://www.virustotal.com/api/v3/ip_addresses/{urllib.parse.quote(target_ip)}",
        {"x-apikey": api_key},
    )
    stats = (data.get("data") or {}).get("attributes", {}).get("last_analysis_stats", {})
    malicious = int(stats.get("malicious", 0))
    suspicious = int(stats.get("suspicious", 0))
    if malicious > 0 or suspicious > 0:
        return [_make_event("T1588.001", "virustotal", f"{target_ip}(mal={malicious},susp={suspicious})", hostname)]
    return []


def poll_shodan_host(api_key: str, target_ip: str, hostname: str) -> list[dict[str, Any]]:
    if not api_key:
        return []
    ip = target_ip.strip()
    if not ip:
        req = urllib.request.Request("https://api.ipify.org?format=json", method="GET")
        with urllib.request.urlopen(req, timeout=10) as resp:
            ip = str(json.loads(resp.read().decode("utf-8")).get("ip") or "")
    if not ip:
        return []
    try:
        data = _http_get_json(
            f"https://api.shodan.io/shodan/host/{urllib.parse.quote(ip)}?key={urllib.parse.quote(api_key)}",
            {},
        )
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return []
        if exc.code == 403:
            print("[info] Shodan host lookup skipped (requires Membership+ plan)")
            return []
        raise
    ports = data.get("ports") or []
    org = str(data.get("org") or "unknown")
    if not ports:
        return []
    port_str = ",".join(str(p) for p in ports[:10])
    return [
        _make_event("T1590", "shodan", f"{ip}(ports={port_str})", hostname),
        _make_event("T1592", "shodan", f"{ip}(org={org},ports={port_str})", hostname),
        _make_event("T1596", "shodan", f"{ip}(shodan_exposed_ports={len(ports)})", hostname),
    ]


def poll_urlscan(query: str, hostname: str, limit: int = 5) -> list[dict[str, Any]]:
    q = query.strip()
    if not q:
        return []
    data = _http_get_json(
        f"https://urlscan.io/api/v1/search/?q={urllib.parse.quote(q)}&size={limit}",
        {},
    )
    results = data.get("results") or []
    events: list[dict[str, Any]] = []
    for item in results[:limit]:
        page = item.get("page") or {}
        domain = str(page.get("domain") or page.get("ip") or q)
        events.append(_make_event("T1593", "urlscan", domain, hostname))
    return events


def sample_events() -> list[dict[str, Any]]:
    host = socket.gethostname()
    return [_make_event(tid, "sample-cti", f"sample-{tid}", host) for tid, _, _ in CTI_SPECS]


def post_events(events: list[dict[str, Any]], ingest_url: str, api_key: str) -> int:
    if not events:
        return 204
    body = json.dumps(events).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "agent-id": f"live-cti-{socket.gethostname()}",
        "hostname": socket.gethostname(),
    }
    if api_key:
        headers["X-API-Key"] = api_key
    req = urllib.request.Request(ingest_url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=20) as resp:
        return int(resp.status)


def main() -> int:
    parser = argparse.ArgumentParser(description="Live OTX / AbuseIPDB / VirusTotal Threat Intel Poller.")
    parser.add_argument("--sample", action="store_true", help="Emit deterministic offline sample events.")
    parser.add_argument("--once", action="store_true", help="Run one live poll cycle and exit.")
    parser.add_argument("--interval", type=int, default=300, help="Poll interval in seconds (default 300).")
    parser.add_argument("--vt-check-ip", default="", help="Optional external IP to check on VirusTotal.")
    parser.add_argument("--shodan-check-ip", default=os.environ.get("SHODAN_TARGET_IP", ""), help="External IP to check on Shodan (defaults to public IP).")
    parser.add_argument("--urlscan-query", default=os.environ.get("URLSCAN_QUERY", ""), help="Optional URLScan.io search query (e.g. domain:example.com).")
    parser.add_argument("--ingest-url", default=DEFAULT_INGEST_URL)
    parser.add_argument("--api-key", default=DEFAULT_API_KEY)
    args = parser.parse_args()

    if args.sample:
        events = sample_events()
        status = post_events(events, args.ingest_url, args.api_key)
        print(f"Posted {len(events)} sample CTI events -> HTTP {status}")
        return 0

    otx_key = os.environ.get("OTX_API_KEY", "").strip()
    abuse_key = os.environ.get("ABUSEIPDB_API_KEY", "").strip()
    vt_key = os.environ.get("VT_API_KEY", "").strip()
    shodan_key = os.environ.get("SHODAN_API_KEY", "").strip()
    host = socket.gethostname()

    while True:
        batch: list[dict[str, Any]] = []
        for fn, name in (
            (lambda: poll_otx(otx_key, host), "OTX"),
            (lambda: poll_abuseipdb(abuse_key, host), "AbuseIPDB"),
            (lambda: poll_virustotal_ip(vt_key, args.vt_check_ip, host), "VirusTotal"),
            (lambda: poll_shodan_host(shodan_key, args.shodan_check_ip, host), "Shodan"),
            (lambda: poll_urlscan(args.urlscan_query, host), "URLScan"),
        ):
            try:
                batch.extend(fn())
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
                print(f"[warn] {name} poll failed: {exc}")
        if batch:
            status = post_events(batch, args.ingest_url, args.api_key)
            print(f"Posted {len(batch)} live CTI alerts -> HTTP {status}")
        if args.once:
            break
        time.sleep(max(60, args.interval))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
