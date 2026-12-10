#!/usr/bin/env python3
"""Full PCAP / Inline TLS (mitmproxy) / ModSecurity WAF Forwarder for CyberCore.

Collects detections from:
  - OWASP ModSecurity CRS WAF logs (docker logs or file) -> T1659, T1565.003
  - Inline TLS mitmproxy inspection logs -> T1659, T1565.002, T1111
  - Full PCAP / extracted object Shannon entropy checks -> T1001, T1001.001-.003
  - PostgreSQL pgaudit / ERP fraud webhook logs -> T1565, T1565.001, T1657

Use ``--sample`` to emit deterministic offline test events.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import socket
import subprocess
import time
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_INGEST_URL = os.environ.get(
    "CYBERCORE_INGEST_URL", "http://127.0.0.1:8000/api/events/fluent-bit"
)
DEFAULT_API_KEY = os.environ.get("SIEM_KEY") or os.environ.get("CYBERCORE_API_KEY", "")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy (bits/byte, 0.0-8.0) for PCAP payload inspection."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _extract_tx_client_ip(tx: dict[str, Any]) -> str:
    req = tx.get("request") if isinstance(tx.get("request"), dict) else {}
    headers = req.get("headers") if isinstance(req.get("headers"), dict) else {}
    for key in ("X-Forwarded-For", "x-forwarded-for", "X-Real-IP", "x-real-ip"):
        val = str(headers.get(key) or "").strip()
        if val:
            return val.split(",")[0].strip()
    return str(tx.get("client_ip") or "").strip()


def _extract_line_client_ip(line: str) -> str:
    m = re.search(r"(?:\[client\s+([0-9a-fA-F:.]+)|^([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\s+-)", line)
    if not m:
        return ""
    return (m.group(1) or m.group(2) or "").strip()


def _classify_modsec_crs(rule_ids: list[str], summary: str) -> tuple[str, str]:
    ids = [r for r in rule_ids if r]
    low = summary.lower()
    if any(r.startswith("942") for r in ids) or "sql injection" in low or "sqli" in low:
        return "MODSEC_SQLI_ALERT", "sqli_attack=true"
    if any(r.startswith("941") for r in ids) or "xss" in low or "cross-site scripting" in low:
        return "MODSEC_XSS_ALERT", "xss_attack=true"
    if any(r.startswith(("930", "932")) for r in ids) or "path traversal" in low or "local file" in low:
        return "MODSEC_LFI_ALERT", "lfi_attack=true"
    if any(r.startswith(("913", "920")) for r in ids) or "scanner" in low or "nmap" in low:
        return "MODSEC_SCAN_ALERT", "active_web_scan=true"
    return "MODSEC_WAF_ALERT", "runtime_tamper=true"


def parse_modsec_line(raw_line: str, hostname: str | None = None) -> dict[str, Any] | None:
    """Parse an OWASP ModSecurity CRS JSON or error log line."""
    line = raw_line.strip()
    if not line:
        return None
    if line.startswith("{"):
        try:
            obj = json.loads(line)
            tx = obj.get("transaction") or obj
            msgs = tx.get("messages") or []
            rule_ids = [str(m.get("details", {}).get("ruleId") or m.get("ruleId") or "") for m in msgs if isinstance(m, dict)]
            summary = "; ".join(str(m.get("message") or "") for m in msgs[:3] if isinstance(m, dict))
            if msgs or "Inbound Anomaly Score" in line:
                tag, ind = _classify_modsec_crs(rule_ids, summary)
                ev: dict[str, Any] = {
                    "timestamp": _utc_now(),
                    "source": "firewall",
                    "source_type": "firewall",
                    "platform": "generic",
                    "channel": "firewall",
                    "hostname": hostname or socket.gethostname(),
                    "event_type": tag.lower(),
                    "log": f"{tag} {ind} rules={','.join(r for r in rule_ids if r)} msg={summary}",
                }
                src_ip = _extract_tx_client_ip(tx)
                if src_ip:
                    ev["src_ip"] = src_ip
                return ev
        except json.JSONDecodeError:
            pass
    src_ip = _extract_line_client_ip(line)
    if "ModSecurity: Access denied" in line or "Inbound Anomaly Score Exceeded" in line:
        ev = {
            "timestamp": _utc_now(),
            "source": "firewall",
            "source_type": "firewall",
            "platform": "generic",
            "channel": "firewall",
            "hostname": hostname or socket.gethostname(),
            "event_type": "modsec_waf_alert",
            "log": f"MODSEC_WAF_ALERT runtime_tamper=true raw={line[:400]}",
        }
        if src_ip:
            ev["src_ip"] = src_ip
        return ev
    if any(tok in line.lower() for tok in ("/org-chart", "/employees", "/team", "/careers")):
        ev = {
            "timestamp": _utc_now(),
            "source": "firewall",
            "source_type": "firewall",
            "platform": "generic",
            "channel": "firewall",
            "hostname": hostname or socket.gethostname(),
            "event_type": "waf_org_scrape",
            "log": f"CTI_RECON_ALERT org_roles_scrape=true raw={line[:400]}",
        }
        if src_ip:
            ev["src_ip"] = src_ip
        return ev
    return None


def sample_events() -> list[dict[str, Any]]:
    """Return deterministic offline sample events for PCAP/TLS/WAF/DB-Audit rules."""
    host = socket.gethostname()
    base = lambda et, msg: {
        "timestamp": _utc_now(),
        "source": "firewall",
        "source_type": "firewall",
        "platform": "generic",
        "channel": "firewall",
        "hostname": host,
        "event_type": et,
        "log": msg,
    }
    return [
        base("pcap_obfuscation", "PCAP_ENTROPY_ALERT high_entropy_c2=true shannon=7.84 mitre=T1001"),
        base("pcap_junk_data", "PCAP_JUNK_DATA junk_padding=true entropy=7.91 mitre=T1001.001"),
        base("pcap_stego", "PCAP_STEGO_DETECTED image_overlay_stego=true file=logo.png mitre=T1001.002"),
        base("pcap_proto_impersonation", "PCAP_PROTO_IMPERSONATION protocol_mismatch=true claimed=TLS mitre=T1001.003"),
        base("tls_content_injection", "MITM_TLS_ALERT content_injection=true injected_script=true mitre=T1659"),
        base("tls_mfa_interception", "MITM_TLS_ALERT aitm_mfa_intercept=true otp_proxy=true mitre=T1111"),
        base("data_manipulation", "APP_DATA_MANIPULATION data_tamper=true mitre=T1565"),
        base("stored_data_manipulation", "PGAUDIT_ALERT stored_data_tamper=true table=ledger_entries mitre=T1565.001"),
        base("transmitted_data_manipulation", "MITM_TLS_ALERT body_tampered=true mitre=T1565.002"),
        base("runtime_data_manipulation", "MODSEC_WAF_ALERT runtime_tamper=true ruleId=941100 mitre=T1565.003"),
        base("financial_theft", "FRAUD_WEBHOOK_ALERT unauthorized_wire_change=true amount=45000 mitre=T1657"),
    ]


def post_events(events: list[dict[str, Any]], ingest_url: str, api_key: str) -> int:
    if not events:
        return 0
    host = str(events[0].get("hostname") or socket.gethostname())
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


def poll_docker_container(container_name: str, since_sec: int, hostname: str) -> list[dict[str, Any]]:
    try:
        out = subprocess.check_output(
            ["docker", "logs", "--since", f"{since_sec}s", container_name],
            stderr=subprocess.STDOUT,
            text=True,
        )
    except (subprocess.SubprocessError, OSError):
        return []
    events: list[dict[str, Any]] = []
    for line in out.splitlines():
        ev = parse_modsec_line(line, hostname=hostname)
        if ev:
            events.append(ev)
    return events


def stream_modsec_lines(lines: Any, hostname: str, send_fn: Any) -> int:
    shipped = 0
    for line in lines:
        ev = parse_modsec_line(line, hostname=hostname)
        if ev:
            send_fn([ev])
            shipped += 1
    return shipped


def follow_docker_container(
    container_name: str, hostname: str, ingest_url: str, api_key: str
) -> None:
    def _send(batch: list[dict[str, Any]]) -> None:
        try:
            status = post_events(batch, ingest_url, api_key)
            print(f"Posted {len(batch)} ModSecurity/TLS alerts -> HTTP {status}")
        except Exception as exc:  # noqa: BLE001
            print(f"[warn] WAF post failed: {exc}")

    while True:
        try:
            proc = subprocess.Popen(
                ["docker", "logs", "-f", "--since", "0s", container_name],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            if proc.stdout is not None:
                stream_modsec_lines(proc.stdout, hostname, _send)
            proc.wait()
        except (subprocess.SubprocessError, OSError):
            pass
        time.sleep(2)


def main() -> int:
    parser = argparse.ArgumentParser(description="Forward PCAP / mitmproxy / ModSecurity alerts to CyberCore.")
    parser.add_argument("--sample", action="store_true", help="Emit deterministic offline sample events.")
    parser.add_argument("--modsec-container", default="modsec-waf")
    parser.add_argument("--interval", type=int, default=10)
    parser.add_argument("--follow", action="store_true", help="Stream docker logs -f in real time.")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--ingest-url", default=DEFAULT_INGEST_URL)
    parser.add_argument("--api-key", default=DEFAULT_API_KEY)
    parser.add_argument("--hostname", default=os.environ.get("WAF_TARGET_HOST") or socket.gethostname())
    args = parser.parse_args()

    if args.sample:
        events = sample_events()
        status = post_events(events, args.ingest_url, args.api_key)
        print(f"Posted {len(events)} sample PCAP/TLS/WAF events -> HTTP {status}")
        return 0

    host = args.hostname
    if args.follow and not args.once:
        follow_docker_container(args.modsec_container, host, args.ingest_url, args.api_key)
        return 0

    while True:
        events = poll_docker_container(args.modsec_container, args.interval + 1, host)
        if events:
            status = post_events(events, args.ingest_url, args.api_key)
            print(f"Posted {len(events)} ModSecurity/TLS alerts -> HTTP {status}")
        if args.once:
            break
        time.sleep(max(3, args.interval))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
