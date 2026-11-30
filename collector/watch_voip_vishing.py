#!/usr/bin/env python3
"""VoIP / PBX / Helpdesk Vishing Forwarder for CyberCore (T1566.004, T1598.004).

Tails Asterisk/FreePBX/syslog VoIP logs for spoofed caller ID, SIP trunk probing,
or helpdesk vishing-report webhooks and forwards normalized events to CyberCore.

Use ``--sample`` to emit deterministic offline test events.
"""
from __future__ import annotations

import argparse
import json
import os
import re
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

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?:VISHING_INFO_PRETEXT|HELPDESK_RECON_CALL|CALLER_ID_SPOOF_RECON)", re.I), "VOIP_FRAUD_ALERT vishing_info_gather=true"),
    (re.compile(r"(?:VISHING_MFA_RESET|SPEARPHISHING_VOICE|SIP_HELPDESK_SOCIAL_ENG)", re.I), "VOIP_FRAUD_ALERT vishing_initial_access=true"),
]


def parse_voip_line(line: str, hostname: str = "voip-pbx") -> dict[str, Any] | None:
    raw = line.strip()
    if not raw:
        return None
    for pattern, prefix in _PATTERNS:
        if pattern.search(raw):
            return {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "hostname": hostname,
                "source": "firewall",
                "source_type": "firewall",
                "platform": "generic",
                "channel": "firewall",
                "log": f"{prefix} raw={raw[:300]}",
            }
    return None


def sample_events() -> list[dict[str, Any]]:
    now = datetime.now(timezone.utc).isoformat()
    host = socket.gethostname()
    return [
        {
            "timestamp": now,
            "hostname": host,
            "source": "firewall",
            "source_type": "firewall",
            "platform": "generic",
            "channel": "firewall",
            "log": m,
        }
        for m in (
            "VOIP_FRAUD_ALERT vishing_info_gather=true caller=+1-555-0199 target=it-helpdesk",
            "VOIP_FRAUD_ALERT vishing_initial_access=true caller=+1-555-0199 action=mfa_reset_request",
        )
    ]


def post_events(events: list[dict[str, Any]], ingest_url: str, api_key: str) -> int:
    if not events:
        return 204
    body = json.dumps(events).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "agent-id": f"voip-vishing-{socket.gethostname()}",
        "hostname": socket.gethostname(),
    }
    if api_key:
        headers["X-API-Key"] = api_key
    req = urllib.request.Request(ingest_url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=15) as resp:
        return int(resp.status)


def poll_file(path: Path, offset: int, hostname: str) -> tuple[list[dict[str, Any]], int]:
    if not path.exists():
        return [], offset
    size = path.stat().st_size
    if size < offset:
        offset = 0
    events: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8", errors="ignore") as f:
        f.seek(offset)
        for line in f:
            ev = parse_voip_line(line, hostname=hostname)
            if ev:
                events.append(ev)
        new_offset = f.tell()
    return events, new_offset


def main() -> int:
    parser = argparse.ArgumentParser(description="Forward VoIP/PBX vishing alerts to CyberCore.")
    parser.add_argument("--sample", action="store_true", help="Emit deterministic offline sample events.")
    parser.add_argument("--log-file", default="/var/log/asterisk/full", help="PBX/syslog file to tail.")
    parser.add_argument("--interval", type=int, default=15)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--ingest-url", default=DEFAULT_INGEST_URL)
    parser.add_argument("--api-key", default=DEFAULT_API_KEY)
    args = parser.parse_args()

    if args.sample:
        events = sample_events()
        status = post_events(events, args.ingest_url, args.api_key)
        print(f"Posted {len(events)} sample VoIP vishing events -> HTTP {status}")
        return 0

    host = socket.gethostname()
    log_path = Path(args.log_file)
    offset = 0
    while True:
        events, offset = poll_file(log_path, offset, host)
        if events:
            status = post_events(events, args.ingest_url, args.api_key)
            print(f"Posted {len(events)} VoIP vishing alerts -> HTTP {status}")
        if args.once:
            break
        time.sleep(max(5, args.interval))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
