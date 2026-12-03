#!/usr/bin/env python3
"""Falco eBPF JSON Alert Forwarder for MATEKK CyberCore.

Tails ``/var/log/falco/events.json`` produced by Falco (``modern_ebpf``),
normalizes each JSON alert into CyberCore's Fluent Bit HTTP ingestion format,
and forwards it to ``/api/events/fluent-bit``.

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
DEFAULT_FALCO_LOG = Path(os.environ.get("CYBERCORE_FALCO_LOG", "/var/log/falco/events.json"))


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_falco_line(raw_line: str, hostname: str | None = None) -> dict[str, Any] | None:
    """Parse a single Falco JSON alert line into a CyberCore ingestion event."""
    line = raw_line.strip()
    if not line:
        return None
    try:
        ev = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(ev, dict):
        return None

    rule = str(ev.get("rule") or "falco_event")
    priority = str(ev.get("priority") or "Notice")
    output = str(ev.get("output") or "")
    tags = ev.get("tags") or []
    fields = ev.get("output_fields") or {}
    proc = str(fields.get("proc.cmdline") or fields.get("proc.name") or "")
    fd_name = str(fields.get("fd.name") or "")

    return {
        "timestamp": str(ev.get("time") or _utc_now()),
        "source": "firewall",
        "source_type": "firewall",
        "platform": "generic",
        "channel": "firewall",
        "hostname": hostname or socket.gethostname(),
        "event_type": "falco_ebpf_alert",
        "falco_rule": rule,
        "falco_priority": priority,
        "falco_tags": tags,
        "log": (
            f"FALCO_EDR rule={rule!r} priority={priority} "
            f"proc={proc} fd={fd_name} output={output}"
        ).strip(),
    }


def sample_events() -> list[dict[str, Any]]:
    """Return deterministic offline sample Falco eBPF events."""
    host = socket.gethostname()
    samples = [
        {
            "time": _utc_now(),
            "rule": "VDSO Memory Mapping Modification",
            "priority": "Critical",
            "output": "FALCO_VDSO_HIJACK vdso_write=true proc=injector_elf",
            "tags": ["T1055.014", "ebpf"],
            "output_fields": {"proc.cmdline": "./injector_elf --vdso", "fd.name": "[vdso]"},
        },
        {
            "time": _utc_now(),
            "rule": "Securityd or PAM Keyring Memory Read",
            "priority": "Critical",
            "output": "FALCO_SECURITYD_MEM proc_mem_read=true target=securityd",
            "tags": ["T1555.002", "ebpf"],
            "output_fields": {"proc.cmdline": "gcore -o dump 412", "fd.name": "/proc/412/mem"},
        },
        {
            "time": _utc_now(),
            "rule": "Process Signal Interrupt Evasion",
            "priority": "Warning",
            "output": "FALCO_IGNORE_INTERRUPT signal_trap_evasion=true sig=SIGTERM",
            "tags": ["T1564.011", "ebpf"],
            "output_fields": {"proc.cmdline": "nohup ./implant --ignore-sigterm", "fd.name": ""},
        },
    ]
    return [ev for ev in (parse_falco_line(json.dumps(s), hostname=host) for s in samples) if ev]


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
    parser = argparse.ArgumentParser(description="Forward Falco eBPF JSON alerts to CyberCore.")
    parser.add_argument("--sample", action="store_true", help="Emit deterministic offline sample events.")
    parser.add_argument("--falco-log", type=Path, default=DEFAULT_FALCO_LOG)
    parser.add_argument("--once", action="store_true", help="Read available lines once and exit.")
    parser.add_argument("--interval", type=int, default=5, help="Poll interval in seconds.")
    parser.add_argument("--ingest-url", default=DEFAULT_INGEST_URL)
    parser.add_argument("--api-key", default=DEFAULT_API_KEY)
    args = parser.parse_args()

    if args.sample:
        events = sample_events()
        status = post_events(events, args.ingest_url, args.api_key)
        print(f"Posted {len(events)} sample Falco eBPF events -> HTTP {status}")
        return 0

    offset = 0
    host = socket.gethostname()
    while True:
        if args.falco_log.is_file():
            size = args.falco_log.stat().st_size
            if size < offset:
                offset = 0
            with args.falco_log.open("r", encoding="utf-8", errors="replace") as f:
                f.seek(offset)
                lines = f.readlines()
                offset = f.tell()
            events = [ev for ev in (parse_falco_line(line, hostname=host) for line in lines) if ev]
            if events:
                status = post_events(events, args.ingest_url, args.api_key)
                print(f"Posted {len(events)} Falco eBPF events -> HTTP {status}")
        if args.once:
            break
        time.sleep(max(2, args.interval))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
