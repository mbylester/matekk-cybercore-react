#!/usr/bin/env python3
"""Network Device, SNMP, SPAN/TAP & Removable Media Forwarder for CyberCore.

Collects detections from:
  - Network device syslog (CLI execution, TACACS+/RADIUS auth failures, config dumps, ROMMONkit, TFTP boot)
  - SNMP MIB bulk walk / configuration repository dumps (T1602, T1602.001, T1602.002)
  - SPAN / mirror port traffic duplication & NAT traversal / boundary bridging (T1020.001, T1599, T1599.001)
  - Removable media & hardware additions via udev/dmesg (T1092, T1200)

Use ``--sample`` to emit deterministic offline test events covering all 12 techniques.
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

_SYSLOG_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?:SYS-5-CONFIG_I|VTY_CLI_EXEC|show running-config)", re.I), "NETDEV_SYSLOG_ALERT netdev_cli_exec=true"),
    (re.compile(r"(?:TACACS|RADIUS|AAA-4-FAIL|AUTH_BYPASS_NETDEV)", re.I), "NETDEV_SYSLOG_ALERT netdev_auth_tamper=true"),
    (re.compile(r"(?:SNMP_BULK_WALK|SNMPD.*getbulk|snmpwalk.*1\.3\.6\.1)", re.I), "NETDEV_SYSLOG_ALERT snmp_mib_dump=true"),
    (re.compile(r"(?:COPY_RUNNING_CONFIG|TFTP_CONFIG_EXPORT|NETDEV_CONFIG_DUMP)", re.I), "NETDEV_SYSLOG_ALERT netdev_config_dump=true"),
    (re.compile(r"(?:CONFIG_REPO_ACCESS|NCM_BULK_EXPORT)", re.I), "NETDEV_SYSLOG_ALERT config_repo_dump=true"),
    (re.compile(r"(?:SPAN_MIRROR_PORT|ERSPAN_TUNNEL|TRAFFIC_DUPLICATION)", re.I), "NETDEV_SYSLOG_ALERT traffic_duplication=true"),
    (re.compile(r"(?:BOUNDARY_BRIDGE|DUAL_HOMED_BYPASS)", re.I), "NETDEV_SYSLOG_ALERT network_boundary_bridging=true"),
    (re.compile(r"(?:NAT_TRAVERSAL_TUNNEL|UPNP_PORT_MAP_ABUSE)", re.I), "NETDEV_SYSLOG_ALERT nat_traversal_abuse=true"),
    (re.compile(r"(?:ROMMON_IMAGE_MOD|ROMMONKIT_DETECTED)", re.I), "NETDEV_SYSLOG_ALERT rommonkit_boot=true"),
    (re.compile(r"(?:TFTP_BOOT_OVERRIDE|BOOTP_TFTP_IMAGE)", re.I), "NETDEV_SYSLOG_ALERT tftp_boot_override=true"),
    (re.compile(r"(?:USB_STORAGE_C2_BEACON|REMOVABLE_MEDIA_C2)", re.I), "NETDEV_SYSLOG_ALERT removable_media_c2=true"),
    (re.compile(r"(?:UNAUTHORIZED_USB_NIC|ROGUE_HARDWARE_ADDED|usb-storage.*new high-speed)", re.I), "NETDEV_SYSLOG_ALERT rogue_hardware_added=true"),
]


def parse_netdev_line(line: str, hostname: str = "netdev-collector") -> dict[str, Any] | None:
    raw = line.strip()
    if not raw:
        return None
    for pattern, prefix in _SYSLOG_PATTERNS:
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
    messages = [
        "NETDEV_SYSLOG_ALERT netdev_cli_exec=true device=core-rtr-01 cmd='show running-config'",
        "NETDEV_SYSLOG_ALERT netdev_auth_tamper=true device=core-rtr-01 proto=tacacs+",
        "NETDEV_SYSLOG_ALERT config_repo_dump=true repo=netbox-ncm actor=svc-backup",
        "NETDEV_SYSLOG_ALERT snmp_mib_dump=true oid=1.3.6.1.2.1 src_ip=198.51.100.70",
        "NETDEV_SYSLOG_ALERT netdev_config_dump=true dst=tftp://198.51.100.70/startup-config",
        "NETDEV_SYSLOG_ALERT network_boundary_bridging=true iface=eth1->tun0",
        "NETDEV_SYSLOG_ALERT nat_traversal_abuse=true proto=stun_relay dst=198.51.100.71:3478",
        "NETDEV_SYSLOG_ALERT traffic_duplication=true erspan_dst=198.51.100.72",
        "NETDEV_SYSLOG_ALERT rommonkit_boot=true device=edge-fw-01 bootloader=rommon_tampered",
        "NETDEV_SYSLOG_ALERT tftp_boot_override=true server=198.51.100.73 image=ios-patched.bin",
        "NETDEV_SYSLOG_ALERT removable_media_c2=true device=/dev/sdb1 beacon_file=.sync.dat",
        "NETDEV_SYSLOG_ALERT rogue_hardware_added=true usb_vid_pid=1d6b:0104 class=ethernet_gadget",
    ]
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
        for m in messages
    ]


def post_events(events: list[dict[str, Any]], ingest_url: str, api_key: str) -> int:
    if not events:
        return 204
    body = json.dumps(events).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "agent-id": f"netdev-snmp-watcher-{socket.gethostname()}",
        "hostname": socket.gethostname(),
    }
    if api_key:
        headers["X-API-Key"] = api_key
    req = urllib.request.Request(ingest_url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=15) as resp:
        return int(resp.status)


def poll_syslog_file(path: Path, offset: int, hostname: str) -> tuple[list[dict[str, Any]], int]:
    if not path.exists():
        return [], offset
    size = path.stat().st_size
    if size < offset:
        offset = 0
    events: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8", errors="ignore") as f:
        f.seek(offset)
        for line in f:
            ev = parse_netdev_line(line, hostname=hostname)
            if ev:
                events.append(ev)
        new_offset = f.tell()
    return events, new_offset


def main() -> int:
    parser = argparse.ArgumentParser(description="Forward Network Device / SNMP / Hardware alerts to CyberCore.")
    parser.add_argument("--sample", action="store_true", help="Emit deterministic offline sample events.")
    parser.add_argument("--log-file", default="/var/log/syslog", help="Syslog file to tail.")
    parser.add_argument("--interval", type=int, default=10)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--ingest-url", default=DEFAULT_INGEST_URL)
    parser.add_argument("--api-key", default=DEFAULT_API_KEY)
    args = parser.parse_args()

    if args.sample:
        events = sample_events()
        status = post_events(events, args.ingest_url, args.api_key)
        print(f"Posted {len(events)} sample Network Device/SNMP events -> HTTP {status}")
        return 0

    host = socket.gethostname()
    log_path = Path(args.log_file)
    offset = 0
    while True:
        events, offset = poll_syslog_file(log_path, offset, host)
        if events:
            status = post_events(events, args.ingest_url, args.api_key)
            print(f"Posted {len(events)} Network Device/SNMP alerts -> HTTP {status}")
        if args.once:
            break
        time.sleep(max(3, args.interval))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
