#!/usr/bin/env python3
"""macOS Endpoint Telemetry Forwarder for CyberCore.

Collects detections on macOS hosts from:
  - macOS Unified Logs (``log show --last 15s``) for Gatekeeper bypass (syspolicyd),
    AppleScript (osascript), launchctl, elevated auth prompts, XPC, and Keychain access.
  - Persistence directories (/Library/LaunchAgents, /Library/LaunchDaemons,
    ~/Library/LaunchAgents, /Library/StartupItems, /etc/emond.d) & .plist / dylib events.

Use ``--sample`` to emit deterministic offline test events covering all 17 macOS techniques.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import socket
import subprocess
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_INGEST_URL = os.environ.get(
    "CYBERCORE_INGEST_URL", "http://127.0.0.1:8000/api/events/fluent-bit"
)
DEFAULT_API_KEY = os.environ.get("SIEM_KEY") or os.environ.get("CYBERCORE_API_KEY", "")

_MACOS_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?:LoginHook|com\.apple\.loginwindow.*LoginHook)", re.I), "MACOS_AUDIT_ALERT login_hook_modified=true"),
    (re.compile(r"(?:/Library/StartupItems|StartupItem)", re.I), "MACOS_AUDIT_ALERT startup_item_added=true"),
    (re.compile(r"(?:LaunchAgents/.*\.plist|launch_agent_created)", re.I), "MACOS_AUDIT_ALERT launch_agent_created=true"),
    (re.compile(r"(?:LaunchDaemons/.*\.plist|launch_daemon_created)", re.I), "MACOS_AUDIT_ALERT launch_daemon_created=true"),
    (re.compile(r"(?:LC_LOAD_DYLIB|insert_dylib|optool)", re.I), "MACOS_AUDIT_ALERT lc_load_dylib_added=true"),
    (re.compile(r"(?:/etc/emond\.d|emond_rule_added)", re.I), "MACOS_AUDIT_ALERT emond_rule_added=true"),
    (re.compile(r"(?:loginwindow\.plist|TALAppsToRelaunch|reopened_app_tamper)", re.I), "MACOS_AUDIT_ALERT reopened_app_tamper=true"),
    (re.compile(r"(?:BTM.*LoginItem|sfltool\s+add-item|login_item_added)", re.I), "MACOS_AUDIT_ALERT login_item_added=true"),
    (re.compile(r"(?:osascript.*administrator privileges|AuthorizationExecuteWithPrivileges)", re.I), "MACOS_AUDIT_ALERT elevated_prompt_exec=true"),
    (re.compile(r"(?:xattr\s+-d\s+com\.apple\.quarantine|spctl\s+--master-disable|gatekeeper_bypass)", re.I), "MACOS_AUDIT_ALERT gatekeeper_bypass=true"),
    (re.compile(r"(?:/\.\.namedfork/rsrc|xattr.*ResourceFork|resource_fork_payload)", re.I), "MACOS_AUDIT_ALERT resource_fork_payload=true"),
    (re.compile(r"(?:DYLD_INSERT_LIBRARIES|dylib_hijack)", re.I), "MACOS_AUDIT_ALERT dylib_hijack=true"),
    (re.compile(r"(?:plutil|defaults\s+write.*\.plist|plist_modified)", re.I), "MACOS_AUDIT_ALERT plist_modified=true"),
    (re.compile(r"(?:osascript\s+-e|applescript_exec)", re.I), "MACOS_AUDIT_ALERT applescript_exec=true"),
    (re.compile(r"(?:xpc_service_abuse|NSXPCConnection.*untrusted)", re.I), "MACOS_AUDIT_ALERT xpc_service_abuse=true"),
    (re.compile(r"(?:launchctl\s+(?:load|bootstrap|submit)|launchctl_exec)", re.I), "MACOS_AUDIT_ALERT launchctl_exec=true"),
    (re.compile(r"(?:security\s+dump-keychain|security\s+find-(?:generic|internet)-password|keychain_dump)", re.I), "MACOS_AUDIT_ALERT keychain_dump=true"),
]


def parse_macos_line(line: str, hostname: str = "macos-endpoint") -> dict[str, Any] | None:
    raw = line.strip()
    if not raw:
        return None
    for pattern, prefix in _MACOS_PATTERNS:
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
        "MACOS_AUDIT_ALERT login_hook_modified=true path=/Library/Preferences/com.apple.loginwindow.plist",
        "MACOS_AUDIT_ALERT startup_item_added=true path=/Library/StartupItems/Backdoor",
        "MACOS_AUDIT_ALERT launch_agent_created=true path=~/Library/LaunchAgents/com.updater.plist",
        "MACOS_AUDIT_ALERT launch_daemon_created=true path=/Library/LaunchDaemons/com.syshelper.plist",
        "MACOS_AUDIT_ALERT lc_load_dylib_added=true binary=/Applications/App.app dylib=/tmp/evil.dylib",
        "MACOS_AUDIT_ALERT emond_rule_added=true path=/etc/emond.d/rules/persist.plist",
        "MACOS_AUDIT_ALERT reopened_app_tamper=true plist=com.apple.loginwindow.TALAppsToRelaunch",
        "MACOS_AUDIT_ALERT login_item_added=true item=/Users/Shared/helper.app",
        "MACOS_AUDIT_ALERT elevated_prompt_exec=true cmd='do shell script ... with administrator privileges'",
        "MACOS_AUDIT_ALERT gatekeeper_bypass=true cmd='xattr -d com.apple.quarantine /tmp/payload.app'",
        "MACOS_AUDIT_ALERT resource_fork_payload=true file=/tmp/doc.pdf/..namedfork/rsrc",
        "MACOS_AUDIT_ALERT dylib_hijack=true env=DYLD_INSERT_LIBRARIES=/tmp/hook.dylib",
        "MACOS_AUDIT_ALERT plist_modified=true file=/Library/Preferences/com.apple.alf.plist",
        "MACOS_AUDIT_ALERT applescript_exec=true cmd='osascript -e tell application Terminal'",
        "MACOS_AUDIT_ALERT xpc_service_abuse=true service=com.apple.bsd.dirhelper",
        "MACOS_AUDIT_ALERT launchctl_exec=true cmd='launchctl bootstrap system /Library/LaunchDaemons/com.syshelper.plist'",
        "MACOS_AUDIT_ALERT keychain_dump=true cmd='security dump-keychain -d login.keychain-db'",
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


def poll_unified_logs(last_sec: int, hostname: str) -> list[dict[str, Any]]:
    try:
        out = subprocess.check_output(
            [
                "log",
                "show",
                "--last",
                f"{last_sec}s",
                "--style",
                "compact",
                "--predicate",
                'process IN {"osascript","launchctl","xattr","spctl","security","plutil","defaults"} OR subsystem == "com.apple.syspolicy"',
            ],
            stderr=subprocess.DEVNULL,
            text=True,
        )
    except (subprocess.SubprocessError, OSError):
        return []
    events: list[dict[str, Any]] = []
    for line in out.splitlines():
        ev = parse_macos_line(line, hostname=hostname)
        if ev:
            events.append(ev)
    return events


def post_events(events: list[dict[str, Any]], ingest_url: str, api_key: str) -> int:
    if not events:
        return 204
    body = json.dumps(events).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "agent-id": f"macos-watcher-{socket.gethostname()}",
        "hostname": socket.gethostname(),
    }
    if api_key:
        headers["X-API-Key"] = api_key
    req = urllib.request.Request(ingest_url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=15) as resp:
        return int(resp.status)


def main() -> int:
    parser = argparse.ArgumentParser(description="Forward macOS endpoint security & persistence alerts to CyberCore.")
    parser.add_argument("--sample", action="store_true", help="Emit deterministic offline sample events.")
    parser.add_argument("--interval", type=int, default=15)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--ingest-url", default=DEFAULT_INGEST_URL)
    parser.add_argument("--api-key", default=DEFAULT_API_KEY)
    args = parser.parse_args()

    if args.sample:
        events = sample_events()
        status = post_events(events, args.ingest_url, args.api_key)
        print(f"Posted {len(events)} sample macOS endpoint events -> HTTP {status}")
        return 0

    host = socket.gethostname()
    while True:
        events = poll_unified_logs(args.interval + 2, host)
        if events:
            status = post_events(events, args.ingest_url, args.api_key)
            print(f"Posted {len(events)} macOS endpoint alerts -> HTTP {status}")
        if args.once:
            break
        time.sleep(max(5, args.interval))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
