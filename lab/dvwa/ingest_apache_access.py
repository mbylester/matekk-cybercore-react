#!/usr/bin/env python3
"""Tail a DVWA Apache access log and write CyberCore web_server JSONL.

This bridges DVWA (or any Apache combined-log web lab) into the existing
CyberCore/Fluent Bit pipeline. Fluent Bit already tails
collector/data/web-access-*.jsonl as source_type=web_server, so no collector
config change is needed.

AUTHORIZED LAB USE ONLY.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_LOG = Path(__file__).resolve().parent / "logs" / "access.log"
DEFAULT_OUTPUT = REPO_ROOT / "collector" / "data" / "web-access-dvwa.jsonl"

# Apache combined log format:
# 127.0.0.1 - - [20/Dec/2026:03:32:54 +0000] "GET /path HTTP/1.1" 200 123 "-" "UA"
COMBINED_RE = re.compile(
    r"^(?P<remote>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] "
    r'"(?P<request>(?P<method>[A-Z]+) (?P<url>\S+) (?P<proto>[^"]+)|[^"]*)" '
    r"(?P<status>\d{3}) (?P<bytes>\S+)"
    r'(?: "(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?'
)

APACHE_TIME = "%d/%b/%Y:%H:%M:%S %z"


def parse_apache_time(value: str) -> str:
    try:
        return datetime.strptime(value, APACHE_TIME).astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    except ValueError:
        return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_line(line: str, hostname: str) -> dict | None:
    match = COMBINED_RE.match(line.rstrip("\n"))
    if not match:
        return None
    data = match.groupdict()
    method = data.get("method") or "-"
    url = data.get("url") or data.get("request") or "-"
    status = int(data["status"])
    raw_bytes = data.get("bytes", "-")
    size = 0 if raw_bytes == "-" else int(raw_bytes)
    remote = data.get("remote") or "-"
    user = data.get("user") or "-"
    if user == "-":
        user = "-"
    event = {
        "timestamp": parse_apache_time(data["time"]),
        "source": "web_server",
        "source_type": "web_server",
        "hostname": hostname,
        "remote_addr": remote,
        "src_ip": remote,
        "request": data["request"],
        "method": method,
        "http_method": method,
        "url": url,
        "status": status,
        "http_status": status,
        "bytes": size,
        "user_agent": data.get("ua") or "-",
        "referer": data.get("referer") or "-",
        "user": user,
        "message": f"dvwa {method} {url} returned {status}",
    }
    return event


def append_event(path: Path, event: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(event, separators=(",", ":")) + "\n")


def follow_file(path: Path, output: Path, hostname: str, from_start: bool) -> None:
    print(f"dvwa: tailing {path}")
    print(f"dvwa: writing  {output}")
    while not path.exists():
        print("dvwa: waiting for log file to appear...")
        time.sleep(2)

    with path.open("r", encoding="utf-8", errors="replace") as handle:
        if not from_start:
            handle.seek(0, 2)
        while True:
            line = handle.readline()
            if not line:
                time.sleep(0.5)
                # Handle log rotation/truncation.
                try:
                    if path.stat().st_size < handle.tell():
                        handle.seek(0)
                except FileNotFoundError:
                    time.sleep(1)
                continue
            event = parse_line(line, hostname)
            if event is None:
                continue
            append_event(output, event)
            print(f"dvwa: {event['http_method']} {event['url']} -> {event['http_status']} ({event['remote_addr']})")


def follow_docker(container: str, output: Path, hostname: str, from_start: bool) -> None:
    """Read Apache access logs from a Docker container.

    Uses `docker logs -f`, which works both when Apache writes to stdout/stderr
    (common in container images, including digininja/dvwa) and for general
    container log output. Non-access-log lines are ignored.
    """
    tail_arg = "all" if from_start else "0"
    cmd = ["docker", "logs", "--tail", tail_arg, "-f", container]
    print(f"dvwa: running {' '.join(cmd)}")
    print(f"dvwa: writing  {output}")
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert proc.stdout is not None
    try:
        for line in proc.stdout:
            event = parse_line(line, hostname)
            if event is None:
                continue
            append_event(output, event)
            print(f"dvwa: {event['http_method']} {event['url']} -> {event['http_status']} ({event['remote_addr']})")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def main() -> None:
    parser = argparse.ArgumentParser(description="Tail DVWA Apache access log into CyberCore web_server JSONL")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--log", type=Path, default=None, help=f"Apache access log file to tail (default: {DEFAULT_LOG} when not using --docker-container)")
    source.add_argument("--docker-container", help="Docker container name to read logs from via `docker logs -f` (recommended; works with digininja/dvwa)")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help=f"JSONL output (default: {DEFAULT_OUTPUT})")
    parser.add_argument("--hostname", default="DVWA-LAB", help="hostname field emitted in events (default: DVWA-LAB)")
    parser.add_argument("--from-start", action="store_true", help="Read existing log lines instead of only new ones")
    args = parser.parse_args()

    try:
        if args.docker_container:
            follow_docker(args.docker_container, args.output.resolve(), args.hostname, args.from_start)
        else:
            log_path = (args.log or DEFAULT_LOG).resolve()
            follow_file(log_path, args.output.resolve(), args.hostname, args.from_start)
    except KeyboardInterrupt:
        print("\ndvwa: stopped")


if __name__ == "__main__":
    main()
