"""Scoped YARA file-drop watcher for MATEKK CyberCore.

Watches user-writable staging directories (e.g., C:\\Temp, C:\\Users\\Public),
skips files larger than --max-mb (default 20 MB) to avoid CPU spikes, runs YARA
(or a pure-Python fallback signature check if yara64/yara is not installed),
and ships matching events to CyberCore's /api/events/fluent-bit endpoint.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import time
import urllib.request
from pathlib import Path

from state_store import load_state, save_state

SAMPLE_HITS = [
    {"rule": "CyberCore_Binary_Padding_Overlay", "mitre": "T1027.001", "path": r"C:\Temp\padded_implant.exe"},
    {"rule": "CyberCore_Software_Packing_UPX_MPRESS", "mitre": "T1027.002", "path": r"C:\Users\Public\agent_upx.exe"},
    {"rule": "CyberCore_Steganography_Appended_PE_In_Image", "mitre": "T1027.003", "path": r"C:\Temp\logo_stego.png"},
    {"rule": "CyberCore_Stripped_Or_Reflective_PE", "mitre": "T1027.008", "path": r"C:\Temp\reflective.dll"},
    {"rule": "CyberCore_Embedded_Base64_PE_In_File", "mitre": "T1027.009", "path": r"C:\Users\Public\dropper.svg"},
]


def _load_dotenv_into_env() -> None:
    env_path = Path(__file__).resolve().parents[1] / "backend" / ".env"
    if not env_path.is_file():
        return
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def _scan_with_yara_cli(yara_bin: str, rules_file: Path, target: Path) -> list[str]:
    proc = subprocess.run(
        [yara_bin, str(rules_file), str(target)],
        capture_output=True,
        text=True,
        timeout=15,
    )
    hits: list[str] = []
    for line in proc.stdout.splitlines():
        parts = line.strip().split(" ", 1)
        if parts and parts[0]:
            hits.append(parts[0])
    return hits


def _scan_fallback(target: Path) -> list[str]:
    data = target.read_bytes()
    hits: list[str] = []
    is_pe = data.startswith(b"MZ")
    if is_pe and (data.count(b"\x00" * 32) > 512 or data.count(b"\x90" * 32) > 64):
        hits.append("CyberCore_Binary_Padding_Overlay")
    if is_pe and any(m in data for m in (b"UPX0", b"UPX1", b"UPX!", b".MPRESS")):
        hits.append("CyberCore_Software_Packing_UPX_MPRESS")
    if data.startswith((b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF89a")) and (
        b"This program cannot be run in DOS mode" in data or b"powershell" in data.lower()
    ):
        hits.append("CyberCore_Steganography_Appended_PE_In_Image")
    if is_pe and b"ReflectiveLoader" in data:
        hits.append("CyberCore_Stripped_Or_Reflective_PE")
    if b"TVqQAAMAAAAEAAAA" in data or b"TVpQAAIAAAAEAA8A" in data:
        hits.append("CyberCore_Embedded_Base64_PE_In_File")
    return hits


def _to_cybercore_event(rule_name: str, file_path: str, sha256: str = "") -> dict:
    host = os.getenv("COMPUTERNAME") or os.getenv("HOSTNAME") or "yara-sensor"
    return {
        "timestamp": time.time(),
        "source": "log",
        "source_type": "yara",
        "platform": "generic",
        "channel": "yara-scanner",
        "hostname": host,
        "log": f"yara_match rule={rule_name} target_file={file_path} sha256={sha256}",
    }


def _post_to_cybercore(events: list[dict], host: str, port: str, api_key: str) -> None:
    if not events:
        return
    url = f"http://{host}:{port}/api/events/fluent-bit"
    req = urllib.request.Request(
        url,
        data=json.dumps(events).encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-API-Key": api_key,
            "agent-id": "yara-watcher",
            "hostname": events[0]["hostname"],
        },
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        print(f"Shipped {len(events)} YARA match event(s) -> HTTP {resp.status}")


def _scan_paths(
    watch: list[str],
    max_bytes: int,
    rules_file: Path,
    yara_bin: str | None,
    seen: dict[str, str],
) -> tuple[list[dict], dict[str, str]]:
    batch: list[dict] = []
    updated = dict(seen)
    for root in watch:
        rpath = Path(root)
        if not rpath.is_dir():
            continue
        for item in rpath.rglob("*"):
            if not item.is_file():
                continue
            try:
                size = item.stat().st_size
                if size == 0 or size > max_bytes:
                    continue
                digest = hashlib.sha256(item.read_bytes()).hexdigest()
            except OSError:
                continue
            key = str(item.resolve())
            if updated.get(key) == digest:
                continue
            updated.pop(key, None)
            updated[key] = digest
            hits = (
                _scan_with_yara_cli(yara_bin, rules_file, item)
                if yara_bin
                else _scan_fallback(item)
            )
            for rule_name in hits:
                batch.append(_to_cybercore_event(rule_name, key, digest))
    return batch, updated


def main() -> None:
    parser = argparse.ArgumentParser(description="Scoped YARA watcher for MATEKK CyberCore")
    parser.add_argument("--sample", action="store_true", help="Send built-in sample YARA hits")
    parser.add_argument("--watch", nargs="*", default=[r"C:\Temp", r"C:\Users\Public"], help="Directories to watch")
    parser.add_argument("--max-mb", type=int, default=20, help="Skip files larger than this size (MB)")
    parser.add_argument("--interval", type=int, default=10, help="Poll interval in seconds")
    parser.add_argument("--state-file", type=Path, help="Durable file deduplication state path")
    args = parser.parse_args()

    _load_dotenv_into_env()
    siem_host = os.getenv("SIEM_HOST", "127.0.0.1")
    siem_port = os.getenv("SIEM_PORT", "8000")
    siem_key = os.getenv("SIEM_KEY", "")
    if not siem_key:
        raise SystemExit("SIEM_KEY is required (set in env or backend/.env)")

    if args.max_mb < 1 or args.interval < 1:
        raise SystemExit("--max-mb and --interval must be positive")

    if args.sample:
        events = [_to_cybercore_event(item["rule"], item["path"]) for item in SAMPLE_HITS]
        _post_to_cybercore(events, siem_host, siem_port, siem_key)
        return

    rules_file = Path(__file__).resolve().parent / "yara" / "cybercore_evasion.yar"
    yara_bin = shutil.which("yara64") or shutil.which("yara")
    max_bytes = args.max_mb * 1024 * 1024
    state_path = args.state_file or Path(
        os.getenv(
            "YARA_STATE_FILE",
            Path(__file__).resolve().parent / "data" / "yara-state.json",
        )
    )
    state = load_state(state_path)
    seen = state.get("seen", {})
    if not isinstance(seen, dict) or not all(
        isinstance(key, str) and isinstance(value, str) for key, value in seen.items()
    ):
        raise RuntimeError(f"{state_path}: seen must be a string mapping")

    print(f"Watching {args.watch} (max {args.max_mb} MB, yara_cli={yara_bin or 'python-fallback'})")
    while True:
        batch, seen = _scan_paths(args.watch, max_bytes, rules_file, yara_bin, seen)
        if batch:
            _post_to_cybercore(batch, siem_host, siem_port, siem_key)
        seen = dict(list(seen.items())[-10000:])
        save_state(state_path, {**state, "seen": seen})
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
