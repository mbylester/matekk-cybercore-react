#!/usr/bin/env python3
"""Firmware, Crypto, Supply-Chain & DLP/OOB Exfiltration Forwarder for CyberCore.

Collects detections from:
  - UEFI / TPM / Secure Boot / OS image integrity logs (T1542.*, T1601.*)
  - Weak cipher / key-space / crypto-hardware disablement alerts (T1600.*)
  - CI/CD SBOM / package hash mismatch & vendor federation abuse (T1195.*, T1199)
  - Impersonation, Slack/Teams chat secret scraping & Bluetooth/OOB exfil (T1656, T1552.008, T1011.*)

Use ``--sample`` to emit deterministic offline test events covering all 19 techniques.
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
    (re.compile(r"(?:PRE_OS_BOOT_ALERT|SECURE_BOOT_VIOLATION)", re.I), "INTEGRITY_ALERT pre_os_boot_tamper=true"),
    (re.compile(r"(?:UEFI_FIRMWARE_MOD|BIOS_FLASH_UNVERIFIED)", re.I), "INTEGRITY_ALERT system_firmware_tamper=true"),
    (re.compile(r"(?:COMPONENT_FW_HASH_MISMATCH|NIC_NVME_FW_MOD)", re.I), "INTEGRITY_ALERT component_firmware_tamper=true"),
    (re.compile(r"(?:BOOTKIT_MBR_MOD|TPM_PCR0_MISMATCH)", re.I), "INTEGRITY_ALERT bootkit_detected=true"),
    (re.compile(r"(?:CRYPTO_POLICY_WEAKENED|LEGACY_CIPHER_ENABLED)", re.I), "INTEGRITY_ALERT weaken_encryption=true"),
    (re.compile(r"(?:WEAK_KEY_SPACE|RSA_512_KEY|EXPORT_CIPHER_40BIT)", re.I), "INTEGRITY_ALERT reduce_key_space=true"),
    (re.compile(r"(?:CRYPTO_HW_DISABLED|AES_NI_OFFLOAD_DISABLED|HSM_BYPASS)", re.I), "INTEGRITY_ALERT disable_crypto_hw=true"),
    (re.compile(r"(?:SYS_IMAGE_MODIFIED|OS_IMAGE_SIGNATURE_FAIL)", re.I), "INTEGRITY_ALERT modify_system_image=true"),
    (re.compile(r"(?:SYS_IMAGE_PATCHED|KERNEL_LIVEPATCH_UNSIGNED)", re.I), "INTEGRITY_ALERT patch_system_image=true"),
    (re.compile(r"(?:SYS_IMAGE_DOWNGRADE|FIRMWARE_ROLLBACK_DETECTED)", re.I), "INTEGRITY_ALERT downgrade_system_image=true"),
    (re.compile(r"(?:SUPPLY_CHAIN_ALERT|SBOM_ATTESTATION_FAIL)", re.I), "SUPPLY_CHAIN_ALERT supply_chain_compromise=true"),
    (re.compile(r"(?:TYPOSQUAT_PKG|NPM_PYPI_HASH_MISMATCH)", re.I), "SUPPLY_CHAIN_ALERT dev_dependency_compromise=true"),
    (re.compile(r"(?:SIGNED_BUILD_TAMPERED|CI_ARTIFACT_CHECKSUM_FAIL)", re.I), "SUPPLY_CHAIN_ALERT software_supply_chain=true"),
    (re.compile(r"(?:HW_SERIAL_TAMPER|HARDWARE_SUPPLY_CHAIN_FAIL)", re.I), "SUPPLY_CHAIN_ALERT hardware_supply_chain=true"),
    (re.compile(r"(?:VENDOR_FEDERATION_ABUSE|MSP_TRUST_ANOMALY)", re.I), "SUPPLY_CHAIN_ALERT trusted_relationship_abuse=true"),
    (re.compile(r"(?:BEC_IMPERSONATION|EXECUTIVE_SPOOF_ALERT)", re.I), "DLP_OOB_ALERT impersonation_detected=true"),
    (re.compile(r"(?:CHAT_CREDENTIAL_SCRAPE|SLACK_TEAMS_SECRET_LEAK)", re.I), "DLP_OOB_ALERT chat_credential_scrape=true"),
    (re.compile(r"(?:OOB_NET_EXFIL|CELLULAR_MODEM_EXFIL)", re.I), "DLP_OOB_ALERT oob_network_exfil=true"),
    (re.compile(r"(?:BLUETOOTH_OBEX_SEND|HCI_BULK_EXFIL)", re.I), "DLP_OOB_ALERT bluetooth_exfil=true"),
]


def parse_integrity_line(line: str, hostname: str = "integrity-collector") -> dict[str, Any] | None:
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
    messages = [
        "INTEGRITY_ALERT pre_os_boot_tamper=true stage=dxe secure_boot=disabled",
        "INTEGRITY_ALERT system_firmware_tamper=true vendor=uefi_flash_unverified",
        "INTEGRITY_ALERT component_firmware_tamper=true device=nvme0n1",
        "INTEGRITY_ALERT bootkit_detected=true pcr0=mismatch mbr_hash=changed",
        "INTEGRITY_ALERT weaken_encryption=true policy=LEGACY_TLS10",
        "INTEGRITY_ALERT reduce_key_space=true cipher=EXP-RC4-MD5 bits=40",
        "INTEGRITY_ALERT disable_crypto_hw=true device=hsm0 action=bypass",
        "INTEGRITY_ALERT modify_system_image=true image=/boot/vmlinuz sig=invalid",
        "INTEGRITY_ALERT patch_system_image=true module=unsigned_patch.ko",
        "INTEGRITY_ALERT downgrade_system_image=true from_ver=24.2 to_ver=21.1",
        "SUPPLY_CHAIN_ALERT supply_chain_compromise=true pipeline=prod-release",
        "SUPPLY_CHAIN_ALERT dev_dependency_compromise=true pkg=reqeusts-2.31.0",
        "SUPPLY_CHAIN_ALERT software_supply_chain=true artifact=app-release.tar.gz",
        "SUPPLY_CHAIN_ALERT hardware_supply_chain=true bmc_mac=unexpected",
        "SUPPLY_CHAIN_ALERT trusted_relationship_abuse=true partner=vendor-sso",
        "DLP_OOB_ALERT impersonation_detected=true claimed_sender=cfo@corp.local",
        "DLP_OOB_ALERT chat_credential_scrape=true platform=slack_api count=120",
        "DLP_OOB_ALERT oob_network_exfil=true medium=wwan0 bytes=48201920",
        "DLP_OOB_ALERT bluetooth_exfil=true iface=hci0 proto=obex_ftp bytes=9420800",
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
        "agent-id": f"fw-supplychain-dlp-{socket.gethostname()}",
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
            ev = parse_integrity_line(line, hostname=hostname)
            if ev:
                events.append(ev)
        new_offset = f.tell()
    return events, new_offset


def main() -> int:
    parser = argparse.ArgumentParser(description="Forward Firmware/Crypto/Supply-Chain/DLP alerts to CyberCore.")
    parser.add_argument("--sample", action="store_true", help="Emit deterministic offline sample events.")
    parser.add_argument("--log-file", default="/var/log/syslog", help="Log file to tail.")
    parser.add_argument("--interval", type=int, default=10)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--ingest-url", default=DEFAULT_INGEST_URL)
    parser.add_argument("--api-key", default=DEFAULT_API_KEY)
    args = parser.parse_args()

    if args.sample:
        events = sample_events()
        status = post_events(events, args.ingest_url, args.api_key)
        print(f"Posted {len(events)} sample Firmware/SupplyChain/DLP events -> HTTP {status}")
        return 0

    host = socket.gethostname()
    log_path = Path(args.log_file)
    offset = 0
    while True:
        events, offset = poll_file(log_path, offset, host)
        if events:
            status = post_events(events, args.ingest_url, args.api_key)
            print(f"Posted {len(events)} Firmware/SupplyChain/DLP alerts -> HTTP {status}")
        if args.once:
            break
        time.sleep(max(3, args.interval))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
