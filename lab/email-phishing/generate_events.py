#!/usr/bin/env python3
"""Append synthetic email/phishing lab telemetry to the collector data files.

This is a telemetry simulator, not a mail server. It writes a small, fixed set
of JSONL events that exercise the email-related Sigma rules already loaded by
MATEKK CyberCore. All addresses, domains, users, and content are fictional.

Run from the repository root:

    python lab/email-phishing/generate_events.py

Do not run this against an untrusted network. The events are synthetic and are
intended only for the isolated lab.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = REPO_ROOT / "collector" / "data"

EMAIL_FILE = DATA_DIR / "email-gateway-lab.jsonl"
PROCESS_FILE = DATA_DIR / "process-lab.jsonl"
M365_FILE = DATA_DIR / "m365-audit-lab.jsonl"

ATTACKER_IP = "198.51.100.55"
PAYLOAD_IP = "198.51.100.60"
M365_ATTACKER_IP = "198.51.100.24"
INTERNAL_IP = "10.20.30.40"


def _timestamp(seconds_ago: int) -> str:
    value = datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _append(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False) + "\n")


def _email(run_id: str, seconds_ago: int, *, subject: str, body: str,
           source_ip: str, recipient: str, url: str | None = None) -> dict[str, Any]:
    event_data: dict[str, Any] = {
        "SourceIp": source_ip,
        "EmailSubject": subject,
        "EmailBody": body,
        "Recipient": recipient,
    }
    if url:
        event_data["EmailURL"] = url
    record: dict[str, Any] = {
        "timestamp": _timestamp(seconds_ago),
        "synthetic": True,
        "lab_run_id": run_id,
        "source_type": "email",
        "platform": "generic",
        "EventData": event_data,
        "log": f"Inbound email from {source_ip}: {body}",
    }
    return record


def _process(run_id: str, seconds_ago: int, *, parent_image: str, image: str,
             command_line: str, user: str = "lab-user") -> dict[str, Any]:
    # EventID 1 takes the Sysmon process-create normalization path, which reads
    # Image/ParentImage/CommandLine from EventData rather than top-level keys.
    return {
        "timestamp": _timestamp(seconds_ago),
        "synthetic": True,
        "lab_run_id": run_id,
        "source": "process",
        "platform": "windows",
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "EventID": "1",
        "EventData": {
            "ParentImage": parent_image,
            "Image": image,
            "CommandLine": command_line,
            "User": user,
        },
        "Message": f"Process create: {parent_image} -> {image} {command_line}",
        "log": f"Process create: {parent_image} -> {image} {command_line}",
    }


def _m365(run_id: str, seconds_ago: int, log: str) -> dict[str, Any]:
    return {
        "timestamp": _timestamp(seconds_ago),
        "synthetic": True,
        "lab_run_id": run_id,
        "source": "log",
        "source_type": "m365_audit",
        "platform": "generic",
        "log": log,
    }


def generate(run_id: str, only: str = "all") -> None:
    recipient = "alice@contoso.test"

    email_events = [
        _email(
            run_id, 60,
            subject="Weekly team agenda",
            body="Attached agenda: attachment=agenda.pdf",
            source_ip=INTERNAL_IP,
            recipient=recipient,
        ),
        _email(
            run_id, 50,
            subject="Urgent: overdue invoice Q4",
            body="Please review attached invoice: attachment=Invoice_Q4_2026.iso",
            source_ip=ATTACKER_IP,
            recipient=recipient,
        ),
        _email(
            run_id, 40,
            subject="Updated policy document",
            body="Please enable macros: attachment=Policy_Update.docm",
            source_ip=ATTACKER_IP,
            recipient=recipient,
        ),
        _email(
            run_id, 30,
            subject="Payroll portal access",
            body="Open the shared file at the portal to review payroll.",
            source_ip=ATTACKER_IP,
            recipient=recipient,
            url=f"https://{PAYLOAD_IP}/share/Payroll_Update.iso",
        ),
    ]

    process_events = [
        _process(
            run_id, 45,
            parent_image=r"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE",
            image=r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            command_line=f'"https://{PAYLOAD_IP}/share/Payroll_Update.iso"',
        ),
        _process(
            run_id, 35,
            parent_image=r"C:\Windows\explorer.exe",
            image=r"C:\Windows\System32\robocopy.exe",
            command_line=r"C:\Users\lab-user\Documents\Outlook Files C:\Temp\mail_backup *.pst /E",
        ),
        _process(
            run_id, 25,
            parent_image=r"C:\Windows\explorer.exe",
            image=r"C:\Windows\System32\notepad.exe",
            command_line="notepad.exe",
        ),
    ]

    m365_events = [
        _m365(
            run_id, 20,
            "m365 workload=Exchange operation=New-InboxRule "
            f"user={recipient} src_ip={M365_ATTACKER_IP} "
            'raw={"Parameters":[{"Name":"ForwardTo","Value":"exfil@evil.example"},'
            '{"Name":"DeleteMessage","Value":"True"}]}',
        ),
        _m365(
            run_id, 15,
            "m365 workload=Exchange operation=MailItemsAccessed "
            f"user={recipient} src_ip={M365_ATTACKER_IP} "
            'raw={"MailAccessType":"Bind","ClientInfoString":"Client=IMAP4"}',
        ),
        _m365(
            run_id, 10,
            "m365 workload=SharePoint operation=FileSyncDownloadedFull "
            f"user={recipient} src_ip={M365_ATTACKER_IP} "
            'raw={"ObjectId":"https://contoso.sharepoint.test/sites/Finance/Q4.xlsx"}',
        ),
        _m365(
            run_id, 5,
            "m365 workload=Exchange operation=Add-MailboxPermission "
            f"user=admin@contoso.test src_ip={M365_ATTACKER_IP} "
            'raw={"AccessRights":"FullAccess","User":"attacker@contoso.test"}',
        ),
        _m365(
            run_id, 2,
            "m365 workload=Exchange operation=UserLoggedIn "
            f"user={recipient} src_ip={INTERNAL_IP}",
        ),
    ]

    email_count = process_count = m365_count = 0
    if only in {"all", "email"}:
        for record in email_events:
            _append(EMAIL_FILE, record)
        email_count = len(email_events)
    if only in {"all", "process"}:
        for record in process_events:
            _append(PROCESS_FILE, record)
        process_count = len(process_events)
    if only in {"all", "m365"}:
        for record in m365_events:
            _append(M365_FILE, record)
        m365_count = len(m365_events)

    print(f"lab_run_id: {run_id}")
    print(f"email events:   {email_count} -> {EMAIL_FILE}")
    print(f"process events: {process_count} -> {PROCESS_FILE}")
    print(f"m365 events:    {m365_count} -> {M365_FILE}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--run-id",
        default=datetime.now(timezone.utc).strftime("email-lab-%Y%m%dT%H%M%SZ"),
        help="identifier written to every event so this batch can be found later",
    )
    parser.add_argument(
        "--only",
        choices=["all", "email", "process", "m365"],
        default="all",
        help="emit only one telemetry stream (default: all)",
    )
    args = parser.parse_args()
    generate(args.run_id, args.only)


if __name__ == "__main__":
    main()
