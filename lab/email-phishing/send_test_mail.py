#!/usr/bin/env python3
"""Send real SMTP lab messages to the local MATEKK lab SMTP gateway.

This client only talks to the lab gateway on the VM network. It uses synthetic
addresses and harmless dummy attachments. It never resolves external domains or
delivers mail outside the lab.
"""

from __future__ import annotations

import argparse
import smtplib
from datetime import datetime, timezone
from email.message import EmailMessage
from typing import Any

DEFAULT_HOST = "192.168.4.1"
DEFAULT_PORT = 2525
DEFAULT_SENDER = "bob@adversary.test"
DEFAULT_RECIPIENT = "alice@contoso.test"

DUMMY_ATTACHMENT = b"MATEKK lab synthetic attachment placeholder only.\n"


def _run_id() -> str:
    return "smtp-mail-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _scenario_message(
    scenario: str,
    sender: str,
    recipient: str,
    run_id: str,
) -> tuple[EmailMessage, str]:
    descriptions = {
        "attachment-iso": "ISO container attachment; expected 5638 and 5811",
        "attachment-docm": "macro document attachment; expected 5638 and 5811",
        "link-lure": "payload URL in body; email rule should not alert by itself",
        "benign": "PDF agenda attachment; expected no alert",
    }

    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = recipient
    msg["X-Lab-Run-Id"] = run_id

    if scenario == "attachment-iso":
        msg["Subject"] = "Urgent: overdue invoice Q4"
        msg.set_content("Please review the attached invoice for Q4.\n")
        msg.add_attachment(
            DUMMY_ATTACHMENT,
            maintype="application",
            subtype="octet-stream",
            filename="Invoice_Q4_2026.iso",
        )
    elif scenario == "attachment-docm":
        msg["Subject"] = "Updated policy document"
        msg.set_content("Please enable macros to view the updated policy.\n")
        msg.add_attachment(
            DUMMY_ATTACHMENT,
            maintype="application",
            subtype="octet-stream",
            filename="Policy_Update.docm",
        )
    elif scenario == "link-lure":
        msg["Subject"] = "Payroll portal access"
        msg.set_content(
            "Open the shared file at the portal to review payroll.\n"
            "https://198.51.100.60/share/Payroll_Update.iso\n"
        )
    elif scenario == "benign":
        msg["Subject"] = "Weekly team agenda"
        msg.set_content("Attached is the agenda for this week's meeting.\n")
        msg.add_attachment(
            DUMMY_ATTACHMENT,
            maintype="application",
            subtype="pdf",
            filename="agenda.pdf",
        )
    else:
        raise ValueError(f"unknown scenario: {scenario}")

    return msg, descriptions[scenario]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default=DEFAULT_HOST, help=f"lab SMTP host (default: {DEFAULT_HOST})")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"lab SMTP port (default: {DEFAULT_PORT})")
    parser.add_argument("--sender", default=DEFAULT_SENDER, help=f"synthetic sender (default: {DEFAULT_SENDER})")
    parser.add_argument(
        "--recipient",
        default=DEFAULT_RECIPIENT,
        help=f"synthetic recipient (default: {DEFAULT_RECIPIENT})",
    )
    parser.add_argument("--run-id", default=_run_id(), help="run ID written to each generated gateway event")
    parser.add_argument(
        "--scenario",
        choices=["all", "attachment-iso", "attachment-docm", "link-lure", "benign"],
        default="all",
        help="which lab message to send (default: all)",
    )
    args = parser.parse_args()

    scenarios: list[str]
    if args.scenario == "all":
        scenarios = ["attachment-iso", "attachment-docm", "link-lure", "benign"]
    else:
        scenarios = [args.scenario]

    print(f"lab_run_id: {args.run_id}")
    print(f"SMTP target: {args.host}:{args.port}")

    with smtplib.SMTP(args.host, args.port, timeout=10) as smtp:
        for scenario in scenarios:
            message: Any
            message, description = _scenario_message(
                scenario,
                args.sender,
                args.recipient,
                args.run_id,
            )
            smtp.send_message(message)
            print(f"sent {scenario}: {description}")


if __name__ == "__main__":
    main()
