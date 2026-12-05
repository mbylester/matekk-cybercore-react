#!/usr/bin/env python3
"""Lab-only SMTP receiver that turns real SMTP messages into email-gateway JSONL.

This is a deliberately small SMTP server for the isolated MATEKK CyberCore lab.
It accepts real SMTP connections from the VM network, parses each message, and
appends one JSONL record to collector/data/email-gateway-lab.jsonl so Fluent Bit
and the Sigma pipeline see genuine transport activity.

It does not relay mail, authenticate users, store mailboxes, or contact external
DNS/MX servers. All addresses and content are fictional. Do not expose it to an
untrusted network.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import smtplib
import socketserver
import threading
import time
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
EMAIL_FILE = REPO_ROOT / "collector" / "data" / "email-gateway-lab.jsonl"

MAX_LINE = 8192
MAX_DATA = 2_000_000
URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)

_WRITE_LOCK = threading.Lock()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _append_event(record: dict[str, Any]) -> None:
    EMAIL_FILE.parent.mkdir(parents=True, exist_ok=True)
    with _WRITE_LOCK:
        with EMAIL_FILE.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
            handle.flush()
            os.fsync(handle.fileno())


def _address(arg: str) -> str:
    match = re.search(r"<([^>]*)>", arg)
    if match:
        return match.group(1).strip()
    return arg.strip().split()[0] if arg.strip() else ""


def _decode_part(part: Any) -> str:
    payload = part.get_payload(decode=True) or b""
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except LookupError:
        return payload.decode("utf-8", errors="replace")


class LabSMTPHandler(socketserver.StreamRequestHandler):
    """Minimal ESMTP handler for one inbound connection."""

    def setup(self) -> None:
        super().setup()
        self.peer_ip = self.client_address[0]
        self.sender = ""
        self.recipients: list[str] = []
        self.data_lines: list[str] = []
        self.data_size = 0
        self.in_data = False

    def send(self, line: str) -> None:
        self.wfile.write((line + "\r\n").encode("utf-8"))
        self.wfile.flush()

    def reset_envelope(self) -> None:
        self.sender = ""
        self.recipients = []
        self.data_lines = []
        self.data_size = 0
        self.in_data = False

    def handle(self) -> None:
        self.send("220 contoso.test MATEKK lab SMTP ready")
        while True:
            raw = self.rfile.readline(MAX_LINE)
            if not raw:
                break
            if len(raw) >= MAX_LINE and not raw.endswith(b"\n"):
                self.send("500 line too long")
                continue

            line = raw.decode("utf-8", errors="replace").rstrip("\r\n")

            if self.in_data:
                if line == ".":
                    self.in_data = False
                    raw_message = "\r\n".join(self.data_lines).encode("utf-8")
                    self.data_lines = []
                    self.data_size = 0
                    try:
                        self.process_message(raw_message)
                    except Exception as exc:  # noqa: BLE001
                        print(f"smtplab: message parse failed from {self.peer_ip}: {exc}", flush=True)
                        self.send("451 local processing error")
                    else:
                        self.send("250 OK queued for lab analysis")
                    continue

                if line.startswith(".."):
                    line = line[1:]

                if self.data_size + len(line.encode("utf-8")) + 2 > MAX_DATA:
                    self.send("552 message too large")
                    self.reset_envelope()
                    continue

                self.data_lines.append(line)
                self.data_size += len(line.encode("utf-8")) + 2
                continue

            command, _, argument = line.partition(" ")
            command = command.upper()

            if command in {"EHLO", "HELO"}:
                self.send("250-contoso.test")
                self.send("250-SIZE 2000000")
                self.send("250 OK")
            elif command == "MAIL":
                self.reset_envelope()
                self.sender = _address(argument)
                self.send("250 OK")
            elif command == "RCPT":
                if not self.sender:
                    self.send("503 sender required first")
                    continue
                recipient = _address(argument)
                if not recipient:
                    self.send("501 bad recipient")
                    continue
                self.recipients.append(recipient)
                self.send("250 OK")
            elif command == "DATA":
                if not self.sender or not self.recipients:
                    self.send("503 sender and recipient required")
                    continue
                self.in_data = True
                self.send("354 End data with <CR><LF>.<CR><LF>")
            elif command == "RSET":
                self.reset_envelope()
                self.send("250 OK")
            elif command == "NOOP":
                self.send("250 OK")
            elif command == "VRFY":
                self.send("252 cannot verify, but will accept")
            elif command == "QUIT":
                self.send("221 bye")
                break
            else:
                self.send("502 command not implemented")

    def process_message(self, raw_message: bytes) -> None:
        parsed = BytesParser(policy=policy.default).parsebytes(raw_message)
        subject = str(parsed.get("Subject") or "(no subject)")
        body_parts: list[str] = []
        attachments: list[str] = []

        for part in parsed.walk():
            if part.is_multipart():
                continue
            filename = part.get_filename()
            if filename:
                attachments.append(str(filename))
                continue
            if part.get_content_type() == "text/plain" and part.get_content_disposition() != "attachment":
                body_parts.append(_decode_part(part))

        body = "\n".join(part.strip() for part in body_parts if part.strip()).strip()
        evidence_body = body
        if attachments:
            attachment_marker = "attachment=" + ",".join(attachments)
            evidence_body = f"{body} {attachment_marker}".strip()

        url_match = URL_RE.search(body)
        run_id = str(parsed.get("X-Lab-Run-Id") or f"smtp-lab-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}")
        recipient = ", ".join(self.recipients)

        event_data: dict[str, Any] = {
            "SourceIp": self.peer_ip,
            "EmailSubject": subject,
            "EmailBody": evidence_body,
            "Recipient": recipient,
            "Sender": self.sender,
        }
        if url_match:
            event_data["EmailURL"] = url_match.group(0).rstrip(".,;:)]}>")

        record: dict[str, Any] = {
            "timestamp": _utc_now(),
            "synthetic": False,
            "lab_run_id": run_id,
            "lab_source": "smtp_gateway",
            "source_type": "email",
            "platform": "generic",
            "EventData": event_data,
            "log": f"Inbound email from {self.peer_ip}: {evidence_body}",
        }
        if attachments:
            record["attachments"] = attachments

        _append_event(record)
        print(
            f"smtplab: logged message from {self.peer_ip} run_id={run_id} "
            f"subject={subject!r} attachments={attachments}",
            flush=True,
        )

        forward_host = getattr(self.server, "forward_host", None)
        forward_port = getattr(self.server, "forward_port", None)
        if forward_host and forward_port and self.recipients:
            try:
                with smtplib.SMTP(forward_host, forward_port, timeout=5) as smtp:
                    smtp.sendmail(self.sender or "", self.recipients, raw_message)
                print(f"smtplab: forwarded to mailbox {forward_host}:{forward_port}", flush=True)
            except Exception as exc:  # noqa: BLE001
                print(f"smtplab: mailbox forward failed: {exc}", flush=True)


class LabSMTPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address, handler_cls, forward_host: str | None = None, forward_port: int | None = None):
        super().__init__(server_address, handler_cls)
        self.forward_host = forward_host
        self.forward_port = forward_port


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--host",
        action="append",
        help="interface to bind; repeat for multiple IPs (default: 192.168.4.1 and 192.168.62.1)",
    )
    parser.add_argument("--port", type=int, default=2525, help="SMTP port (default: 2525)")
    parser.add_argument("--forward-host", default="127.0.0.1", help="mailbox SMTP host to forward a copy to (default: 127.0.0.1)")
    parser.add_argument("--forward-port", type=int, default=1025, help="mailbox SMTP port (default: 1025)")
    parser.add_argument("--no-forward", action="store_true", help="disable forwarding to mailbox catcher")
    args = parser.parse_args()

    hosts = args.host or ["192.168.4.1", "192.168.62.1"]
    forward_host = None if args.no_forward else args.forward_host
    forward_port = None if args.no_forward else args.forward_port
    servers: list[LabSMTPServer] = []
    for host in hosts:
        try:
            servers.append(LabSMTPServer((host, args.port), LabSMTPHandler, forward_host=forward_host, forward_port=forward_port))
        except OSError as exc:
            print(f"smtplab: could not bind {host}:{args.port}: {exc}", flush=True)

    if not servers:
        raise SystemExit("smtplab: no SMTP interfaces could be bound")

    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()

    listening = ", ".join(f"{server.server_address[0]}:{args.port}" for server in servers)
    print(f"smtplab: listening on {listening}", flush=True)
    print(f"smtplab: writing events to {EMAIL_FILE}", flush=True)
    if forward_host and forward_port:
        print(f"smtplab: forwarding copies to mailbox {forward_host}:{forward_port}", flush=True)

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("smtplab: stopping", flush=True)
        for server in servers:
            server.shutdown()


if __name__ == "__main__":
    main()
