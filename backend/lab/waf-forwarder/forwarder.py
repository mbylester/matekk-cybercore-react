import json
import logging
import os
import re
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


LOGGER = logging.getLogger("waf-event-forwarder")
AUDIT_LOG_PATH = os.getenv("AUDIT_LOG_PATH", "/var/log/modsecurity/audit.json")
SQLI_RULE_ID = re.compile(r"942\d{3}")
SQLI_MESSAGE = re.compile(r"sql\s*-?\s*injection", re.IGNORECASE)


def event_from_audit_record(record):
    transaction = record.get("transaction", record)
    if not isinstance(transaction, dict):
        return None

    messages = transaction.get("messages", [])
    if not isinstance(messages, list):
        return None

    rule_ids = set()
    sqli_message = False
    for message in messages:
        if not isinstance(message, dict):
            continue
        details = message.get("details", {})
        rule_id = ""
        if isinstance(details, dict):
            rule_id = str(details.get("ruleId", details.get("rule_id", "")))
        if SQLI_RULE_ID.fullmatch(rule_id):
            rule_ids.add(rule_id)
        if SQLI_MESSAGE.search(str(message.get("message", ""))):
            sqli_message = True

    if not rule_ids and not sqli_message:
        return None

    request_data = transaction.get("request", {})
    uri = request_data.get("uri", "/") if isinstance(request_data, dict) else "/"
    rules = ",".join(sorted(rule_ids)) or "OWASP-CRS"
    return {
        "timestamp": time.time(),
        "source": "firewall",
        "source_type": "firewall",
        "platform": "generic",
        "channel": "keycloak_waf",
        "hostname": os.getenv("HOSTNAME", "keycloak-waf"),
        "event_type": "modsec_waf_alert",
        "synthetic": False,
        "source_ip": transaction.get("client_ip") or transaction.get("remote_address"),
        "url": urlsplit(str(uri)).path or "/",
        "log": (
            f"MODSEC_WAF_ALERT rules={rules} "
            "msg=SQL Injection detected by OWASP CRS"
        ),
    }


def forward_event(event):
    siem_url = os.getenv("SIEM_URL", "")
    siem_key = os.getenv("SIEM_KEY", "")
    if not siem_url or not siem_key:
        LOGGER.error("Cannot forward WAF event because SIEM_URL or SIEM_KEY is unset")
        return False

    request = Request(
        siem_url,
        data=json.dumps([event]).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "X-API-Key": siem_key,
            "agent-id": os.getenv("AGENT_ID", "keycloak-waf"),
            "hostname": os.getenv("HOSTNAME", "keycloak-waf"),
        },
        method="POST",
    )
    for attempt in range(3):
        try:
            with urlopen(request, timeout=2) as response:
                response.read()
            return True
        except HTTPError as error:
            error.close()
            if error.code < 500 or attempt == 2:
                LOGGER.error("CyberCore rejected WAF event forwarding with HTTP %s", error.code)
                return False
        except (URLError, TimeoutError) as error:
            if attempt == 2:
                LOGGER.error("Could not forward WAF event after 3 attempts: %s", error)
                return False
        time.sleep(0.25 * (2**attempt))
    return False


def process_audit_line(line):
    try:
        record = json.loads(line)
    except json.JSONDecodeError:
        LOGGER.warning("Skipping malformed ModSecurity audit JSON")
        return

    event = event_from_audit_record(record)
    if event and not forward_event(event):
        LOGGER.error("Failed to forward ModSecurity SQLi detection")


def follow_audit_log(path):
    start_at_end = Path(path).exists()
    while True:
        try:
            stream = open(path, encoding="utf-8")
        except FileNotFoundError:
            time.sleep(0.25)
            continue

        if start_at_end:
            stream.seek(0, os.SEEK_END)
        start_at_end = False
        file_stat = os.fstat(stream.fileno())
        inode = file_stat.st_ino
        LOGGER.info("Following ModSecurity audit log")
        try:
            while True:
                position = stream.tell()
                line = stream.readline()
                if line:
                    if line.endswith("\n"):
                        process_audit_line(line)
                    else:
                        stream.seek(position)
                        time.sleep(0.1)
                    continue

                try:
                    current_stat = os.stat(path)
                except FileNotFoundError:
                    break
                if current_stat.st_ino != inode or current_stat.st_size < stream.tell():
                    break
                time.sleep(0.25)
        finally:
            stream.close()


if __name__ == "__main__":
    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(message)s",
    )
    follow_audit_log(AUDIT_LOG_PATH)
