"""Focused parsers for common syslog, firewall, and HTTP access log formats."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

_RFC5424 = re.compile(
    r"^<(?P<pri>\d{1,3})>1\s+(?P<ts>\S+)\s+(?P<host>\S+)\s+"
    r"(?P<app>\S+)\s+(?P<procid>\S+)\s+(?P<msgid>\S+)\s+"
    r"(?P<sd>-|\[.*?\])(?:\s+(?P<message>.*))?$"
)
_RFC3164 = re.compile(
    r"^<(?P<pri>\d{1,3})>(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+"
    r"\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"(?P<app>[\w./-]+)(?:\[(?P<procid>\d+)\])?:\s*(?P<message>.*)$"
)
_COMMON_ACCESS = re.compile(
    r'^(?P<remote_addr>\S+)\s+\S+\s+(?P<remote_user>\S+)\s+'
    r'\[(?P<ts>[^]]+)\]\s+"(?P<request>[^"]*)"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?$'
)
_WINDOWS_FIREWALL_FIELDS = (
    "date", "time", "action", "protocol", "src_ip", "dst_ip", "src_port",
    "dst_port", "size", "tcpflags", "tcpsyn", "tcpack", "tcpwin",
    "icmptype", "icmpcode", "info", "path",
)
_KEY_VALUE = re.compile(
    r'(?P<key>[A-Za-z][\w.-]*)=(?:"(?P<quoted>[^"]*)"|(?P<value>[^\s,]+))'
)
_SSH_AUTH = re.compile(
    r"\b(?:Failed|Accepted)\s+\S+.*?\sfor\s+"
    r"(?:invalid user\s+)?(?P<user>[^\s]+)\s+from\s+"
    r"(?P<src_ip>[0-9A-Fa-f:.]+)\s+port\b",
    re.IGNORECASE,
)
_SSH_INVALID_USER = re.compile(
    r"\bInvalid user\s+(?P<user>[^\s]+)\s+from\s+"
    r"(?P<src_ip>[0-9A-Fa-f:.]+)(?:\s|$)",
    re.IGNORECASE,
)

_SYSLOG_LEVELS = {
    0: "critical",
    1: "critical",
    2: "critical",
    3: "error",
    4: "warning",
    5: "info",
    6: "info",
    7: "debug",
}


def _syslog_time(value: str, *, rfc3164: bool) -> float | None:
    if value in {"", "-", "*"}:
        return None
    try:
        if rfc3164:
            year = datetime.now(timezone.utc).year
            parsed = datetime.strptime(f"{year} {value}", "%Y %b %d %H:%M:%S")
            parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.timestamp()
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    except ValueError:
        return None


def _ssh_auth_fields(message: str) -> dict[str, str]:
    match = _SSH_AUTH.search(message) or _SSH_INVALID_USER.search(message)
    if not match:
        return {}
    return {"user": match.group("user"), "src_ip": match.group("src_ip")}


def parse_syslog_record(record: dict[str, Any], message: str) -> dict[str, Any]:
    """Parse RFC 5424, RFC 3164, or a structured syslog JSON record."""
    match = _RFC5424.match(message)
    parser_name = "syslog_rfc5424"
    rfc3164 = False
    if match is None:
        match = _RFC3164.match(message)
        parser_name = "syslog_rfc3164"
        rfc3164 = match is not None

    if match:
        parsed = match.groupdict()
        pri = int(parsed["pri"])
        severity_id = pri % 8
        result = {
            "message": parsed.get("message") or "",
            "event_time": _syslog_time(parsed.get("ts") or "", rfc3164=rfc3164),
            "hostname": None if parsed.get("host") == "-" else parsed.get("host"),
            "app_name": None if parsed.get("app") == "-" else parsed.get("app"),
            "process_id": None if parsed.get("procid") == "-" else parsed.get("procid"),
            "syslog_message_id": None if parsed.get("msgid") == "-" else parsed.get("msgid"),
            "syslog_facility": pri // 8,
            "syslog_severity": severity_id,
            "level": _SYSLOG_LEVELS[severity_id],
            "parser_name": parser_name,
        }
        result.update(_ssh_auth_fields(message))
        return {key: value for key, value in result.items() if value is not None}

    structured = record.get("fields") if isinstance(record.get("fields"), dict) else record
    priority = record.get("pri", record.get("priority"))
    if priority is not None:
        try:
            priority = int(priority)
            severity_id = priority % 8
        except (TypeError, ValueError):
            severity_id = None
    else:
        severity_id = None
    result = {
        "message": str(structured.get("message") or structured.get("log") or message),
        "hostname": structured.get("hostname") or structured.get("host"),
        "app_name": structured.get("app_name") or structured.get("appname"),
        "process_id": structured.get("procid") or structured.get("process_id"),
        "syslog_message_id": structured.get("msgid"),
        "syslog_facility": structured.get("facility"),
        "syslog_severity": severity_id if severity_id is not None else structured.get("severity"),
        "level": structured.get("level") or (
            _SYSLOG_LEVELS[severity_id] if severity_id is not None else ""
        ),
        "event_time": structured.get("timestamp") or structured.get("time"),
        "parser_name": "syslog_json",
    }
    result.update(_ssh_auth_fields(message))
    return {key: value for key, value in result.items() if value not in (None, "")}


def _normalized_key(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.lower())


def _record_fields(record: dict[str, Any]) -> dict[str, Any]:
    """Flatten nested fields or W3C field/value arrays into one lookup map."""
    fields: dict[str, Any] = dict(record)
    nested = record.get("fields")
    if isinstance(nested, dict):
        fields.update(nested)
    names = record.get("field_names") or record.get("fields_header")
    values = record.get("values") or record.get("field_values")
    if isinstance(names, str):
        names = names.removeprefix("#Fields:").split()
    if isinstance(names, list) and isinstance(values, (list, tuple)):
        fields.update(dict(zip(names, values)))
    return {_normalized_key(str(key)): value for key, value in fields.items()}


def _pick(fields: dict[str, Any], *names: str) -> Any:
    for name in names:
        value = fields.get(_normalized_key(name))
        if value not in (None, "", "-"):
            return value
    return None


def _int_or_none(value: Any) -> int | None:
    try:
        return int(value) if value not in (None, "", "-") else None
    except (TypeError, ValueError):
        return None


def _windows_firewall_time(date: Any, time: Any) -> float | None:
    if not date or not time or date == "-" or time == "-":
        return None
    try:
        parsed = datetime.strptime(f"{date} {time}", "%Y-%m-%d %H:%M:%S")
        return parsed.replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return None


def parse_firewall_record(record: dict[str, Any], message: str) -> dict[str, Any]:
    """Parse common firewall JSON/key-value records and Windows W3C rows."""
    fields = _record_fields(record)
    w3c = bool(
        record.get("field_names")
        or record.get("fields_header")
        or record.get("parser_name") == "windows_firewall_w3c"
    )
    if w3c and not _pick(fields, "src_ip", "source_ip", "src-ip", "action"):
        columns = message.split()
        if len(columns) >= len(_WINDOWS_FIREWALL_FIELDS):
            fields.update(
                {
                    _normalized_key(name): value
                    for name, value in zip(_WINDOWS_FIREWALL_FIELDS, columns)
                }
            )
    if message and not any(_pick(fields, key) for key in ("src_ip", "source_ip", "src-ip", "action")):
        tokens = {match.group("key"): match.group("quoted") or match.group("value")
                  for match in _KEY_VALUE.finditer(message)}
        fields.update({_normalized_key(key): value for key, value in tokens.items()})
    action = _pick(fields, "action", "event_action", "decision", "verdict", "disposition")
    if action is None:
        if "[UFW BLOCK]" in message:
            action = "blocked"
        elif "[UFW ALLOW]" in message:
            action = "allowed"
    action_text = str(action or "").lower()
    level = "warning" if action_text in {"block", "blocked", "deny", "denied", "drop", "dropped"} else "info"
    timestamp = _pick(fields, "timestamp", "event_time", "time_created")
    if timestamp is None:
        timestamp = _windows_firewall_time(_pick(fields, "date"), _pick(fields, "time"))
    linux_kernel_log = (
        not w3c
        and (
            "CYBERCORE_SCAN" in message
            or "[UFW BLOCK]" in message
            or "[UFW ALLOW]" in message
        )
    )
    direction = _pick(fields, "direction", "path")
    if direction is None:
        if _pick(fields, "in") and not _pick(fields, "out"):
            direction = "RECEIVE"
        elif _pick(fields, "out") and not _pick(fields, "in"):
            direction = "SEND"
    parser_name = (
        "windows_firewall_w3c"
        if w3c
        else "linux_firewall_kernel"
        if linux_kernel_log
        else "firewall_json"
    )
    values = {
        "message": message or str(record),
        "event_time": timestamp,
        "hostname": _pick(fields, "hostname", "host", "computer", "computer_name"),
        "src_ip": _pick(
            fields, "src_ip", "source_ip", "src-ip", "src", "client_ip",
            "source_address", "source_ip_address",
        ),
        "dst_ip": _pick(
            fields, "dst_ip", "destination_ip", "dst-ip", "dst", "server_ip",
            "destination_address", "dest_ip", "target_ip",
        ),
        "src_port": _int_or_none(
            _pick(fields, "src_port", "source_port", "src-port", "sourcePort", "spt")
        ),
        "dst_port": _int_or_none(
            _pick(fields, "dst_port", "destination_port", "dst-port", "destPort", "dpt")
        ),
        "protocol": _pick(fields, "protocol", "proto"),
        "alert_signature": _pick(
            fields, "alertsignature", "alert_signature", "signature"
        ),
        "alert_category": _pick(
            fields, "alertcategory", "alert_category", "category"
        ),
        "action": action,
        "direction": direction,
        "path": _pick(fields, "path"),
        "rule_name": _pick(fields, "rule", "rule_name", "policy"),
        "level": _pick(fields, "level") or level,
        "parser_name": parser_name,
    }
    return {key: value for key, value in values.items() if value not in (None, "")}


def _access_time(value: str) -> float | None:
    try:
        return datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z").timestamp()
    except ValueError:
        return None


def _parse_request(value: Any) -> tuple[str | None, str | None, str | None]:
    if not value:
        return None, None, None
    parts = str(value).split(maxsplit=2)
    if len(parts) == 3:
        return parts[0], parts[1], parts[2]
    if len(parts) == 2:
        return parts[0], parts[1], None
    return None, None, None


def parse_web_access_record(record: dict[str, Any], message: str) -> dict[str, Any]:
    """Parse Apache/Nginx combined logs, IIS W3C rows, or structured JSON."""
    match = _COMMON_ACCESS.match(message)
    fields: dict[str, Any]
    parser_name = "web_server_json"
    if match:
        fields = {_normalized_key(key): value for key, value in match.groupdict().items()}
        parser_name = "web_access_combined"
    else:
        fields = _record_fields(record)
        if record.get("field_names") or record.get("fields_header"):
            parser_name = "iis_w3c"

    request = _pick(fields, "request", "http_request")
    method, uri, http_protocol = _parse_request(request)
    method = _pick(fields, "method", "http_method", "cs-method") or method
    uri = _pick(fields, "uri", "url", "request_uri", "cs-uri-stem") or uri
    query = _pick(fields, "cs-uri-query", "query_string")
    if uri and query:
        uri = f"{uri}?{query}"
    http_protocol = _pick(fields, "http_protocol", "protocol") or http_protocol
    timestamp = _pick(fields, "timestamp", "event_time", "ts")
    if timestamp is None:
        date, time_value = _pick(fields, "date"), _pick(fields, "time")
        if date and time_value:
            timestamp = _windows_firewall_time(date, time_value)
        elif time_value and "T" in str(time_value):
            timestamp = time_value
    if timestamp is not None and isinstance(timestamp, str) and "/" in timestamp:
        timestamp = _access_time(timestamp.strip("[]"))
    status = _int_or_none(
        _pick(fields, "status", "status_code", "http_status", "sc-status")
    )
    byte_count = _int_or_none(
        _pick(fields, "bytes", "body_bytes", "bytes_sent", "sc-bytes")
    )
    values = {
        "message": message or str(_pick(fields, "message") or record),
        "event_time": timestamp,
        "hostname": _pick(fields, "hostname", "host", "server_name", "s-ip"),
        "src_ip": _pick(fields, "remote_addr", "client_ip", "src_ip", "c-ip"),
        "user": _pick(fields, "remote_user", "user", "cs-username"),
        "http_method": method,
        "url": uri,
        "http_protocol": http_protocol,
        "http_status": status,
        "bytes_out": byte_count,
        "referer": _pick(fields, "referer", "cs(Referer)", "cs-referer"),
        "user_agent": _pick(fields, "user_agent", "cs(User-Agent)", "cs-user-agent"),
        "level": "error" if status is not None and status >= 500 else "warning" if status is not None and status >= 400 else "info",
        "parser_name": parser_name,
    }
    return {key: value for key, value in values.items() if value not in (None, "")}
