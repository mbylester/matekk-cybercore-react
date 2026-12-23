"""Focused parsers for common syslog, firewall, and HTTP access log formats."""

from __future__ import annotations

import base64
import binascii
import html
import ipaddress
import json
import re
import shlex
from datetime import datetime, timezone
from typing import Any
from urllib.parse import unquote_plus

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

_PAM_AUTH = re.compile(r"\bauthentication failures?;.*?\brhost=(?P<rhost>\S*)(?P<rest>.*)")
_PAM_USER = re.compile(r"\buser=(?P<user>[^\s\]]+)")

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
    if match:
        return {"user": match.group("user"), "src_ip": match.group("src_ip")}
    pam = _PAM_AUTH.search(message)
    if not pam:
        return {}
    user = _PAM_USER.search(pam.group("rest"))
    fields = {"user": user.group("user")} if user else {}
    try:
        # PAM reports a host name here when sshd looks clients up in DNS.
        fields["src_ip"] = str(ipaddress.ip_address(pam.group("rhost").rstrip("]")))
    except ValueError:
        pass
    return fields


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
        "app_name": (
            structured.get("app_name") or structured.get("appname")
            or structured.get("SYSLOG_IDENTIFIER")
        ),
        "process_id": (
            structured.get("procid") or structured.get("process_id")
            or structured.get("SYSLOG_PID") or structured.get("_PID")
        ),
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


def parse_suricata_record(record: dict[str, Any], message: str) -> dict[str, Any]:
    """Normalize Suricata EVE JSON and records already flattened by the Lua filter."""
    fields = _record_fields(record)
    event_data = record.get("EventData")
    if isinstance(event_data, dict):
        fields.update(_record_fields(event_data))
    alert = record.get("alert") if isinstance(record.get("alert"), dict) else {}
    dns = record.get("dns") if isinstance(record.get("dns"), dict) else {}
    flow = record.get("flow") if isinstance(record.get("flow"), dict) else {}
    event_type = str(_pick(fields, "event_type", "EventType") or "").casefold()
    declared_source_type = str(_pick(fields, "source_type") or "").casefold()
    if declared_source_type in {"suricata_alert", "suricata_flow"}:
        event_type = declared_source_type.removeprefix("suricata_")
    elif event_type == "alert" or _pick(fields, "AlertSignature", "alert_signature"):
        event_type = "alert"
    elif event_type == "flow" or _pick(fields, "FlowState", "flow_state"):
        event_type = "flow"
    elif event_type == "dns" or _pick(fields, "DNSQuery", "dns_query"):
        event_type = "dns"
    source_type = {
        "alert": "suricata_alert",
        "flow": "suricata_flow",
        "dns": "dns",
    }.get(event_type, "suricata")
    src_ip = _pick(
        fields, "src_ip", "source_ip", "SourceIp", "src_ip_orig", "id.orig_h"
    )
    dst_ip = _pick(
        fields, "dst_ip", "dest_ip", "destination_ip", "DestinationIp", "dest_ip_resp", "id.resp_h"
    )
    src_port = _int_or_none(
        _pick(fields, "src_port", "source_port", "SourcePort", "id.orig_p")
    )
    dst_port = _int_or_none(
        _pick(fields, "dst_port", "dest_port", "destination_port", "DestinationPort", "id.resp_p")
    )
    signature = _pick(
        fields, "AlertSignature", "alert_signature", "signature"
    ) or alert.get("signature")
    category = _pick(
        fields, "AlertCategory", "alert_category", "category"
    ) or alert.get("category")
    action = _pick(
        fields, "AlertAction", "alert_action", "action"
    ) or alert.get("action")
    query = _pick(fields, "DNSQuery", "dns_query", "query") or dns.get("query")
    values = {
        "message": signature or message or f"suricata {event_type or 'event'}",
        "event_time": _pick(fields, "timestamp", "event_time", "ts"),
        "hostname": _pick(fields, "hostname", "host"),
        "source_type": source_type,
        "parser_name": "suricata_eve",
        "event_type": event_type or None,
        "SourceIp": src_ip,
        "DestinationIp": dst_ip,
        "SourcePort": src_port,
        "DestinationPort": dst_port,
        "Protocol": _pick(fields, "Protocol", "protocol", "proto"),
        "AlertSignature": signature,
        "AlertCategory": category,
        "AlertSeverity": _pick(fields, "AlertSeverity", "alert_severity", "severity") or alert.get("severity"),
        "AlertAction": action,
        "AlertSignatureId": _pick(fields, "AlertSignatureId", "signature_id") or alert.get("signature_id"),
        "DNSQuery": query,
        "DNSQueryType": _pick(fields, "DNSQueryType", "qtype_name", "rrname") or dns.get("qtype_name"),
        "DNSAnswer": _pick(fields, "DNSAnswer", "answers", "answer") or dns.get("answers"),
        "FlowState": _pick(fields, "FlowState", "flow_state", "state") or flow.get("state"),
        "FlowReason": _pick(fields, "FlowReason", "flow_reason", "reason") or flow.get("reason"),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": _pick(fields, "protocol", "proto"),
        "action": action,
        "alert_signature": signature,
        "alert_category": category,
        "level": _pick(fields, "level") or ("warning" if event_type == "alert" else "info"),
    }
    return {key: value for key, value in values.items() if value not in (None, "")}


def parse_zeek_record(record: dict[str, Any], message: str) -> dict[str, Any]:
    """Normalize Zeek JSON logs while retaining protocol-specific fields."""
    fields = _record_fields(record)
    service = _pick(fields, "service", "proto") or "network"
    src_ip = _pick(fields, "id.orig_h", "src_ip", "source_ip")
    dst_ip = _pick(fields, "id.resp_h", "dst_ip", "destination_ip")
    src_port = _int_or_none(_pick(fields, "id.orig_p", "src_port", "source_port"))
    dst_port = _int_or_none(_pick(fields, "id.resp_p", "dst_port", "destination_port"))
    raw = json.dumps(record, separators=(",", ":"), default=str)
    summary = message if message.casefold().startswith("zeek ") else f"zeek {service} raw={raw}"
    values = {
        "message": summary,
        "event_time": _pick(fields, "ts", "timestamp", "event_time"),
        "hostname": _pick(fields, "hostname", "host"),
        "source_type": "zeek",
        "parser_name": "zeek_json",
        "service": service,
        "SourceIp": src_ip,
        "DestinationIp": dst_ip,
        "SourcePort": src_port,
        "DestinationPort": dst_port,
        "Protocol": _pick(fields, "proto", "protocol"),
        "DNSQuery": _pick(fields, "query"),
        "DNSQueryType": _pick(fields, "qtype_name", "qtype"),
        "DNSAnswer": _pick(fields, "answers"),
        "HTTPHost": _pick(fields, "host"),
        "URL": _pick(fields, "uri"),
        "HTTPMethod": _pick(fields, "method"),
        "HTTPStatus": _int_or_none(_pick(fields, "status_code", "status")),
        "UserAgent": _pick(fields, "user_agent"),
        "ServerName": _pick(fields, "server_name"),
        "JA3": _pick(fields, "ja3"),
        "JA3S": _pick(fields, "ja3s"),
        "TLSCipher": _pick(fields, "cipher"),
        "TLSVersion": _pick(fields, "version"),
        "CertValidationStatus": _pick(fields, "validation_status"),
        "CertSubject": _pick(fields, "subject"),
        "ConnectionState": _pick(fields, "conn_state", "state"),
        "OrigBytes": _int_or_none(_pick(fields, "orig_bytes")),
        "RespBytes": _int_or_none(_pick(fields, "resp_bytes")),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": _pick(fields, "proto", "protocol"),
        "server_name": _pick(fields, "server_name"),
        "ja3": _pick(fields, "ja3"),
        "ja3s": _pick(fields, "ja3s"),
        "validation_status": _pick(fields, "validation_status"),
        "level": "info",
    }
    return {key: value for key, value in values.items() if value not in (None, "")}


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


_UNICODE_ESCAPE = re.compile(r"\\(?:u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|U[0-9a-fA-F]{8})")
_BASE64_CANDIDATE = re.compile(r"[A-Za-z0-9+/]{8,}={0,2}")
# Embedded base64 must be long enough to avoid treating ordinary field names
# such as "username" or "password" as encoded payloads.
_BASE64_EMBEDDED = re.compile(
    r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{12,}={0,2}(?![A-Za-z0-9+/])"
)
_HEX_CANDIDATE = re.compile(r"[0-9a-fA-F]+")
_HEX_EMBEDDED = re.compile(r"(?<![0-9a-fA-F])(?:0x)?[0-9a-fA-F]{8,}(?![0-9a-fA-F])")
_MAX_DECODED_VARIANTS = 24


def _printable(text: str) -> bool:
    if not text:
        return False
    readable = sum(char.isprintable() or char in "\r\n\t" for char in text)
    return readable / len(text) >= 0.85


def _decode_unicode_escapes(text: str) -> str:
    def replace(match: re.Match[str]) -> str:
        digits = match.group(0)[2:]
        try:
            return chr(int(digits, 16))
        except (ValueError, OverflowError):
            return match.group(0)

    return _UNICODE_ESCAPE.sub(replace, text)


def _decode_base64(text: str) -> str | None:
    candidate = text.strip()
    if not _BASE64_CANDIDATE.fullmatch(candidate):
        return None
    try:
        decoded = base64.b64decode(candidate, validate=True).decode(
            "utf-8", errors="ignore"
        )
    except (binascii.Error, ValueError):
        return None
    return decoded if _printable(decoded) else None


def _decode_hex(text: str) -> str | None:
    candidate = text.strip()
    if candidate.lower().startswith("0x"):
        candidate = candidate[2:]
    if (
        len(candidate) < 8
        or len(candidate) % 2
        or not _HEX_CANDIDATE.fullmatch(candidate)
    ):
        return None
    try:
        decoded = bytes.fromhex(candidate).decode("utf-8", errors="ignore")
    except ValueError:
        return None
    return decoded if _printable(decoded) else None


def _embedded_decodes(
    text: str, pattern: re.Pattern[str], decoder: Any
) -> list[str]:
    """Decode embedded encoded tokens without decoding the whole string."""
    decoded: list[str] = []
    for match in pattern.finditer(text):
        candidate = decoder(match.group(0))
        if candidate and candidate not in decoded:
            decoded.append(candidate)
    return decoded


def _decoded_variants(value: Any, *, rounds: int = 4) -> list[str]:
    """Produce raw plus URL/HTML/unicode/base64/hex decoded variants."""
    if value in (None, ""):
        return []
    original = str(value)
    variants = [original]
    seen = {original}
    frontier = [original]
    for _ in range(rounds):
        next_frontier: list[str] = []
        for current in frontier:
            candidates = [
                unquote_plus(current),
                html.unescape(current),
                _decode_unicode_escapes(current),
            ]
            for decoder in (_decode_base64, _decode_hex):
                whole = decoder(current)
                if whole:
                    candidates.append(whole)
            candidates.extend(_embedded_decodes(current, _BASE64_EMBEDDED, _decode_base64))
            candidates.extend(_embedded_decodes(current, _HEX_EMBEDDED, _decode_hex))
            for candidate in candidates:
                if not candidate or candidate in seen:
                    continue
                seen.add(candidate)
                variants.append(candidate)
                next_frontier.append(candidate)
                if len(variants) >= _MAX_DECODED_VARIANTS:
                    return variants
        frontier = next_frontier
        if not frontier:
            break
    return variants


def _normalized_evidence(*values: Any) -> str | None:
    """Combine raw and decoded request strings for pattern matching."""
    parts: list[str] = []
    for value in values:
        for variant in _decoded_variants(value):
            if variant not in parts:
                parts.append(variant)
    return " || ".join(parts) if parts else None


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
    body_raw = _pick(
        fields,
        "request_body",
        "form_data",
        "http_request_body",
        "HttpRequestBody",
        "body",
    )
    cookie_raw = _pick(fields, "cookie", "cookies", "cookie_header")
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
        "HttpRequestBody": body_raw,
        "HttpRequestBodyNormalized": _normalized_evidence(body_raw),
        "Cookie": cookie_raw,
        "CookieNormalized": _normalized_evidence(cookie_raw),
        "URLNormalized": _normalized_evidence(uri),
        "level": "error" if status is not None and status >= 500 else "warning" if status is not None and status >= 400 else "info",
        "parser_name": parser_name,
    }
    return {key: value for key, value in values.items() if value not in (None, "")}


def is_auditd_record(message: str) -> bool:
    """Detect whether a raw message is a Linux auditd record."""
    if not message or not isinstance(message, str):
        return False
    return "type=" in message and ("msg=audit(" in message or "audit(" in message)


def parse_auditd_execve(message: str) -> dict[str, Any] | None:
    """Parse a Linux auditd EXECVE message into normalized process fields.

    Expected format:
        type=EXECVE msg=audit(1699000000.123:456): argc=3 a0="/usr/bin/nmap" a1="-F" a2="127.0.0.1"
    """
    if not message or not re.search(r"(?:^|\s)type=EXECVE(?:\s|$)", message):
        return None

    timestamp = None
    serial = None
    audit_match = re.search(r"\bmsg=audit\(([0-9.]+):(\d+)\)", message)
    if audit_match:
        try:
            timestamp = float(audit_match.group(1))
        except ValueError:
            pass
        serial = audit_match.group(2)

    argc_match = re.search(r"\bargc=(\d+)", message)
    if argc_match is None:
        return None
    argc = int(argc_match.group(1))
    arguments = {
        int(match.group("index")): re.sub(r"\\([\\\"])", r"\1", match.group("value"))
        for match in re.finditer(
            r'\ba(?P<index>\d+)="(?P<value>(?:\\.|[^"\\])*)"', message
        )
        if int(match.group("index")) < argc
    }
    if 0 not in arguments:
        return None
    argv = [arguments[index] for index in sorted(arguments)]
    process_name = argv[0]
    process_id_match = re.search(r"(?:^|\s)pid=(\d+)(?:\s|$)", message)
    parent_process_id_match = re.search(r"(?:^|\s)ppid=(\d+)(?:\s|$)", message)

    return {
        "event_id": serial,
        "event_time": timestamp,
        "process_name": process_name,
        "command_line": shlex.join(argv),
        "process_id": process_id_match.group(1) if process_id_match else None,
        "parent_process_id": (
            parent_process_id_match.group(1) if parent_process_id_match else None
        ),
        "serial": serial,
        "argv": argv,
        "parser_name": "auditd_execve",
        "source_type": "linux-auditd",
    }
