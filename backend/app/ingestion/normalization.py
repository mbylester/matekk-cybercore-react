import re
import time
from datetime import datetime, timezone
from typing import Any

from .source_parsers import (
    parse_firewall_record,
    parse_syslog_record,
    parse_web_access_record,
)

SYSMON_FIELD_PATTERN = re.compile(r"^(\w+):\s*(.*)$", re.MULTILINE)
NORMALIZER_VERSION = "1.1.0"
STRUCTURED_EVENT_METADATA = {
    "source", "source_type", "event_time", "ts", "timestamp", "time",
    "log", "message", "hostname", "host", "event_id", "EventID",
    "user", "User", "src_ip", "source_ip", "SourceIp", "dst_ip",
    "destination_ip", "DestinationIp", "action",
}


def parse_sysmon_message(message: str) -> dict[str, str]:
    """Parse Sysmon's ``Key: Value`` message block into fields."""
    if not message:
        return {}
    return {key: value.strip() for key, value in SYSMON_FIELD_PATTERN.findall(message)}


def _first_value(*values: Any) -> Any:
    return next((value for value in values if value not in (None, "")), None)


def _normalize_timestamp(value: Any) -> float:
    if value is None:
        return time.time()
    if isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.timestamp()
    return float(value)


def _normalized_record(
    rec: dict[str, Any],
    *,
    source: str,
    parser_name: str,
    hostname: str | None,
    event_id: str | int | None,
    message: str,
    raw_payload: dict[str, Any],
    source_type: str | None = None,
    event_time_override: Any = None,
    fields: dict[str, Any] | None = None,
    **event_fields: Any,
) -> dict[str, Any]:
    """Build the shared normalized envelope while preserving the raw input."""
    fields = fields or {}
    timestamp = _normalize_timestamp(_first_value(
        event_time_override, rec.get("event_time"), rec.get("ts"), rec.get("timestamp"), rec.get("time")
    ))

    normalized = {
        "source": source,
        "source_type": source_type or source,
        "event_time": timestamp,
        "log": message,
        "level": str(_first_value(rec.get("level"), rec.get("Level"), fields.get("Level"), "")),
        "hostname": _first_value(hostname, rec.get("hostname"), rec.get("host")),
        "event_id": event_id,
        "user": _first_value(fields.get("User"), rec.get("user"), rec.get("User")),
        "src_ip": _first_value(
            fields.get("SourceIp"), fields.get("SourceAddress"),
            rec.get("src_ip"), rec.get("source_ip"), rec.get("SourceIp"),
        ),
        "dst_ip": _first_value(
            fields.get("DestinationIp"), fields.get("DestinationAddress"),
            rec.get("dst_ip"), rec.get("destination_ip"), rec.get("DestinationIp"),
        ),
        "action": _first_value(event_fields.get("action"), rec.get("action")),
        "parser_name": parser_name,
        "parser_version": NORMALIZER_VERSION,
        "raw_event": dict(raw_payload),
    }
    normalized.update(event_fields)
    return normalized


def normalize_event(
    rec: dict[str, Any],
    hostname: str | None = None,
    raw_event: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Convert a Fluent Bit record into the app's normalized event contract.

    ``hostname`` is supplied by the trusted HTTP header. The original record is
    retained in ``raw_event`` so future parsers or investigations can inspect
    fields that this version does not normalize.
    """
    raw_payload = raw_event if raw_event is not None else rec
    event_id = _first_value(rec.get("EventID"), rec.get("event_id"))
    if isinstance(event_id, str) and event_id.isdigit():
        event_id = int(event_id)

    message = str(_first_value(rec.get("Message"), rec.get("message"), rec.get("log")) or "")
    parsed_fields = parse_sysmon_message(message)
    event_id_text = str(event_id) if event_id is not None else ""

    # Sysmon Event ID 1: Process Create.
    if event_id_text == "1":
        process_id = parsed_fields.get("ProcessId")
        image = parsed_fields.get("Image")
        command_line = parsed_fields.get("CommandLine") or image
        return _normalized_record(
            rec,
            source="process",
            parser_name="sysmon",
            hostname=hostname,
            event_id=event_id,
            message=command_line or message or str(rec),
            raw_payload=raw_payload,
            fields=parsed_fields,
            process_name=image,
            command_line=command_line,
            pid=int(process_id) if process_id and process_id.isdigit() else None,
            action="create",
        )

    # Sysmon Event IDs 2, 11, 23, and 26 report file metadata/create/delete activity.
    change_types = {
        "2": "creation_time_changed",
        "11": "created",
        "23": "deleted",
        "26": "deleted",
    }
    if event_id_text in change_types:
        file_path = parsed_fields.get("TargetFilename")
        if file_path:
            change_type = change_types[event_id_text]
            return _normalized_record(
                rec,
                source="fim",
                parser_name="sysmon",
                hostname=hostname,
                event_id=event_id,
                message=f"{change_type}: {file_path}",
                raw_payload=raw_payload,
                fields=parsed_fields,
                file_path=file_path,
                change_type=change_type,
                action=change_type,
            )

    # Preserve structured records from the optional FIM/process JSONL inputs.
    input_source = str(_first_value(rec.get("source_type"), rec.get("source")) or "").lower()

    if input_source in {"syslog", "rfc3164", "rfc5424"}:
        parsed = parse_syslog_record(rec, message)
        return _normalized_record(
            rec,
            source="log",
            source_type="syslog",
            parser_name=parsed.pop("parser_name"),
            hostname=_first_value(hostname, parsed.pop("hostname", None)),
            event_id=_first_value(event_id, parsed.pop("syslog_message_id", None)),
            message=str(parsed.pop("message", message)),
            event_time_override=parsed.pop("event_time", None),
            raw_payload=raw_payload,
            fields=parsed,
            **parsed,
        )

    if input_source in {"firewall", "fw", "windows_firewall"}:
        parsed = parse_firewall_record(rec, message)
        return _normalized_record(
            rec,
            source="log",
            source_type="firewall",
            parser_name=parsed.pop("parser_name"),
            hostname=_first_value(hostname, parsed.pop("hostname", None)),
            event_id=event_id,
            message=str(parsed.pop("message", message)),
            event_time_override=parsed.pop("event_time", None),
            raw_payload=raw_payload,
            fields=parsed,
            **parsed,
        )

    if input_source in {"web_server", "web-server", "apache", "nginx", "http_access"}:
        parsed = parse_web_access_record(rec, message)
        return _normalized_record(
            rec,
            source="log",
            source_type="web_server",
            parser_name=parsed.pop("parser_name"),
            hostname=_first_value(hostname, parsed.pop("hostname", None)),
            event_id=event_id,
            message=str(parsed.pop("message", message)),
            event_time_override=parsed.pop("event_time", None),
            raw_payload=raw_payload,
            fields=parsed,
            **parsed,
        )

    source = rec.get("source")
    if source in {"fim", "process"}:
        structured_message = _first_value(
            rec.get("log"), rec.get("message"), rec.get("command_line"),
            rec.get("command"), rec.get("process_name"),
        )
        if not structured_message and source == "fim":
            change_type = rec.get("change_type")
            file_path = rec.get("file_path")
            if change_type and file_path:
                structured_message = f"{change_type}: {file_path}"

        return _normalized_record(
            rec,
            source=source,
            parser_name=f"fluentbit_{source}_jsonl",
            hostname=hostname,
            event_id=event_id,
            message=str(structured_message or ""),
            raw_payload=raw_payload,
            fields=rec,
            **{
                key: value
                for key, value in rec.items()
                if key not in STRUCTURED_EVENT_METADATA
            },
        )

    # Everything else is retained as a generic event-log record.
    generic_source = source or "log"
    return _normalized_record(
        rec,
        source=generic_source,
        parser_name="windows_eventlog" if event_id is not None else "fluentbit_generic",
        hostname=hostname,
        event_id=event_id,
        message=message or str(rec),
        raw_payload=raw_payload,
        fields=parsed_fields,
    )
