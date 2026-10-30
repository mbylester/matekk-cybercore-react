import re
import time
from datetime import datetime, timezone

from .source_parsers import (
    parse_firewall_record,
    parse_syslog_record,
    parse_web_access_record,
)

KEY_VALUE_PATTERN = re.compile(r"^[ \t]*([^:\r\n]+):[ \t]*(.*?)[ \t]*$", re.MULTILINE)


def _key(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.lower())


def _flatten_fields(value: dict, prefix: str = "") -> dict[str, object]:
    result = {}
    for name, item in value.items():
        path = f"{prefix}.{name}" if prefix else str(name)
        if isinstance(item, dict):
            result.update(_flatten_fields(item, path))
        else:
            result[str(name)] = item
            result[path] = item
            result[_key(str(name))] = item
            result[_key(path)] = item
    return result


def parse_sysmon_message(message: str) -> dict:
    """Parse a Windows Event Log message containing named fields."""
    if not message:
        return {}
    fields = {}
    for name, value in KEY_VALUE_PATTERN.findall(message):
        fields[name.strip()] = value.strip()
        fields[_key(name)] = value.strip()
    return fields


def _parse_pid(value: str | None) -> int | None:
    if not value:
        return None
    try:
        return int(value, 16) if value.lower().startswith("0x") else int(value)
    except ValueError:
        return None


def _timestamp(value: object) -> float:
    if value is None or value == "":
        return time.time()
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, (int, float)):
        return float(value)
    else:
        try:
            return float(value)
        except (TypeError, ValueError):
            parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def _event_timestamp(record: dict) -> float:
    value = record.get("timestamp")
    if value is None:
        value = record.get("time")
    if value is None:
        value = record.get("EventTime")
    if value is None:
        system = record.get("System") or record.get("system")
        if isinstance(system, dict):
            time_created = system.get("TimeCreated") or system.get("time_created")
            if isinstance(time_created, dict):
                value = time_created.get("SystemTime") or time_created.get("system_time")
            elif time_created is not None:
                value = time_created
    if value is None:
        time_created = record.get("TimeCreated") or record.get("time_created")
        if isinstance(time_created, dict):
            value = time_created.get("SystemTime") or time_created.get("system_time")
        elif time_created is not None:
            value = time_created
    return _timestamp(value)


def _utc_iso(timestamp: float) -> str:
    return (
        datetime.fromtimestamp(timestamp, timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def _record_fields(record: dict, message: str) -> dict[str, object]:
    fields = _flatten_fields(record)
    for name in ("EventData", "event_data", "data", "ocsf"):
        nested = record.get(name)
        if isinstance(nested, dict):
            fields.update(_flatten_fields(nested))
        elif isinstance(nested, list):
            for entry in nested:
                if isinstance(entry, dict):
                    field_name = entry.get("Name") or entry.get("name")
                    if field_name:
                        value = entry.get("Value", entry.get("value"))
                        fields[str(field_name)] = value
                        fields[_key(str(field_name))] = value
    fields.update(parse_sysmon_message(message))
    return fields


def _pick(fields: dict[str, object], *names: str) -> str | None:
    for name in names:
        value = fields.get(_key(name))
        if value is not None and str(value).strip():
            return str(value).strip()
    return None


def _synthetic(record: dict, fields: dict[str, object]) -> bool:
    value = record.get("synthetic", record.get("is_synthetic", fields.get("synthetic")))
    return value is True or (isinstance(value, str) and value.lower() in {"true", "1", "yes"})


def _queryable_fields(
    record: dict,
    fields: dict[str, object],
    event_id: str | None,
    channel: str | None,
) -> dict[str, object]:
    result = dict(fields)
    aliases = {
        "Image": ("Image", "NewProcessName", "process.file.path", "process.name"),
        "ParentImage": (
            "ParentImage",
            "ParentProcessName",
            "CreatorProcessName",
            "process.parent_process.file.path",
            "process.parent_process.name",
        ),
        "CommandLine": ("CommandLine", "process.cmd_line"),
        "User": ("User", "SubjectUserName", "UserName", "actor.user.name"),
        "LogonType": ("LogonType", "logon_type"),
        "IpAddress": ("IpAddress", "SourceNetworkAddress", "src_endpoint.ip"),
        "TargetUserName": ("TargetUserName", "TargetAccountName", "user.name"),
        "Hashes": ("Hashes", "hashes"),
    }
    for canonical, names in aliases.items():
        value = _pick(fields, *names)
        if value is not None:
            result[canonical] = value
    if event_id is not None:
        result["EventID"] = event_id
    if channel is not None:
        result["Channel"] = channel

    for name in ("EventData", "event_data", "data", "ocsf", "System", "system"):
        if name in record:
            result[name] = record[name]
    for name in ("Message", "message"):
        if name in record:
            result["Message"] = record[name]
            break
    return result


def _normalize_event(rec: dict) -> dict:
    """Turn a raw winlog/tail record into a dict matching one of
    LogEvent / FimEvent / ProcessEvent, keyed by 'source'.

    Windows Event Log records and OCSF-shaped records are accepted. Naive ISO
    timestamps are interpreted as UTC; Fluent Bit epoch timestamps are UTC.
    """
    raw_event_id = rec.get("EventID") or rec.get("event_id") or rec.get("event_code")
    event_id = str(raw_event_id) if raw_event_id is not None else None
    message = rec.get("Message") or rec.get("message") or ""
    ts = _event_timestamp(rec)
    channel = rec.get("Channel") or rec.get("channel")
    provider = rec.get("SourceName") or rec.get("ProviderName") or rec.get("provider")
    platform = rec.get("platform")
    if not platform and (event_id or (channel and "sysmon" in channel.lower())):
        platform = "windows"
    fields = _record_fields(rec, message)
    queryable_fields = _queryable_fields(rec, fields, event_id, channel)
    synthetic = _synthetic(rec, fields)
    timestamps = {
        "ts": ts,
        "event_time": _utc_iso(ts),
        "ingest_time": _utc_iso(time.time()),
    }

    # Sysmon Event ID 1 and Security Event ID 4688: Process Create
    if event_id in {"1", "4688"}:
        image = _pick(
            fields,
            "Image" if event_id == "1" else "NewProcessName",
            "Image",
            "process.file.path",
            "process.name",
        )
        parent_image = _pick(
            fields,
            "ParentProcessName" if event_id == "4688" else "ParentImage",
            "CreatorProcessName" if event_id == "4688" else "ParentImage",
            "ParentImage",
            "ParentProcessName",
            "CreatorProcessName",
            "process.parent_process.file.path",
            "process.parent_process.name",
        )
        return {
            "source": "process",
            **timestamps,
            "platform": platform,
            "event_id": event_id,
            "channel": channel,
            "provider": provider,
            "synthetic": synthetic,
            "fields": queryable_fields,
            "process_name": image,
            "command_line": _pick(fields, "CommandLine", "process.cmd_line"),
            "pid": _parse_pid(
                _pick(
                    fields,
                    "NewProcessId" if event_id == "4688" else "ProcessId",
                    "ProcessId",
                    "NewProcessId",
                    "process.pid",
                )
            ),
            "parent_process_name": parent_image,
            "parent_process_id": _parse_pid(
                _pick(
                    fields,
                    "ProcessId" if event_id == "4688" else "ParentProcessId",
                    "ParentProcessId",
                    "ProcessId",
                    "process.parent_process.pid",
                )
            ),
            "parent_command_line": _pick(fields, "ParentCommandLine"),
            "process_guid": _pick(fields, "ProcessGuid"),
            "parent_process_guid": _pick(fields, "ParentProcessGuid"),
            "user": _pick(
                fields, "User", "SubjectUserName", "actor.user.name"
            ),
            "action": "create",
        }

    if event_id == "4104":
        return {
            "source": "log",
            **timestamps,
            "platform": platform or "windows",
            "event_id": event_id,
            "channel": channel,
            "provider": provider,
            "synthetic": synthetic,
            "fields": queryable_fields,
            "script_block_text": _pick(fields, "ScriptBlockText") or message,
            "script_block_id": _pick(fields, "ScriptBlockId"),
            "user": _pick(fields, "User", "UserName", "actor.user.name"),
            "log": message or str(rec),
        }

    if event_id in {"4720", "4732"}:
        return {
            "source": "log",
            **timestamps,
            "platform": platform or "windows",
            "event_id": event_id,
            "channel": channel,
            "provider": provider,
            "synthetic": synthetic,
            "fields": queryable_fields,
            "subject_user_name": _pick(fields, "SubjectUserName"),
            "target_user_name": _pick(fields, "TargetUserName"),
            "target_group_sid": _pick(fields, "TargetSid"),
            "member_name": _pick(fields, "MemberName", "MemberSid"),
            "log": message or str(rec),
        }

    # Sysmon Event IDs 2, 11, 23, and 26 report file metadata/create/delete activity.
    change_types = {
        "2": "creation_time_changed",
        "11": "created",
        "23": "deleted",
        "26": "deleted",
    }
    if event_id in change_types:
        file_path = _pick(fields, "TargetFilename")
        if file_path:
            return {
                "source": "fim",
                **timestamps,
                "platform": platform,
                "event_id": event_id,
                "channel": channel,
                "provider": provider,
                "synthetic": synthetic,
                "fields": queryable_fields,
                "file_path": file_path,
                "change_type": change_types[event_id],
                "user": _pick(fields, "User"),
            }

    if event_id in {"4624", "4625"}:
        logon_type = _pick(fields, "LogonType", "logon_type")
        ip_address = _pick(fields, "IpAddress", "SourceNetworkAddress", "src_endpoint.ip")
        target_user = _pick(fields, "TargetUserName", "TargetAccountName", "user.name")
        return {
            "source": "log",
            **timestamps,
            "platform": platform or "windows",
            "event_id": event_id,
            "channel": channel,
            "provider": provider,
            "synthetic": synthetic,
            "fields": queryable_fields,
            "logon_type": logon_type,
            "ip_address": ip_address,
            "target_user_name": target_user,
            "log": message or str(rec),
        }

    # Preserve structured events already labeled by the FIM/process file inputs.
    source = rec.get("source")
    if source in {"fim", "process"}:
        return {
            **rec,
            **timestamps,
            "platform": platform or rec.get("platform"),
            "event_id": event_id or rec.get("event_id"),
            "channel": channel or rec.get("channel"),
            "provider": provider or rec.get("provider"),
            "synthetic": synthetic,
            "fields": queryable_fields,
        }

    # Everything else: PowerShell, Setup, Application channels, etc.
    return {
        "source": source or "log",
        **timestamps,
        "platform": platform,
        "event_id": event_id,
        "channel": channel,
        "provider": provider,
        "synthetic": synthetic,
        "fields": queryable_fields,
        "log": message or str(rec),
    }


def normalize_event(
    rec: dict,
    hostname: str | None = None,
    raw_event: dict | None = None,
) -> dict:
    """Normalize an event and attach trusted ingestion metadata."""
    source_type = str(rec.get("source_type") or rec.get("source") or "").lower()
    message = str(rec.get("Message") or rec.get("message") or rec.get("log") or "")
    parser = None
    normalized_source_type = source_type
    if source_type in {"syslog", "rfc3164", "rfc5424"}:
        parser = parse_syslog_record(rec, message)
        normalized_source_type = "syslog"
    elif source_type in {"firewall", "fw", "windows_firewall"}:
        parser = parse_firewall_record(rec, message)
        normalized_source_type = "firewall"
    elif source_type in {"web_server", "web-server", "apache", "nginx", "http_access"}:
        parser = parse_web_access_record(rec, message)
        normalized_source_type = "web_server"

    if parser is not None:
        parser_name = parser.pop("parser_name", "unspecified")
        parsed_message = str(parser.pop("message", message) or message)
        timestamp = parser.pop("event_time", None)
        timestamp = _timestamp(timestamp if timestamp is not None else _event_timestamp(rec))
        event_id = rec.get("event_id") or rec.get("EventID")
        if event_id is None and normalized_source_type == "syslog":
            event_id = parser.pop("syslog_message_id", None)
        normalized = {
            "source": "log",
            "source_type": normalized_source_type,
            "event_time": timestamp,
            "ts": timestamp,
            "ingest_time": _utc_iso(time.time()),
            "log": parsed_message,
            "level": str(parser.get("level") or rec.get("level") or ""),
            "hostname": hostname or parser.pop("hostname", None) or rec.get("hostname") or rec.get("host"),
            "event_id": event_id,
            "fields": dict(parser),
            "parser_name": parser_name,
            "parser_version": "1.1.0",
            "raw_event": raw_event if raw_event is not None else rec,
        }
        normalized.update(parser)
        return normalized

    normalized = _normalize_event(rec)
    normalized.setdefault(
        "source_type",
        rec.get("source_type") or rec.get("source") or normalized["source"],
    )
    if normalized["source"] not in {"log", "fim", "process"}:
        normalized["source"] = "log"
    normalized["hostname"] = hostname or rec.get("hostname")
    normalized["raw_event"] = raw_event if raw_event is not None else rec
    normalized.setdefault(
        "parser_name",
        "sysmon" if normalized.get("platform") == "windows" else "unspecified",
    )
    normalized.setdefault("parser_version", "1.1.0")
    if normalized.get("source") == "fim" and normalized.get("platform") is None:
        normalized["parser_name"] = "fluentbit_fim_jsonl"
    if normalized.get("source") == "process" and normalized.get("platform") is None:
        normalized["parser_name"] = "fluentbit_process_jsonl"
    if normalized.get("platform") is None and not normalized.get("event_id"):
        normalized["event_time"] = normalized["ts"]
    fields = normalized.get("fields", {})
    normalized.setdefault("src_ip", _pick(fields, "SourceIp", "src_ip", "src_endpoint.ip"))
    normalized.setdefault("dst_ip", _pick(fields, "DestinationIp", "dst_ip", "dst_endpoint.ip"))
    return normalized