import re
import time
from datetime import datetime, timezone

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
            result[_key(str(name))] = item
            result[_key(path)] = item
    return result


def parse_sysmon_message(message: str) -> dict:
    """Parse a Windows Event Log message containing named fields."""
    if not message:
        return {}
    return {_key(k): v.strip() for k, v in KEY_VALUE_PATTERN.findall(message)}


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
                        fields[_key(str(field_name))] = entry.get("Value", entry.get("value"))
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


def normalize_event(rec: dict) -> dict:
    """Turn a raw winlog/tail record into a dict matching one of
    LogEvent / FimEvent / ProcessEvent, keyed by 'source'.

    Windows Event Log records and OCSF-shaped records are accepted. Naive ISO
    timestamps are interpreted as UTC; Fluent Bit epoch timestamps are UTC.
    """
    raw_event_id = rec.get("EventID") or rec.get("event_id") or rec.get("event_code")
    event_id = str(raw_event_id) if raw_event_id is not None else None
    message = rec.get("Message") or rec.get("message") or ""
    ts = _timestamp(
        rec.get("timestamp")
        if rec.get("timestamp") is not None
        else rec.get("time", rec.get("EventTime"))
    )
    channel = rec.get("Channel") or rec.get("channel")
    provider = rec.get("SourceName") or rec.get("ProviderName") or rec.get("provider")
    platform = rec.get("platform")
    if not platform and (event_id or (channel and "sysmon" in channel.lower())):
        platform = "windows"
    fields = _record_fields(rec, message)
    synthetic = _synthetic(rec, fields)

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
            "ts": ts,
            "platform": platform,
            "event_id": event_id,
            "channel": channel,
            "provider": provider,
            "synthetic": synthetic,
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
            "ts": ts,
            "platform": platform or "windows",
            "event_id": event_id,
            "channel": channel,
            "provider": provider,
            "synthetic": synthetic,
            "script_block_text": _pick(fields, "ScriptBlockText") or message,
            "script_block_id": _pick(fields, "ScriptBlockId"),
            "user": _pick(fields, "User", "UserName", "actor.user.name"),
            "log": message or str(rec),
        }

    if event_id in {"4720", "4732"}:
        return {
            "source": "log",
            "ts": ts,
            "platform": platform or "windows",
            "event_id": event_id,
            "channel": channel,
            "provider": provider,
            "synthetic": synthetic,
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
                "ts": ts,
                "platform": platform,
                "event_id": event_id,
                "channel": channel,
                "provider": provider,
                "synthetic": synthetic,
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
            "ts": ts,
            "platform": platform or "windows",
            "event_id": event_id,
            "channel": channel,
            "provider": provider,
            "synthetic": synthetic,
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
            "ts": ts,
            "platform": platform or rec.get("platform"),
            "event_id": event_id or rec.get("event_id"),
            "channel": channel or rec.get("channel"),
            "provider": provider or rec.get("provider"),
            "synthetic": synthetic,
        }

    # Everything else: PowerShell, Setup, Application channels, etc.
    return {
        "source": source or "log",
        "ts": ts,
        "platform": platform,
        "event_id": event_id,
        "channel": channel,
        "provider": provider,
        "synthetic": synthetic,
        "log": message or str(rec),
    }