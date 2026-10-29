import re
import time

SYSMON_FIELD_PATTERN = re.compile(r"^(\w+):\s*(.*)$", re.MULTILINE)


def parse_sysmon_message(message: str) -> dict:
    """Parse Sysmon's 'Key: Value' block into a dict."""
    if not message:
        return {}
    return {k: v.strip() for k, v in SYSMON_FIELD_PATTERN.findall(message)}


def _parse_pid(value: str | None) -> int | None:
    if not value:
        return None
    try:
        return int(value, 16) if value.lower().startswith("0x") else int(value)
    except ValueError:
        return None


def normalize_event(rec: dict) -> dict:
    """Turn a raw winlog/tail record into a dict matching one of
    LogEvent / FimEvent / ProcessEvent, keyed by 'source'."""
    raw_event_id = rec.get("EventID") or rec.get("event_id")
    event_id = str(raw_event_id) if raw_event_id is not None else None
    message = rec.get("Message") or rec.get("message") or ""
    ts = rec.get("timestamp") or rec.get("time") or rec.get("EventTime") or time.time()
    channel = rec.get("Channel") or rec.get("channel")
    provider = rec.get("SourceName") or rec.get("ProviderName") or rec.get("provider")
    platform = rec.get("platform")
    if not platform and (event_id or (channel and "sysmon" in channel.lower())):
        platform = "windows"

    # Sysmon Event ID 1: Process Create
    if event_id == "1":
        fields = parse_sysmon_message(message)
        return {
            "source": "process",
            "ts": ts,
            "platform": platform,
            "event_id": event_id,
            "channel": channel,
            "provider": provider,
            "process_name": fields.get("Image"),
            "command_line": fields.get("CommandLine") or fields.get("Image"),
            "pid": _parse_pid(fields.get("ProcessId")),
            "parent_process_name": fields.get("ParentImage"),
            "parent_process_id": _parse_pid(fields.get("ParentProcessId")),
            "parent_command_line": fields.get("ParentCommandLine"),
            "process_guid": fields.get("ProcessGuid"),
            "parent_process_guid": fields.get("ParentProcessGuid"),
            "user": fields.get("User"),
            "action": "create",
        }

    # Sysmon Event IDs 2, 11, 23, and 26 report file metadata/create/delete activity.
    change_types = {
        "2": "creation_time_changed",
        "11": "created",
        "23": "deleted",
        "26": "deleted",
    }
    if event_id in change_types:
        fields = parse_sysmon_message(message)
        file_path = fields.get("TargetFilename")
        if file_path:
            return {
                "source": "fim",
                "ts": ts,
                "platform": platform,
                "event_id": event_id,
                "channel": channel,
                "provider": provider,
                "file_path": file_path,
                "change_type": change_types[event_id],
                "user": fields.get("User"),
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
        }

    # Everything else: PowerShell, Setup, Application channels, etc.
    return {
        "source": source or "log",
        "ts": ts,
        "platform": platform,
        "event_id": event_id,
        "channel": channel,
        "provider": provider,
        "log": message or str(rec),
    }