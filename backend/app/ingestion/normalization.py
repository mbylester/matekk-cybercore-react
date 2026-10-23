import re
import time

SYSMON_FIELD_PATTERN = re.compile(r"^(\w+):\s*(.*)$", re.MULTILINE)


def parse_sysmon_message(message: str) -> dict:
    """Parse Sysmon's 'Key: Value' block into a dict."""
    if not message:
        return {}
    return {k: v.strip() for k, v in SYSMON_FIELD_PATTERN.findall(message)}


def normalize_event(rec: dict) -> dict:
    """Turn a raw winlog/tail record into a dict matching one of
    LogEvent / FimEvent / ProcessEvent, keyed by 'source'."""
    event_id = str(rec.get("EventID") or rec.get("event_id") or "")
    message = rec.get("Message") or rec.get("message") or ""
    ts = rec.get("timestamp") or rec.get("time") or time.time()

    # Sysmon Event ID 1: Process Create
    if event_id == "1":
        fields = parse_sysmon_message(message)
        pid = fields.get("ProcessId")
        return {
            "source": "process",
            "ts": ts,
            "process_name": fields.get("Image"),
            "command_line": fields.get("CommandLine") or fields.get("Image"),
            "pid": int(pid) if pid and pid.isdigit() else None,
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
        }

    # Everything else: PowerShell, Setup, Application channels, etc.
    return {
        "source": source or "log",
        "ts": ts,
        "log": message or str(rec),
    }