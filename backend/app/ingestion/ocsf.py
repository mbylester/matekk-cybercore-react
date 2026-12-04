"""Adapters from the internal normalized event contract to OCSF 1.9.0."""
import math
import ntpath
import json
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, model_validator

OCSF_SCHEMA_VERSION = "1.9.0"
OCSF_PRODUCT_NAME = "Matekk CyberCore"

_PROCESS_ACTIONS: dict[str, tuple[int, str]] = {
    "create": (1, "Launch"),
    "launch": (1, "Launch"),
    "start": (1, "Launch"),
    "started": (1, "Launch"),
    "terminate": (2, "Terminate"),
    "stop": (2, "Terminate"),
    "stopped": (2, "Terminate"),
    "exit": (2, "Terminate"),
    "open": (3, "Open"),
    "inject": (4, "Inject"),
    "set_user_id": (5, "Set User ID"),
}

_FILE_ACTIONS: dict[str, tuple[int, str]] = {
    "created": (1, "Create"),
    "create": (1, "Create"),
    "deleted": (4, "Delete"),
    "delete": (4, "Delete"),
    "modified": (3, "Update"),
    "changed": (3, "Update"),
    "change": (3, "Update"),
    "updated": (3, "Update"),
    "update": (3, "Update"),
    "creation_time_changed": (6, "Set Attributes"),
}


class OCSFMetadata(BaseModel):
    model_config = ConfigDict(extra="allow")

    version: str
    product: dict[str, Any]


class OCSFBaseEvent(BaseModel):
    """Validate the shared required fields used by the supported OCSF classes."""

    model_config = ConfigDict(extra="allow")

    class_uid: int
    category_uid: int
    activity_id: int
    type_uid: int
    time: int
    severity_id: int
    metadata: OCSFMetadata

    @model_validator(mode="after")
    def validate_classification(self):
        if self.type_uid != self.class_uid * 100 + self.activity_id:
            raise ValueError("type_uid must equal class_uid * 100 + activity_id")
        if self.category_uid not in {0, 1, 4}:
            raise ValueError("supported event classes must use category_uid 0, 1, or 4")
        if self.metadata.version != OCSF_SCHEMA_VERSION:
            raise ValueError("metadata.version must match the pinned OCSF schema version")
        return self


class OCSFProcessObject(BaseModel):
    model_config = ConfigDict(extra="allow")

    pid: int | None = None
    user: dict[str, Any] | None = None

    @model_validator(mode="after")
    def require_process_identifier(self):
        extras = self.model_extra or {}
        if self.pid is None and not extras.get("uid") and not extras.get("cpid"):
            raise ValueError("OCSF process requires at least one of pid, uid, or cpid")
        return self


class OCSFFileObject(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str
    path: str | None = None


class OCSFProcessActivity(OCSFBaseEvent):
    class_uid: Literal[1007]
    activity_id: Literal[1, 2, 3, 4, 5]
    process: OCSFProcessObject


class OCSFFileSystemActivity(OCSFBaseEvent):
    class_uid: Literal[1001]
    activity_id: Literal[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]
    file: OCSFFileObject
    actor: dict[str, Any]


class OCSFGenericBaseEvent(OCSFBaseEvent):
    class_uid: Literal[0]
    category_uid: Literal[0]
    activity_id: Literal[0]


class OCSFNetworkActivity(OCSFBaseEvent):
    class_uid: Literal[4001]
    category_uid: Literal[4]
    activity_id: Literal[0, 1, 2, 3, 4, 5, 6, 99]


class OCSFHTTPActivity(OCSFBaseEvent):
    class_uid: Literal[4002]
    category_uid: Literal[4]
    activity_id: Literal[0, 1, 2, 3, 4, 5, 6, 99]


def _event_dict(event: dict[str, Any] | BaseModel) -> dict[str, Any]:
    """Accept either a normalized Pydantic model or its dictionary form."""
    if isinstance(event, BaseModel):
        return event.model_dump(mode="python", exclude_none=True)
    if isinstance(event, dict):
        return event
    raise TypeError("event must be a dictionary or Pydantic model")


def _safe_raw_event(raw: Any) -> Any:
    """Convert raw input values to JSON-safe values for OCSF's unmapped field."""
    if raw is None or isinstance(raw, (str, int, float, bool)):
        return raw
    if isinstance(raw, dict):
        return {str(key): _safe_raw_event(value) for key, value in raw.items()}
    if isinstance(raw, (list, tuple)):
        return [_safe_raw_event(value) for value in raw]
    return str(raw)


def _event_time_ms(event: dict[str, Any]) -> int:
    event_time = event.get("event_time", event.get("ts"))
    if event_time is None:
        raise ValueError("normalized event is missing event_time")
    try:
        event_time = float(event_time)
    except (TypeError, ValueError):
        try:
            parsed = datetime.fromisoformat(str(event_time).replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError(
                "event_time must be a Unix timestamp in seconds or an ISO timestamp"
            ) from exc
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        event_time = parsed.timestamp()
    if not math.isfinite(event_time):
        raise ValueError("event_time must be a finite Unix timestamp in seconds")
    return round(event_time * 1000)


def _base_event(
    event: dict[str, Any], *, class_uid: int, activity_id: int,
    class_name: str, activity_name: str, category_uid: int = 1,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "class_uid": class_uid,
        "class_name": class_name,
        "category_uid": category_uid,
        "category_name": (
            "Uncategorized" if category_uid == 0
            else "Network Activity" if category_uid == 4
            else "System Activity"
        ),
        "activity_id": activity_id,
        "activity_name": activity_name,
        "type_uid": class_uid * 100 + activity_id,
        "time": _event_time_ms(event),
        "severity_id": 1,
        "severity": "Informational",
        "metadata": {
            "version": OCSF_SCHEMA_VERSION,
            "product": {"name": OCSF_PRODUCT_NAME},
            "profiles": ["host"],
        },
        "unmapped": {
            "source_type": event.get("source_type") or event.get("source"),
            "source_event_id": (
                str(event["event_id"]) if event.get("event_id") is not None else None
            ),
            "raw_event": _safe_raw_event(event.get("raw_event")),
        },
    }
    result["unmapped"] = {
        key: value for key, value in result["unmapped"].items() if value is not None
    }
    if event.get("hostname"):
        result["device"] = {
            "hostname": event["hostname"],
            "type_id": int(event.get("device_type_id", 2)),
        }
    return result


def to_ocsf_process(event: dict[str, Any] | BaseModel) -> dict[str, Any]:
    """Map a normalized process-create event to OCSF Process Activity (1007)."""
    event_data = _event_dict(event)
    action = str(event_data.get("action") or "").lower()
    if action not in _PROCESS_ACTIONS:
        raise ValueError(f"unsupported process action for OCSF mapping: {action or 'empty'}")
    activity_id, activity_name = _PROCESS_ACTIONS[action]

    process: dict[str, Any] = {}
    if event_data.get("process_name"):
        process["name"] = event_data["process_name"]
    if event_data.get("command_line"):
        process["cmd_line"] = event_data["command_line"]
    if event_data.get("pid") is not None:
        process["pid"] = event_data["pid"]
    if event_data.get("user"):
        # This is the account context of the created process. Parent process
        # details, when available, belong under actor.process.
        process["user"] = {"name": event_data["user"]}
    if process.get("pid") is None:
        # Current normalizer does not yet extract a durable process UID.
        raise ValueError("process event has no PID and cannot satisfy OCSF process requirements")

    result = _base_event(
        event_data,
        class_uid=1007,
        activity_id=activity_id,
        class_name="Process Activity",
        activity_name=activity_name,
    )
    result["process"] = process
    if event_data.get("user"):
        result["actor"] = {"user": {"name": event_data["user"]}}
    return OCSFProcessActivity.model_validate(result).model_dump(
        mode="json", exclude_none=True
    )


def to_ocsf_file(event: dict[str, Any] | BaseModel) -> dict[str, Any]:
    """Map a normalized FIM event to OCSF File System Activity (1001)."""
    event_data = _event_dict(event)
    file_path = event_data.get("file_path")
    if not file_path:
        raise ValueError("normalized FIM event is missing file_path")

    action = str(event_data.get("change_type") or event_data.get("action") or "").lower()
    if action not in _FILE_ACTIONS:
        raise ValueError(f"unsupported FIM action for OCSF mapping: {action or 'empty'}")
    activity_id, activity_name = _FILE_ACTIONS[action]

    result = _base_event(
        event_data,
        class_uid=1001,
        activity_id=activity_id,
        class_name="File System Activity",
        activity_name=activity_name,
    )
    result["file"] = {
        "name": ntpath.basename(str(file_path)) or str(file_path),
        "path": str(file_path),
        # When the source does not identify folders or special files, OCSF
        # specifies Regular File (1) as the conservative default.
        "type_id": int(event_data.get("file_type_id", 1)),
    }
    # The FIM event's user is the reported actor for the file operation.
    result["actor"] = (
        {"user": {"name": event_data["user"]}} if event_data.get("user") else {}
    )
    return OCSFFileSystemActivity.model_validate(result).model_dump(
        mode="json", exclude_none=True
    )


def to_ocsf_generic(event: dict[str, Any] | BaseModel) -> dict[str, Any]:
    """Represent logs without a dedicated OCSF class as the generic Base Event."""
    event_data = _event_dict(event)
    level = str(event_data.get("level") or "").strip().lower()
    severities = {
        "debug": (1, "Informational"),
        "info": (1, "Informational"),
        "informational": (1, "Informational"),
        "warning": (3, "Medium"),
        "warn": (3, "Medium"),
        "error": (4, "High"),
        "critical": (5, "Critical"),
        "fatal": (6, "Fatal"),
    }
    severity_id, severity = severities.get(level, (0, "Unknown"))
    result = _base_event(
        event_data,
        class_uid=0,
        activity_id=0,
        class_name="Base Event",
        activity_name="Unknown",
        category_uid=0,
    )
    result["unmapped"].pop("raw_event", None)
    result["severity_id"] = severity_id
    result["severity"] = severity
    if event_data.get("log"):
        result["message"] = str(event_data["log"])
    raw_event = _safe_raw_event(event_data.get("raw_event"))
    if raw_event is not None:
        result["raw_data"] = json.dumps(raw_event, ensure_ascii=False, separators=(",", ":"))
    if event_data.get("user"):
        result["actor"] = {"user": {"name": event_data["user"]}}
    return OCSFGenericBaseEvent.model_validate(result).model_dump(
        mode="json", exclude_none=True
    )


def to_ocsf_network(event: dict[str, Any] | BaseModel) -> dict[str, Any]:
    """Map firewall events to OCSF Network Activity (4001)."""
    event_data = _event_dict(event)
    result = _base_event(
        event_data,
        class_uid=4001,
        activity_id=0,
        class_name="Network Activity",
        activity_name="Unknown",
        category_uid=4,
    )
    result["severity_id"] = 1
    result["severity"] = "Informational"
    if event_data.get("src_ip"):
        result.setdefault("src_endpoint", {})["ip"] = event_data["src_ip"]
    if event_data.get("src_port") is not None:
        result.setdefault("src_endpoint", {})["port"] = int(event_data["src_port"])
    if event_data.get("dst_ip"):
        result.setdefault("dst_endpoint", {})["ip"] = event_data["dst_ip"]
    if event_data.get("dst_port") is not None:
        result.setdefault("dst_endpoint", {})["port"] = int(event_data["dst_port"])
    if event_data.get("protocol"):
        result["protocol_name"] = str(event_data["protocol"])
    if event_data.get("action"):
        result["disposition"] = str(event_data["action"])
    if event_data.get("log"):
        result["message"] = str(event_data["log"])
    return OCSFNetworkActivity.model_validate(result).model_dump(mode="json", exclude_none=True)


def to_ocsf_http(event: dict[str, Any] | BaseModel) -> dict[str, Any]:
    """Map web-server access events to OCSF HTTP Activity (4002)."""
    event_data = _event_dict(event)
    result = _base_event(
        event_data,
        class_uid=4002,
        activity_id=0,
        class_name="HTTP Activity",
        activity_name="Unknown",
        category_uid=4,
    )
    http_request: dict[str, Any] = {}
    if event_data.get("http_method"):
        http_request["http_method"] = event_data["http_method"]
    if event_data.get("url"):
        http_request["url"] = {"path": event_data["url"]}
    if event_data.get("user_agent"):
        http_request["user_agent"] = event_data["user_agent"]
    if event_data.get("user"):
        http_request["user"] = event_data["user"]
    if http_request:
        result["http_request"] = http_request
    if event_data.get("http_status") is not None:
        result["http_response"] = {"status": int(event_data["http_status"])}
    if event_data.get("src_ip"):
        result.setdefault("src_endpoint", {})["ip"] = event_data["src_ip"]
    if event_data.get("hostname"):
        result.setdefault("dst_endpoint", {})["hostname"] = event_data["hostname"]
    if event_data.get("log"):
        result["message"] = str(event_data["log"])
    return OCSFHTTPActivity.model_validate(result).model_dump(mode="json", exclude_none=True)


def to_ocsf(event: dict[str, Any] | BaseModel) -> dict[str, Any] | None:
    """Convert normalized events to a class-specific OCSF record."""
    event_data = _event_dict(event)
    source_type = event_data.get("source_type") or event_data.get("source")
    if source_type == "process":
        action = str(event_data.get("action") or "").lower()
        if (
            action in _PROCESS_ACTIONS
            and event_data.get("pid") is not None
            and event_data.get("user")
        ):
            return to_ocsf_process(event_data)
    if source_type == "fim":
        action = str(event_data.get("change_type") or event_data.get("action") or "").lower()
        if event_data.get("file_path") and event_data.get("user") and action in _FILE_ACTIONS:
            return to_ocsf_file(event_data)
    if source_type in {"firewall", "suricata", "suricata_alert", "suricata_flow", "zeek"}:
        return to_ocsf_network(event_data)
    if source_type == "web_server":
        return to_ocsf_http(event_data)
    return to_ocsf_generic(event_data)
