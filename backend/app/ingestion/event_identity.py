"""Stable identity of an ingested event, used to drop repeated deliveries."""
import hashlib
import json
from typing import Any, Mapping

# Fluent Bit stamps this on each record once, before buffering it, so every
# delivery retry of a record carries the same value.
EVENT_UID_FIELD = "matekk_event_uid"
_MAX_UID_LENGTH = 256


def _first(record: Mapping[str, Any], *names: str) -> str:
    for name in names:
        value = record.get(name)
        if value not in (None, "") and not isinstance(value, (dict, list)):
            return str(value)
    return ""


def _windows_record_identity(record: Mapping[str, Any]) -> list[str] | None:
    """Identify a Windows Event Log record, even if the collector reads it twice.

    Record numbers restart when a log is cleared, so the creation time is part of
    the identity. Without it, two real events could share one.
    """
    system = record.get("System")
    created = system.get("TimeCreated") if isinstance(system, dict) else None
    channel = _first(record, "Channel", "channel")
    number = _first(record, "EventRecordID", "RecordNumber", "RecordId", "record_number")
    time_created = _first(record, "TimeCreated", "TimeGenerated") or (
        _first(created, "SystemTime") if isinstance(created, dict) else ""
    )
    if not (channel and number and time_created):
        return None
    return ["windows", _first(record, "Computer", "computer"), channel, number, time_created]


def stable_event_key(agent_id: str, event: Any) -> bytes | None:
    """Return the deduplication key of ``event``, or None if it carries no stable ID.

    The content of an event is never used: two real events can look identical.
    """
    raw = event.raw_event
    records = [raw] if isinstance(raw, dict) else [event.model_extra or {}]
    if isinstance(records[0].get("event"), dict):
        records.append(records[0]["event"])
    identity = next(filter(None, map(_windows_record_identity, records)), None)
    if identity is None:
        uid = next(filter(None, (_first(record, EVENT_UID_FIELD) for record in records)), "")
        if not uid or len(uid) > _MAX_UID_LENGTH:
            return None
        identity = ["uid", uid]
    return hashlib.sha256(
        json.dumps([agent_id, event.hostname or "", *identity]).encode("utf-8")
    ).digest()


def repeated_indexes(keys: list[bytes | None], processed: set[bytes]) -> set[int]:
    """Return positions whose key was already processed or appears earlier in the list."""
    seen = set(processed)
    repeated = set()
    for index, key in enumerate(keys):
        if key is None:
            continue
        if key in seen:
            repeated.add(index)
        seen.add(key)
    return repeated
