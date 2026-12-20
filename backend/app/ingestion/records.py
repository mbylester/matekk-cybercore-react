from datetime import datetime, timezone
import ipaddress

from ..core.config import OCSF_DEVICE_TYPE_ID
from ..models.detection import Batch
from .ocsf import to_ocsf


def event_records(batch: Batch) -> list[dict]:
    records = []
    for event in batch.events:
        normalized = event.model_dump(mode="json", exclude_none=True)
        normalized["agent_id"] = batch.agent_id
        normalized["hostname"] = batch.hostname
        source_ip = _normalized_source_ip(normalized)
        if source_ip:
            normalized["source_ip"] = source_ip
            normalized["src_ip"] = source_ip
            normalized["ip_address"] = source_ip
            fields = normalized.get("fields")
            if isinstance(fields, dict):
                fields.setdefault("SourceIp", source_ip)
        normalized["device_type_id"] = OCSF_DEVICE_TYPE_ID
        raw_event = normalized.pop("raw_event", None)
        fields = normalized.get("fields")
        event_id = normalized.get("event_id")
        if event_id is None and isinstance(fields, dict):
            event_id = fields.get("EventID")
        source_type = event.source_type or event.source
        try:
            ocsf_event = to_ocsf(normalized)
        except ValueError:
            ocsf_event = None
        records.append(
            {
                "agent_id": batch.agent_id,
                "hostname": batch.hostname,
                "event_time": datetime.fromtimestamp(
                    event.event_time, tz=timezone.utc
                ),
                "source_type": source_type,
                "event_id": str(event_id) if event_id is not None else None,
                "synthetic": normalized.get("synthetic") is True,
                "normalized_event": normalized,
                "raw_event": raw_event,
                "ocsf_event": ocsf_event,
            }
        )
    return records


def _normalized_source_ip(event: dict) -> str | None:
    fields = event.get("fields") if isinstance(event.get("fields"), dict) else {}
    candidates = (
        event.get("src_ip"), event.get("source_ip"), event.get("ip_address"),
        fields.get("SourceIp"), fields.get("SourceAddress"),
        fields.get("SourceNetworkAddress"), fields.get("IpAddress"),
        fields.get("ClientIp"), fields.get("RemoteIp"),
    )
    for value in candidates:
        if value in (None, ""):
            continue
        try:
            return str(ipaddress.ip_address(str(value).strip()))
        except ValueError:
            continue
    return None
