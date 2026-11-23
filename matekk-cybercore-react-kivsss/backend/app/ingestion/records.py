from datetime import datetime, timezone

from ..core.config import OCSF_DEVICE_TYPE_ID
from ..models.detection import Batch
from .ocsf import to_ocsf


def event_records(batch: Batch) -> list[dict]:
    records = []
    for event in batch.events:
        normalized = event.model_dump(mode="json", exclude_none=True)
        normalized["hostname"] = event.hostname or batch.hostname
        normalized["device_type_id"] = OCSF_DEVICE_TYPE_ID
        source_type = event.source_type or event.source
        try:
            ocsf_event = to_ocsf(normalized)
        except ValueError:
            ocsf_event = None
        records.append(
            {
                "agent_id": batch.agent_id,
                "hostname": event.hostname or batch.hostname,
                "event_time": datetime.fromtimestamp(
                    event.event_time, tz=timezone.utc
                ),
                "source_type": source_type,
                "normalized_event": normalized,
                "ocsf_event": ocsf_event,
            }
        )
    return records
