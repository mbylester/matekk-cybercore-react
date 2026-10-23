"""HTTP API endpoints."""
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Body, Depends, Header, HTTPException, Query
from pydantic import ValidationError

from ...core.config import OCSF_DEVICE_TYPE_ID
from ...repositories import database
from ...services.detection_engine import analyze, Batch
from ...core.security import require_event_read_key, require_key
from ...ingestion.normalization import normalize_event
from ...ingestion.ocsf import to_ocsf
from ...models.detection import Batch as DetectionBatch
from .dashboard import router as dashboard_router

router = APIRouter(prefix="/api")
router.include_router(dashboard_router)

FLUENT_BIT_MAX_RECORDS = 5000
INGESTION_BATCH_SIZE = 500


def _event_records(batch: DetectionBatch) -> list[dict]:
    """Prepare retained normalized records and OCSF mappings for one batch."""
    records = []
    for event in batch.events:
        normalized = event.model_dump(mode="json", exclude_none=True)
        normalized["hostname"] = event.hostname or batch.hostname
        normalized["device_type_id"] = OCSF_DEVICE_TYPE_ID
        source_type = event.source_type or event.source
        try:
            ocsf_event = to_ocsf(normalized)
        except ValueError:
            # Keep the normalized source record even when that event variant
            # cannot be represented by one of the currently supported OCSF maps.
            ocsf_event = None
        records.append(
            {
                "agent_id": batch.agent_id,
                "hostname": event.hostname or batch.hostname,
                "event_time": datetime.fromtimestamp(event.event_time, tz=timezone.utc),
                "source_type": source_type,
                "normalized_event": normalized,
                "ocsf_event": ocsf_event,
            }
        )
    return records


@router.post("/events", dependencies=[Depends(require_key)])
def ingest(batch: Batch):
    database.touch_agent(batch.agent_id, batch.hostname)
    database.save_ingested_events(_event_records(batch))
    alerts = sum(analyze(batch, ev) for ev in batch.events)
    return {"received": len(batch.events), "alerts": alerts}

@router.post("/events/fluent-bit", dependencies=[Depends(require_key)])
def ingest_fluent_bit(
    records: list[dict] = Body(max_length=FLUENT_BIT_MAX_RECORDS),
    agent_id: str = Header(...),
    hostname: str = Header(...),
):
    """Ingest events from Fluent Bit."""
    events = []
    for index, record in enumerate(records):
        fields = record.get("event", record)
        if not isinstance(fields, dict):
            raise HTTPException(
                status_code=422,
                detail=f"record {index} must be a JSON object",
            )

        events.append(normalize_event(fields, hostname=hostname, raw_event=record))

    try:
        batches = [
            Batch(
                agent_id=agent_id,
                hostname=hostname,
                events=events[index:index + INGESTION_BATCH_SIZE],
            )
            for index in range(0, len(events), INGESTION_BATCH_SIZE)
        ]
    except ValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail=exc.errors(include_input=False),
        ) from exc

    database.touch_agent(agent_id, hostname)
    retained_records = [
        record
        for batch in batches
        for record in _event_records(batch)
    ]
    database.save_ingested_events(retained_records)
    alerts = sum(
        analyze(batch, event)
        for batch in batches
        for event in batch.events
    )
    return {"received": len(events), "alerts": alerts}


@router.get("/events/normalized", dependencies=[Depends(require_event_read_key)])
def list_ingested_events(
    agent_id: Optional[str] = None,
    limit: int = Query(default=100, ge=1, le=500),
):
    """Read retained normalized and OCSF events for investigation."""
    return database.get_ingested_events(limit=limit, agent_id=agent_id)

@router.get("/detection/alerts")
def list_alerts(
    min_level: int = Query(default=0, ge=0, le=15),
    agent_id: Optional[str] = None,
    limit: int = Query(default=100, ge=1, le=1000),
):
    return database.get_alerts(min_level, agent_id, limit)


@router.get("/detection/agents")
def list_agents():
    return database.get_agents()
