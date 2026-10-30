"""HTTP API endpoints."""
from datetime import datetime, timezone
from typing import Optional

import time

from fastapi import APIRouter, Body, Depends, Header, HTTPException, Query
from pydantic import BaseModel, Field, ValidationError, field_validator, model_validator

from ...core.config import OCSF_DEVICE_TYPE_ID
from ...repositories import database
from ...services.detection_engine import analyze, Batch
from ...core.security import require_event_read_key, require_key
from ...ingestion.normalization import normalize_event
from ...ingestion.ocsf import to_ocsf
from ...models.detection import Batch as DetectionBatch
from ...rules.rule import RULES
from ...services.mitre_coverage import get_mitre_coverage
from .dashboard import router as dashboard_router

from ...queue.redis_stream import (
    REDIS_EVENT_QUEUE_ENABLED,
    get_event_queue,
    ping_redis,
)

router = APIRouter(prefix="/api")
router.include_router(dashboard_router)

FLUENT_BIT_MAX_RECORDS = 5000
INGESTION_BATCH_SIZE = 500
QUEUE_FULL_THRESHOLD_MULTIPLIER = 4


class CreateSuppressionRequest(BaseModel):
    rule_id: int = Field(gt=0)
    hostname: str | None = Field(default=None, max_length=128)
    user_name: str | None = Field(default=None, max_length=256)
    reason: str = Field(min_length=1, max_length=1000)
    expires_at: datetime

    @field_validator("hostname", "user_name")
    @classmethod
    def normalize_optional_scope(cls, value):
        return value.strip() if value and value.strip() else None

    @field_validator("reason")
    @classmethod
    def require_reason_text(cls, value):
        if not value.strip():
            raise ValueError("reason must contain non-whitespace text")
        return value.strip()

    @field_validator("expires_at")
    @classmethod
    def require_timezone(cls, value):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("expires_at must include a timezone")
        return value.astimezone(timezone.utc)

    @model_validator(mode="after")
    def require_scoped_suppression(self):
        if not self.hostname and not self.user_name:
            raise ValueError("hostname or user_name is required to scope suppression")
        if self.expires_at <= datetime.now(timezone.utc):
            raise ValueError("expires_at must be in the future")
        return self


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
    if not REDIS_EVENT_QUEUE_ENABLED:
        database.touch_agent(batch.agent_id, batch.hostname)
        database.save_ingested_events(_event_records(batch))
        alerts = sum(analyze(batch, ev) for ev in batch.events)
        return {"received": len(batch.events), "alerts": alerts}

    queue = get_event_queue()
    if not ping_redis(queue.client):
        raise HTTPException(status_code=503, detail="Redis queue is unavailable")
    if queue.length() >= queue.maxlen * QUEUE_FULL_THRESHOLD_MULTIPLIER:
        raise HTTPException(status_code=503, detail="Redis queue is full")

    message_id = None
    last_error = None
    for _ in range(3):
        try:
            if not ping_redis(queue.client):
                continue
            message_id = queue.publish(
                batch.model_dump(mode="json"),
                agent_id=batch.agent_id,
                hostname=batch.hostname,
            )
            if message_id:
                break
        except Exception as exc:  # noqa: BLE001
            last_error = exc
            time.sleep(0.2)
    if not message_id:
        raise HTTPException(status_code=503, detail="Redis queue write failed") from last_error

    if not message_id:
        raise HTTPException(status_code=503, detail="Redis queue write failed")

    return {"received": len(batch.events), "queued": True, "message_id": message_id}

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

    if not REDIS_EVENT_QUEUE_ENABLED:
        database.touch_agent(agent_id, hostname)
        retained_records = [
            record
            for b in batches
            for record in _event_records(b)
        ]
        database.save_ingested_events(retained_records)
        alerts = sum(
            analyze(b, event)
            for b in batches
            for event in b.events
        )
        return {"received": len(events), "alerts": alerts}

    queue = get_event_queue()
    if not ping_redis(queue.client):
        raise HTTPException(status_code=503, detail="Redis queue is unavailable")
    if queue.length() >= queue.maxlen * QUEUE_FULL_THRESHOLD_MULTIPLIER:
        raise HTTPException(status_code=503, detail="Redis queue is full")

    message_id = None
    last_error = None
    for _ in range(3):
        try:
            if not ping_redis(queue.client):
                continue
            message_id = queue.publish(
                {"agent_id": agent_id, "hostname": hostname, "events": events},
                agent_id=agent_id,
                hostname=hostname,
            )
            if message_id:
                break
        except Exception as exc:  # noqa: BLE001
            last_error = exc
            time.sleep(0.2)
    if not message_id:
        raise HTTPException(status_code=503, detail="Redis queue write failed") from last_error

    return {"received": len(events), "queued": True, "message_id": message_id}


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
    synthetic: bool = Query(default=False),
):
    return database.get_alerts(min_level, agent_id, limit, synthetic)


@router.get("/detection/agents")
def list_agents():
    return database.get_agents()


@router.get("/detection/coverage")
def detection_coverage():
    return get_mitre_coverage()


@router.get("/detection/suppressions", dependencies=[Depends(require_key)])
def list_suppressions(limit: int = Query(default=100, ge=1, le=1000)):
    return database.get_detection_suppressions(limit)


@router.post(
    "/detection/suppressions",
    dependencies=[Depends(require_key)],
    status_code=201,
)
def create_suppression(body: CreateSuppressionRequest):
    if body.rule_id not in {rule["id"] for rule in RULES}:
        raise HTTPException(status_code=404, detail="detection rule not found")
    return database.create_detection_suppression(
        body.rule_id,
        body.hostname,
        body.user_name,
        body.reason,
        body.expires_at,
    )


@router.delete(
    "/detection/suppressions/{suppression_id}",
    dependencies=[Depends(require_key)],
)
def revoke_suppression(suppression_id: int):
    suppression = database.revoke_detection_suppression(suppression_id)
    if suppression is None:
        raise HTTPException(status_code=404, detail="not found")
    return suppression
