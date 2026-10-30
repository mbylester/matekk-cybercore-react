"""HTTP API endpoints."""
from datetime import datetime
from typing import Literal, Optional

import time

from fastapi import APIRouter, Body, Depends, Header, HTTPException, Query
from pydantic import ValidationError

from ...repositories import database
from ...services.detection_engine import analyze, Batch
from ...core.security import require_event_read_key, require_key
from ...ingestion.normalization import normalize_event
from ...ingestion.records import event_records as _event_records
from ...models.detection import Batch as DetectionBatch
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
    max_level: Optional[int] = Query(default=None, ge=0, le=15),
    agent_id: Optional[str] = None,
    exclude_agent_id: Optional[str] = None,
    hostname: Optional[str] = Query(default=None, max_length=128),
    source_ip: Optional[str] = Query(default=None, max_length=45),
    rule_id: Optional[int] = Query(default=None, ge=1),
    status: Optional[Literal["new", "acknowledged", "investigating", "closed"]] = None,
    since: Optional[datetime] = None,
    until: Optional[datetime] = None,
    limit: int = Query(default=100, ge=1, le=1000),
):
    if max_level is not None and min_level > max_level:
        raise HTTPException(
            status_code=422,
            detail="min_level must be less than or equal to max_level",
        )
    if since is not None and until is not None and since > until:
        raise HTTPException(
            status_code=422,
            detail="since must be earlier than or equal to until",
        )
    if not any(
        (
            max_level is not None,
            exclude_agent_id,
            hostname,
            source_ip,
            rule_id is not None,
            status,
            since,
            until,
        )
    ):
        return database.get_alerts(min_level, agent_id, limit)

    return database.get_alerts(
        min_level,
        agent_id,
        limit,
        exclude_agent_id=exclude_agent_id,
        max_level=max_level,
        hostname=hostname,
        source_ip=source_ip,
        rule_id=rule_id,
        status=status,
        since=since,
        until=until,
    )


@router.get("/detection/agents")
def list_agents():
    return database.get_agents()


@router.get("/detection/coverage")
def detection_coverage():
    """Report rule-, test-, and collector-backed ATT&CK coverage."""
    return get_mitre_coverage()
