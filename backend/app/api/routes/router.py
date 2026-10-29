"""HTTP API endpoints."""
from typing import Optional

from fastapi import APIRouter, Body, Depends, Header, HTTPException, Query
from pydantic import ValidationError

from ...repositories import database
from ...services.detection_engine import analyze, Batch
from ...core.security import require_key
from ...ingestion.normalization import normalize_event
from .dashboard import router as dashboard_router

router = APIRouter(prefix="/api")
router.include_router(dashboard_router)

FLUENT_BIT_MAX_RECORDS = 5000
INGESTION_BATCH_SIZE = 500


@router.post("/events", dependencies=[Depends(require_key)])
def ingest(batch: Batch):
    database.touch_agent(batch.agent_id, batch.hostname)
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

        events.append(normalize_event(fields))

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
    alerts = sum(
        analyze(batch, event)
        for batch in batches
        for event in batch.events
    )
    return {"received": len(events), "alerts": alerts}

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
