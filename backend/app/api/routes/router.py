"""HTTP API endpoints."""
from typing import Optional

from fastapi import APIRouter, Depends, Query

from ...repositories import database
from ...services.detection_engine import analyze, Batch
from ...core.security import require_key
from .dashboard import router as dashboard_router

router = APIRouter(prefix="/api")
router.include_router(dashboard_router)


@router.post("/events", dependencies=[Depends(require_key)])
def ingest(batch: Batch):
    database.touch_agent(batch.agent_id, batch.hostname)
    alerts = sum(analyze(batch, ev) for ev in batch.events)
    return {"received": len(batch.events), "alerts": alerts}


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