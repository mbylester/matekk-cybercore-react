"""HTTP API endpoints."""
from datetime import datetime, timezone
from typing import Optional

import time

from fastapi import APIRouter, Body, Depends, Header, HTTPException, Query
from pydantic import BaseModel, Field, ValidationError, field_validator, model_validator

from ...core.config import OCSF_DEVICE_TYPE_ID
from ...repositories import database, rule_repository
from ...rules.rule import CORRELATION, RULES
from ...services.detection_engine import analyze, Batch
from ...core.security import require_event_read_key, require_key
from ...core.oidc import require_analyst
from ...ingestion.normalization import normalize_event
from ...ingestion.ocsf import to_ocsf
from ...models.detection import Batch as DetectionBatch
from ...services.mitre_coverage import get_mitre_coverage
from .dashboard import router as dashboard_router
from .soar import router as soar_router
from .integrations import router as integrations_router

from ...queue.redis_stream import (
    REDIS_EVENT_QUEUE_ENABLED,
    get_event_queue,
    ping_redis,
)

router = APIRouter(prefix="/api")
router.include_router(dashboard_router)
router.include_router(soar_router)
router.include_router(integrations_router)

FLUENT_BIT_MAX_RECORDS = 5000
INGESTION_BATCH_SIZE = 500
QUEUE_FULL_THRESHOLD_MULTIPLIER = 4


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


class DetectionSuppressionRequest(BaseModel):
    rule_id: int
    hostname: str = Field(min_length=1)
    user_name: str = Field(min_length=1)
    reason: str
    expires_at: datetime

    @field_validator("reason")
    @classmethod
    def normalize_reason(cls, value: str) -> str:
        normalized = value.strip()
        if len(normalized) < 10:
            raise ValueError("reason must be at least 10 characters")
        return normalized

    @model_validator(mode="after")
    def validate_expiry(self):
        if self.expires_at.tzinfo is None:
            self.expires_at = self.expires_at.replace(tzinfo=timezone.utc)
        if self.expires_at <= datetime.now(timezone.utc):
            raise ValueError("expires_at must be in the future")
        return self


class DetectionRuleStateRequest(BaseModel):
    environment: str | None = None
    enabled: bool
    tuning: dict = Field(default_factory=dict)
    reason: str = Field(min_length=10, max_length=1000)

    @field_validator("environment")
    @classmethod
    def validate_environment(cls, value: str | None):
        if value is None:
            return value
        value = value.strip()
        if not value or len(value) > 64:
            raise ValueError("environment must contain 1 to 64 characters")
        return value

    @field_validator("tuning")
    @classmethod
    def validate_tuning(cls, value: dict):
        unknown = set(value) - {"allowlist", "threshold", "window_seconds"}
        if unknown:
            raise ValueError(f"unsupported tuning key(s): {', '.join(sorted(unknown))}")
        allowlist = value.get("allowlist", {})
        if not isinstance(allowlist, dict) or any(
            not isinstance(values, list) or not all(isinstance(item, str) for item in values)
            for values in allowlist.values()
        ):
            raise ValueError("allowlist must map event fields to string lists")
        for key, minimum in (("threshold", 2), ("window_seconds", 1)):
            number = value.get(key)
            if number is not None and (not isinstance(number, int) or number < minimum):
                raise ValueError(f"{key} must be an integer >= {minimum}")
        return value

    @field_validator("reason")
    @classmethod
    def normalize_reason(cls, value: str):
        value = value.strip()
        if len(value) < 10:
            raise ValueError("reason must be at least 10 characters")
        return value


@router.get("/detection/rules/state", dependencies=[Depends(require_key)])
def list_detection_rule_state(environment: str | None = None):
    selected = environment or rule_repository.current_environment()
    states = rule_repository.get_states(selected)
    rules = [*RULES, *CORRELATION.values()]
    return [
        {
            "rule_id": rule["id"],
            "title": rule.get("desc"),
            "source": rule.get("source"),
            "platform": rule.get("platform"),
            "enabled": states.get(str(rule["id"]), {}).get("enabled", True),
            "tuning": states.get(str(rule["id"]), {}).get("tuning", {}),
            "environment": selected,
            "metadata": rule.get("metadata", {}),
        }
        for rule in rules
    ]


@router.put("/detection/rules/{rule_id}/state", dependencies=[Depends(require_key)])
def update_detection_rule_state(rule_id: int, body: DetectionRuleStateRequest):
    rules = {int(rule["id"]): rule for rule in [*RULES, *CORRELATION.values()]}
    if rule_id not in rules:
        raise HTTPException(status_code=404, detail="rule not found")
    environment = body.environment or rule_repository.current_environment()
    return rule_repository.set_state(
        rule_id, environment, body.enabled, body.tuning, body.reason
    )


@router.get("/detection/suppressions", dependencies=[Depends(require_key)])
def list_detection_suppressions():
    return database.list_suppressions()


@router.post("/detection/suppressions", dependencies=[Depends(require_key)], status_code=201)
def create_detection_suppression(body: DetectionSuppressionRequest):
    record = database.create_suppression(
        body.rule_id,
        body.hostname,
        body.user_name,
        body.reason,
        body.expires_at.isoformat(),
    )
    record["active"] = True
    record["revoked_at"] = None
    return record


@router.delete("/detection/suppressions/{suppression_id}", dependencies=[Depends(require_key)])
def revoke_detection_suppression(suppression_id: int):
    record = database.revoke_suppression(suppression_id)
    if record is None:
        raise HTTPException(status_code=404, detail="suppression not found")
    return record


@router.get("/events/normalized", dependencies=[Depends(require_event_read_key)])
def list_ingested_events(
    agent_id: Optional[str] = None,
    limit: int = Query(default=100, ge=1, le=500),
):
    """Read retained normalized and OCSF events for investigation."""
    return database.get_ingested_events(limit=limit, agent_id=agent_id)

@router.get("/detection/alerts", dependencies=[Depends(require_analyst)])
def list_alerts(
    min_level: int = Query(default=0, ge=0, le=15),
    agent_id: Optional[str] = None,
    limit: int = Query(default=100, ge=1, le=1000),
    synthetic: bool = False,
):
    return database.get_alerts(min_level, agent_id, limit, synthetic)


@router.get("/detection/agents", dependencies=[Depends(require_analyst)])
def list_agents():
    return database.get_agents()


@router.get("/detection/coverage", dependencies=[Depends(require_analyst)])
def detection_coverage():
    """Report rule-, test-, and collector-backed ATT&CK coverage."""
    return get_mitre_coverage()
