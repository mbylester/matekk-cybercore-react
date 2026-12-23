import asyncio
import contextvars
import ipaddress
import json
import logging
import math
import random
import re
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from time import perf_counter
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from pydantic import AnyHttpUrl, BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy import select, or_
from sqlalchemy.exc import OperationalError
from ...models.database_models import AuditLog
from ...repositories.database import SessionLocal

from ...repositories import database, operations_repository
from ...core.oidc import require_admin, require_analyst, require_scoped_analyst, require_scoped_viewer
from ...core.config import AUDIT_ANALYST_FULL_READ
from ...services.entity_evidence_redaction import redact_sensitive_text
from ...services.search_query import (
    SearchRequest,
    execute_search,
    resolve_search_window,
    search_field_metadata,
)

logger = logging.getLogger(__name__)
router = APIRouter(dependencies=[Depends(require_scoped_viewer)])
_stream_clients: set[asyncio.Queue] = set()
_STREAM_POLL_SECONDS = 2.0


def query_paginated_alerts(
    *,
    min_level: int = 0,
    max_level: int | None = None,
    agent_id: str | None = None,
    exclude_agent_id: str | None = None,
    hostname: str | None = None,
    source_ip: str | None = None,
    rule_id: int | None = None,
    status: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = 100,
    synthetic: bool = False,
    include_synthetic: bool = False,
    before_id: int | None = None,
    before_ts: datetime | None = None,
    frontend_shape: bool = True,
    include_event_details: bool = False,
) -> list[dict] | dict:
    bounded_limit = max(1, min(limit, 1000))
    alerts = database.get_alerts(
        min_level=min_level,
        max_level=max_level,
        agent_id=agent_id,
        exclude_agent_id=exclude_agent_id,
        hostname=hostname,
        source_ip=source_ip,
        rule_id=rule_id,
        status=status,
        since=since,
        until=until,
        limit=bounded_limit,
        synthetic=synthetic,
        include_synthetic=include_synthetic,
        before_id=before_id,
        before_ts=before_ts,
        include_event_details=include_event_details,
    )
    if frontend_shape:
        return {"items": alerts, "total": len(alerts), "limit": bounded_limit}
    return alerts


def _validate_assignment_target(
    assignment_type: str | None,
    assignee_sub: str | None,
    team: str | None,
) -> None:
    if assignment_type is None:
        if assignee_sub is not None or team is not None:
            raise ValueError("assignment_type is required with an assignee or team")
        return
    if assignment_type == "user" and not (assignee_sub and assignee_sub.strip()):
        raise ValueError("assignee_sub is required for user assignment")
    if assignment_type == "team" and not (team and team.strip()):
        raise ValueError("team is required for team assignment")
    if assignment_type != "user" and assignee_sub is not None:
        raise ValueError("assignee_sub is only valid for user assignment")
    if assignment_type != "team" and team is not None:
        raise ValueError("team is only valid for team assignment")


class CreateCaseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, max_length=128)
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    summary: str | None = Field(default=None, max_length=10000)
    owner: str | None = Field(default=None, max_length=64)
    assignment_type: Literal["user", "team", "unassigned"] | None = None
    assignee_sub: str | None = Field(default=None, max_length=255)
    team: str | None = Field(default=None, max_length=64)

    @model_validator(mode="after")
    def validate_assignment_fields(self):
        _validate_assignment_target(self.assignment_type, self.assignee_sub, self.team)
        return self


class CreateCaseFromAlertsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alert_ids: list[str] = Field(min_length=1, max_length=50)
    title: str = Field(min_length=1, max_length=128)
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    summary: str | None = Field(default=None, max_length=10000)
    owner: str | None = Field(default=None, max_length=64)
    assignment_type: Literal["user", "team", "unassigned"] | None = None
    assignee_sub: str | None = Field(default=None, max_length=255)
    team: str | None = Field(default=None, max_length=64)

    @model_validator(mode="after")
    def validate_assignment_fields(self):
        _validate_assignment_target(self.assignment_type, self.assignee_sub, self.team)
        return self

    @field_validator("alert_ids")
    @classmethod
    def validate_alert_ids(cls, value: list[str]) -> list[str]:
        if any(
            not alert_id.isascii()
            or not alert_id.isdecimal()
            or len(alert_id) > 19
            or alert_id.startswith("0")
            for alert_id in value
        ):
            raise ValueError("alert_ids must contain positive integer IDs")
        if len(set(value)) != len(value):
            raise ValueError("alert_ids must be unique")
        return value


class UpdateAlertRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["new", "acknowledged", "investigating", "closed"] | None = None


class CaseClosureReviewUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    outcome: Literal[
        "confirmed_incident", "false_positive", "benign_activity", "duplicate", "other"
    ] | None = None
    root_cause: str | None = Field(default=None, alias="rootCause", max_length=4000)
    impact: str | None = Field(default=None, max_length=4000)
    resolution: str | None = Field(default=None, max_length=8000)
    lessons_learned: str | None = Field(
        default=None, alias="lessonsLearned", max_length=8000
    )

    @field_validator("root_cause", "impact", "resolution", "lessons_learned")
    @classmethod
    def normalize_closure_review_text(cls, value: str | None) -> str | None:
        normalized = value.strip() if value else ""
        return normalized or None

    @model_validator(mode="after")
    def require_closure_review_field(self):
        if not self.model_fields_set:
            raise ValueError("Provide at least one closure review field")
        return self


class UpdateCaseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    status: str | None = None
    owner: str | None = Field(default=None, max_length=64)
    note: str | None = Field(default=None, max_length=10000)
    title: str | None = Field(default=None, max_length=128)
    severity: Literal["low", "medium", "high", "critical"] | None = None
    summary: str | None = Field(default=None, max_length=10000)
    closure_review: CaseClosureReviewUpdate | None = Field(
        default=None, alias="closureReview"
    )


class AssignCaseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    assignment_type: Literal["user", "team", "unassigned"]
    assignee_sub: str | None = Field(default=None, max_length=255)
    team: str | None = Field(default=None, max_length=64)

    @model_validator(mode="after")
    def validate_assignment_target(self):
        _validate_assignment_target(self.assignment_type, self.assignee_sub, self.team)
        return self


def _validate_task_due_at(value: datetime | None) -> datetime | None:
    if value is not None and (value.tzinfo is None or value.utcoffset() is None):
        raise ValueError("due_at must include a timezone")
    return value


class CreateCaseTaskRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=4000)
    due_at: datetime | None = None
    status: Literal["not_started", "in_progress", "done", "blocked"] = "not_started"
    assignment_type: Literal["user", "team", "unassigned"] = "unassigned"
    assignee_sub: str | None = Field(default=None, max_length=255)
    team: str | None = Field(default=None, max_length=64)
    detection_follow_up: bool = False
    detection_technique_ids: list[str] = Field(default_factory=list, max_length=50)

    @field_validator("title")
    @classmethod
    def normalize_task_title(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("title cannot be blank")
        return normalized

    @field_validator("due_at")
    @classmethod
    def validate_task_due_at(cls, value: datetime | None) -> datetime | None:
        return _validate_task_due_at(value)

    @field_validator("detection_technique_ids")
    @classmethod
    def validate_detection_technique_ids(cls, values: list[str]) -> list[str]:
        normalized = list(dict.fromkeys(value.strip().upper() for value in values))
        if any(not re.fullmatch(r"[A-Z]\d{4}(?:\.\d{3})?", value) for value in normalized):
            raise ValueError("detection_technique_ids must contain valid ATT&CK IDs")
        return normalized

    @model_validator(mode="after")
    def validate_assignment_fields(self):
        _validate_assignment_target(self.assignment_type, self.assignee_sub, self.team)
        if self.detection_technique_ids and not self.detection_follow_up:
            raise ValueError("detection_technique_ids require detection_follow_up")
        return self


class UpdateCaseTaskRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, max_length=128)
    description: str | None = Field(default=None, max_length=4000)
    due_at: datetime | None = None
    status: Literal["not_started", "in_progress", "done", "blocked"] | None = None
    assignment_type: Literal["user", "team", "unassigned"] | None = None
    assignee_sub: str | None = Field(default=None, max_length=255)
    team: str | None = Field(default=None, max_length=64)
    validation_run_id: int | None = Field(default=None, gt=0)
    review_note: str | None = Field(default=None, max_length=2000)

    @field_validator("due_at")
    @classmethod
    def validate_task_due_at(cls, value: datetime | None) -> datetime | None:
        return _validate_task_due_at(value)

    @field_validator("review_note")
    @classmethod
    def validate_review_note(cls, value: str | None) -> str | None:
        normalized = value.strip() if value else ""
        if normalized and len(normalized) < 10:
            raise ValueError("review_note must be at least 10 characters")
        return normalized or None

    @model_validator(mode="after")
    def validate_task_changes(self):
        fields = self.model_fields_set
        if not fields:
            raise ValueError("at least one task field must be provided")
        if "title" in fields and not (self.title and self.title.strip()):
            raise ValueError("title cannot be blank")
        if "status" in fields and self.status is None:
            raise ValueError("status cannot be null")
        assignment_fields = {"assignment_type", "assignee_sub", "team"}
        if fields & assignment_fields:
            if self.assignment_type is None:
                raise ValueError("assignment_type is required with an assignee or team")
            _validate_assignment_target(
                self.assignment_type,
                self.assignee_sub,
                self.team,
            )
        return self


class CaseSlaTargetHours(BaseModel):
    model_config = ConfigDict(extra="forbid")

    critical: int = Field(ge=1, le=720)
    high: int = Field(ge=1, le=720)
    medium: int = Field(ge=1, le=720)
    low: int = Field(ge=1, le=720)


class CaseSlaPolicyUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    case_target_hours: CaseSlaTargetHours = Field(alias="caseTargetHours")
    case_due_soon_hours: int = Field(alias="caseDueSoonHours", ge=1, le=720)
    task_due_soon_hours: int = Field(alias="taskDueSoonHours", ge=1, le=720)
    escalation_team: str | None = Field(default=None, alias="escalationTeam", max_length=64)

    @field_validator("escalation_team")
    @classmethod
    def normalize_escalation_team(cls, value: str | None) -> str | None:
        normalized = value.strip() if value else ""
        return normalized or None


class CaseMitigationChecklistStep(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=96)
    phase: Literal["triage", "containment", "eradication", "recovery", "lessons"]
    title: str = Field(min_length=1, max_length=256)
    detail: str = Field(min_length=1, max_length=2000)
    technique_ids: list[str] = Field(default_factory=list, max_length=50)
    status: Literal["not_started", "in_progress", "done"] = "not_started"


class UpdateCaseMitigationChecklistRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    steps: list[CaseMitigationChecklistStep] = Field(max_length=100)

    @model_validator(mode="after")
    def validate_unique_step_ids(self):
        step_ids = [step.id for step in self.steps]
        if len(set(step_ids)) != len(step_ids):
            raise ValueError("mitigation checklist step IDs must be unique")
        return self


class ConfirmCaseRecoveryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    confirmed: Literal[True]
    closure_review: CaseClosureReviewUpdate | None = Field(
        default=None, alias="closureReview"
    )


class LinkAlertRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str | None


class CreateEvidenceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=128)
    uri: AnyHttpUrl
    description: str | None = Field(default=None, max_length=5000)


async def broadcast(event: str, data: dict[str, Any]) -> None:
    for queue in tuple(_stream_clients):
        queue.put_nowait((event, data))


@dataclass(frozen=True)
class _AlertChanges:
    """Alerts from one read: the owner of each alert's agent, and its SSE frame."""

    frames: list[tuple[str | None, str]]

    def visible_to(self, actor_sub: str, sees_all: bool) -> str:
        return "".join(
            frame
            for owner, frame in self.frames
            if sees_all or (actor_sub and owner == actor_sub)
        )


def _read_alert_changes(cursor: str) -> tuple[str, _AlertChanges]:
    next_cursor, changes = database.get_alert_changes(cursor)
    return next_cursor, _AlertChanges([
        (
            owner,
            f"event: {'alert-created' if is_new else 'alert-update'}\ndata: "
            + json.dumps(
                _frontend_alert(alert),
                separators=(",", ":"),
                default=lambda value: value.isoformat() if isinstance(value, datetime) else str(value),
            )
            + "\n\n",
        )
        for owner, is_new, alert in changes
    ])


class _AlertFeed:
    """Reads changed alerts once for all streams in this process.

    Detection workers write directly to PostgreSQL, so changes are found by polling.
    It stops when the last stream closes.
    """

    def __init__(self) -> None:
        self._task: asyncio.Task | None = None
        self._started = asyncio.Event()

    async def join(self) -> None:
        """Return once alerts saved from now on will be read."""
        task = self._task
        if task is None or task.done() or task.get_loop() is not asyncio.get_running_loop():
            self._started = asyncio.Event()
            # An empty context, because the caller's would limit every stream to
            # the agents that this caller may see.
            self._task = asyncio.create_task(
                self._run(self._started), context=contextvars.Context()
            )
        await self._started.wait()

    async def _run(self, started: asyncio.Event) -> None:
        cursor = None
        while _stream_clients:
            try:
                if cursor is None:
                    cursor = await asyncio.to_thread(database.alert_change_cursor)
                    started.set()
                else:
                    cursor, changes = await asyncio.to_thread(_read_alert_changes, cursor)
                    if changes.frames:
                        for queue in tuple(_stream_clients):
                            queue.put_nowait(changes)
            except Exception as exc:  # noqa: BLE001
                # The cursor has not moved, so the next read includes these alerts.
                logger.warning("Reading alert changes failed (%s)", type(exc).__name__)
            await asyncio.sleep(_STREAM_POLL_SECONDS)


_alert_feed = _AlertFeed()


def _can_deliver_sse_event(
    event: str,
    data: dict[str, Any],
    actor: dict[str, Any],
) -> bool:
    recipient_sub = data.get("recipient_sub")
    return (
        event != "feed"
        or not recipient_sub
        or str(recipient_sub) == str(actor.get("sub", ""))
    )


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _severity_label(level: int) -> str:
    if level >= 12:
        return "critical"
    if level >= 8:
        return "high"
    if level >= 5:
        return "medium"
    return "low"


def _frontend_alert(alert: dict[str, Any]) -> dict[str, Any]:
    matched_fields = alert.get("matched_fields", {})
    matched_events = alert.get("matched_events", [])
    latest_event = next(
        (event for event in reversed(matched_events) if isinstance(event, dict)),
        {},
    )
    source_ip = alert.get("source_ip") or latest_event.get("source_ip") or next((
        matched_fields.get(key) for key in (
            "source_ip", "src_ip", "SourceIp", "SourceAddress", "SourceNetworkAddress", "IpAddress"
        ) if matched_fields.get(key)
    ), None)
    target_ip = (
        alert.get("target_ip")
        or latest_event.get("target_ip")
        or matched_fields.get("destination_ip")
        or matched_fields.get("dst_ip")
        or matched_fields.get("DestinationIp")
        or matched_fields.get("DestinationAddress")
        or matched_fields.get("host_ip")
        or latest_event.get("host_ip")
    )
    return {
        "id": str(alert["id"]),
        "occurrence_count": alert.get("occurrence_count", 1),
        "first_seen": alert.get("first_seen") or alert["ts"],
        "last_seen": alert.get("last_seen") or alert["ts"],
        "title": alert["description"],
        "attack_type": alert.get("attack_type"),
        "attack_category": alert.get("attack_category"),
        "attack_tool": alert.get("attack_tool"),
        "classification": f"Rule #{alert['rule_id']} ? {alert['hostname']}",
        "rule_id": alert["rule_id"],
        "hostname": alert["hostname"],
        "user_name": alert.get("user_name"),
        "attacker": source_ip or "Unknown",
        "target": alert["hostname"],
        "source_ip": source_ip,
        "target_ip": target_ip,
        "severity": _severity_label(alert["level"]),
        "status": alert["status"],
        "source": alert.get("source")
        or latest_event.get("source_type")
        or latest_event.get("source"),
        "synthetic": bool(alert.get("synthetic", False)),
        "event_id": alert.get("event_id"),
        "mitre_technique": alert.get("mitre_technique"),
        "matched_fields": matched_fields,
        "matched_events": matched_events,
        "confidence": alert.get("confidence"),
        "caseId": alert.get("case_id"),
        "time": latest_event.get("event_time") or alert["ts"],
        "evidence": alert["log"],
        "threat_intel_matches": alert.get("threat_intel_matches", []),
        "threat_intel_confidence": alert.get("threat_intel_confidence"),
    }


@router.get("/stats")
def get_stats():
    state = database.get_application_state()
    stats = dict(state["stats"])
    cases = database.get_cases()
    stats["casesOpen"] = sum(case["status"] not in {"closed", "recovered"} for case in cases)
    stats["casesTotal"] = len(cases)
    return stats


@router.get("/alerts")
def get_alerts():
    alerts = database.get_alerts()
    reports = operations_repository.get_reported_tool_attributions(
        [alert["id"] for alert in alerts]
    )
    return [
        {
            **_frontend_alert(alert),
            "reportedToolAttribution": reports.get(str(alert["id"])),
        }
        for alert in alerts
    ]


@router.get("/alerts/{alert_id}")
def get_alert_detail(alert_id: str):
    alert = database.get_alert(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="not found")
    report = operations_repository.get_reported_tool_attributions([alert_id]).get(
        str(alert_id)
    )
    return {
        **_frontend_alert(alert),
        "reportedToolAttribution": report,
    }


@router.patch("/alerts/{alert_id}")
async def update_alert(
    alert_id: str,
    body: UpdateAlertRequest,
    actor: dict[str, Any] = Depends(require_scoped_analyst),
):
    alert = await asyncio.to_thread(database.update_alert_status, alert_id, body.status, actor)
    if alert is None:
        raise HTTPException(status_code=404, detail="not found")
    updated = _frontend_alert(alert)
    await broadcast("alert-update", updated)
    return updated


@router.patch("/alerts/{alert_id}/case")
async def link_alert_case(
    alert_id: str,
    body: LinkAlertRequest,
    actor: dict[str, Any] = Depends(require_scoped_analyst),
):
    alert = await asyncio.to_thread(database.link_alert_to_case, alert_id, body.case_id, actor)
    if alert is None:
        raise HTTPException(status_code=404, detail="alert or case not found")
    updated = _frontend_alert(alert)
    await broadcast("alert-update", updated)
    return updated


@router.get("/alerts/{alert_id}/history")
def get_alert_history(
    alert_id: str,
    limit: int = Query(default=100, ge=1, le=500),
):
    if not alert_id.isdecimal():
        raise HTTPException(status_code=404, detail="not found")
    history = database.get_audit_history("alert", alert_id, limit)
    if database.get_alert(alert_id) is None:
        raise HTTPException(status_code=404, detail="not found")
    return history


@router.get("/cases")
def get_cases():
    return database.get_cases()


@router.get("/case-tasks")
def get_case_task_queue(
    queue: Literal["all", "mine", "team", "due_soon", "overdue"] = "mine",
    team: str | None = Query(default=None, max_length=64),
    status: Literal[
        "all", "open", "not_started", "in_progress", "blocked", "done"
    ] = "open",
    q: str = Query(default="", max_length=512),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=10000),
    actor: dict[str, Any] = Depends(require_scoped_viewer),
):
    return database.get_case_task_queue(
        actor,
        queue=queue,
        team=team,
        status=status,
        query=q,
        limit=limit,
        offset=offset,
    )


@router.get("/case-sla/policy")
def get_case_sla_policy(
    actor: dict[str, Any] = Depends(require_scoped_viewer),
):
    policy = database.get_case_sla_policy()
    try:
        require_admin(actor)
    except HTTPException as exc:
        if exc.status_code != 403:
            raise
        policy["canEdit"] = False
    else:
        policy["canEdit"] = True
    return policy


@router.put("/case-sla/policy")
def update_case_sla_policy(
    body: CaseSlaPolicyUpdate,
    actor: dict[str, Any] = Depends(require_admin),
):
    if body.escalation_team:
        teams = database.get_case_assignees(actor)["teams"]
        if body.escalation_team not in teams:
            raise HTTPException(
                status_code=422,
                detail="Selected SLA escalation team is not available.",
            )
    policy = database.update_case_sla_policy(
        case_target_hours=body.case_target_hours.model_dump(),
        case_due_soon_hours=body.case_due_soon_hours,
        task_due_soon_hours=body.task_due_soon_hours,
        escalation_team=body.escalation_team,
        actor=actor,
    )
    return {**policy, "canEdit": True}


@router.get("/case-sla/notifications")
def get_case_sla_notifications(
    limit: int = Query(default=50, ge=1, le=200),
    actor: dict[str, Any] = Depends(require_scoped_viewer),
):
    return database.get_case_sla_notifications(actor, limit=limit)


@router.get("/cases/assignees")
def get_case_assignees(
    actor: dict[str, Any] = Depends(require_scoped_viewer),
):
    return database.get_case_assignees(actor)


@router.get("/cases/{case_id}")
def get_case(case_id: str):
    if not case_id.startswith("C-") or not case_id[2:].isdigit():
        raise HTTPException(status_code=404, detail="not found")
    for case in database.get_cases():
        if case["id"] == case_id:
            return case
    raise HTTPException(status_code=404, detail="not found")


@router.get("/cases/{case_id}/tasks")
def get_case_tasks(case_id: str):
    tasks = database.get_case_tasks(case_id)
    if tasks is None:
        raise HTTPException(status_code=404, detail="not found")
    return tasks


@router.post("/cases/{case_id}/tasks", status_code=201)
async def create_case_task(
    case_id: str,
    body: CreateCaseTaskRequest,
    actor: dict[str, Any] = Depends(require_scoped_analyst),
):
    try:
        task = await asyncio.to_thread(database.create_case_task,
            case_id,
            title=body.title,
            description=body.description,
            due_at=body.due_at,
            status=body.status,
            assignment_type=body.assignment_type,
            assignee_sub=body.assignee_sub,
            team=body.team,
            detection_follow_up=body.detection_follow_up,
            detection_technique_ids=body.detection_technique_ids,
            actor=actor,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if task is None:
        raise HTTPException(status_code=404, detail="not found")
    await broadcast("feed", {
        "tag": "iris",
        "level": "",
        "text": f"Task added to case {case_id}: {task['title']}",
        "ts": _now_iso(),
    })
    return task


@router.patch("/cases/{case_id}/tasks/{task_id}")
async def update_case_task(
    case_id: str,
    task_id: int,
    body: UpdateCaseTaskRequest,
    actor: dict[str, Any] = Depends(require_scoped_analyst),
):
    try:
        task = await asyncio.to_thread(database.update_case_task,
            case_id,
            task_id,
            changes=body.model_dump(exclude_unset=True),
            actor=actor,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if task is None:
        raise HTTPException(status_code=404, detail="not found")
    await broadcast("feed", {
        "tag": "iris",
        "level": "",
        "text": f"Task updated on case {case_id}: {task['title']}",
        "ts": _now_iso(),
    })
    return task


@router.get("/incidents")
def get_incidents(
    limit: int = Query(default=100, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=10000),
    include_synthetic: bool = False,
):
    return database.get_detection_incidents(
        limit=limit,
        offset=offset,
        include_synthetic=include_synthetic,
    )


@router.get("/incidents/entity-risk")
def get_incident_entity_risk(
    limit: int = Query(default=100, ge=1, le=500),
    include_synthetic: bool = False,
):
    return database.get_entity_risk_scores(
        limit=limit,
        include_synthetic=include_synthetic,
    )


@router.get("/incidents/{incident_id}")
def get_incident(incident_id: int, include_synthetic: bool = False):
    incident = database.get_detection_incident(
        incident_id,
        include_synthetic=include_synthetic,
    )
    if incident is None:
        raise HTTPException(status_code=404, detail="not found")
    return incident


@router.post("/incidents/{incident_id}/case", status_code=201)
async def create_incident_case(
    incident_id: int,
    actor: dict[str, Any] = Depends(require_scoped_analyst),
):
    try:
        case = await asyncio.to_thread(database.create_case_from_incident, incident_id, actor)
    except database.IncidentCaseConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if case is None:
        raise HTTPException(status_code=404, detail="not found")
    await broadcast("feed", {
        "tag": "iris",
        "level": "",
        "text": f"Case {case['id']} created from incident {incident_id}",
        "ts": _now_iso(),
    })
    return case


@router.post("/cases", status_code=201)
async def create_case(
    body: CreateCaseRequest,
    actor: dict[str, Any] = Depends(require_scoped_analyst),
):
    title = (body.title or "").strip()
    if not title:
        raise HTTPException(status_code=400, detail="title required")
    try:
        case = await asyncio.to_thread(database.create_case,
            title,
            body.severity,
            actor,
            summary=body.summary,
            owner=body.owner.strip() if body.owner else None,
            assignment_type=body.assignment_type,
            assignee_sub=body.assignee_sub,
            team=body.team,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    await broadcast("feed", {
        "tag": "iris", "level": "", "text": f"Case {case['id']} created: {title}", "ts": _now_iso()
    })
    return case


@router.post("/cases/from-alerts", status_code=201)
async def create_case_from_alerts(
    body: CreateCaseFromAlertsRequest,
    actor: dict[str, Any] = Depends(require_scoped_analyst),
):
    title = body.title.strip()
    if not title:
        raise HTTPException(status_code=400, detail="title required")
    try:
        case = await asyncio.to_thread(database.create_case_from_alerts,
            body.alert_ids,
            title,
            body.severity,
            actor,
            summary=body.summary,
            owner=body.owner.strip() if body.owner else None,
            assignment_type=body.assignment_type,
            assignee_sub=body.assignee_sub,
            team=body.team,
        )
    except database.CaseAlertConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if case is None:
        raise HTTPException(status_code=404, detail="one or more alerts not found")
    await broadcast("feed", {
        "tag": "iris",
        "level": "",
        "text": f"Case {case['id']} created from {len(body.alert_ids)} alerts",
        "ts": _now_iso(),
    })
    return case


@router.patch("/cases/{case_id}/assignment")
async def assign_case(
    case_id: str,
    body: AssignCaseRequest,
    actor: dict[str, Any] = Depends(require_scoped_analyst),
):
    try:
        case = await asyncio.to_thread(database.assign_case,
            case_id,
            actor,
            assignment_type=body.assignment_type,
            assignee_sub=body.assignee_sub,
            team=body.team,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if case is None:
        raise HTTPException(status_code=404, detail="not found")
    await broadcast("feed", {
        "tag": "iris",
        "level": "",
        "text": f"Case {case['id']} assigned to {case['owner']}",
        "ts": _now_iso(),
    })
    return case


@router.patch("/cases/{case_id}")
async def update_case(
    case_id: str,
    body: UpdateCaseRequest,
    actor: dict[str, Any] = Depends(require_scoped_analyst),
):
    if body.status and body.status not in {"open", "investigating", "closed"}:
        raise HTTPException(status_code=400, detail="invalid status")
    try:
        case = await asyncio.to_thread(database.update_case,
            case_id,
            actor,
            status=body.status,
            owner=body.owner,
            note=body.note,
            title=body.title,
            severity=body.severity,
            summary=body.summary,
            closure_review=(
                body.closure_review.model_dump(exclude_unset=True)
                if body.closure_review is not None
                else None
            ),
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if case is None:
        raise HTTPException(status_code=404, detail="not found")
    await broadcast("feed", {
        "tag": "iris",
        "level": "" if case["status"] in {"closed", "recovered"} else "warn",
        "text": f"Case {case['id']} updated ? {case['status']} ? {case['owner']}",
        "ts": _now_iso(),
    })
    return case


@router.put("/cases/{case_id}/mitigation-checklist")
def update_case_mitigation_checklist(
    case_id: str,
    body: UpdateCaseMitigationChecklistRequest,
    actor: dict[str, Any] = Depends(require_scoped_analyst),
):
    try:
        case = database.update_case_mitigation_checklist(
            case_id,
            actor,
            [step.model_dump() for step in body.steps],
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if case is None:
        raise HTTPException(status_code=404, detail="not found")
    return case


@router.post("/cases/{case_id}/recover")
async def mark_case_fully_recovered(
    case_id: str,
    body: ConfirmCaseRecoveryRequest,
    actor: dict[str, Any] = Depends(require_scoped_analyst),
):
    try:
        case = await asyncio.to_thread(database.mark_case_fully_recovered,
            case_id,
            actor,
            closure_review=(
                body.closure_review.model_dump(exclude_unset=True)
                if body.closure_review is not None
                else None
            ),
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if case is None:
        raise HTTPException(status_code=404, detail="not found")
    await broadcast("feed", {
        "tag": "iris",
        "level": "",
        "text": f"Case {case['id']} marked fully recovered",
        "ts": _now_iso(),
    })
    return case


@router.get("/cases/{case_id}/history")
def get_case_history(
    case_id: str,
    limit: int = Query(default=100, ge=1, le=500),
):
    history = database.get_audit_history("case", case_id, limit)
    if not database.case_exists(case_id):
        raise HTTPException(status_code=404, detail="not found")
    return history


@router.post("/cases/{case_id}/evidence", status_code=201)
async def add_case_evidence(
    case_id: str,
    body: CreateEvidenceRequest,
    actor: dict[str, Any] = Depends(require_scoped_analyst),
):
    title = body.title.strip()
    if not title:
        raise HTTPException(status_code=422, detail="evidence title required")
    evidence = await asyncio.to_thread(database.add_case_evidence,
        case_id,
        title,
        str(body.uri),
        body.description.strip() if body.description else None,
        actor,
    )
    if evidence is None:
        raise HTTPException(status_code=404, detail="case not found")
    return evidence


@router.get("/audit")
def get_audit_log(
    limit: int = Query(default=100, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=100000),
    start: str | None = Query(default=None, max_length=64),
    end: str | None = Query(default=None, max_length=64),
    actor: str | None = Query(default=None, max_length=256),
    action: str | None = Query(default=None, max_length=128),
    outcome: str | None = Query(default=None, max_length=64),
    target: str | None = Query(default=None, max_length=256),
    sort: Literal["asc", "desc"] = Query(default="desc"),
    actor_claim: dict = Depends(require_scoped_viewer),
):
    roles = actor_claim.get("realm_access", {}).get("roles", []) or actor_claim.get("roles", []) or []
    is_admin = "admin" in {str(role).lower() for role in roles}
    sub = str(actor_claim.get("sub") or "")
    now = datetime.now(timezone.utc)
    start_dt = None
    end_dt = None
    try:
        if start:
            start_dt = datetime.fromisoformat(start.replace("Z", "+00:00"))
        if end:
            end_dt = datetime.fromisoformat(end.replace("Z", "+00:00"))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="Invalid start or end timestamp") from exc
    if start_dt is None:
        start_dt = now - timedelta(days=90)
    elif not is_admin and start_dt < now - timedelta(days=90):
        raise HTTPException(status_code=422, detail="The 90-day audit window limit applies to analysts")
    if end_dt is None:
        end_dt = now
    if end_dt < start_dt:
        raise HTTPException(status_code=422, detail="end must be after start")

    filters_present = any([start, end, actor, action, outcome, target, offset != 0, sort != "desc"])
    stmt = select(AuditLog).where(AuditLog.timestamp >= start_dt, AuditLog.timestamp <= end_dt)
    if not is_admin and not AUDIT_ANALYST_FULL_READ:
        stmt = stmt.where(or_(AuditLog.actor_sub == sub, AuditLog.actor_sub.is_(None)))
    if actor:
        stmt = stmt.where(AuditLog.actor_username.ilike(f"%{actor}%"))
    if action:
        stmt = stmt.where(AuditLog.action.ilike(f"%{action}%"))
    if target:
        stmt = stmt.where(
            (AuditLog.entity_type.ilike(f"%{target}%"))
            | (AuditLog.entity_id.ilike(f"%{target}%"))
        )
    if outcome:
        stmt = stmt.where(AuditLog.details.ilike(f"%{outcome}%"))
    count_stmt = stmt.with_only_columns(AuditLog.id)
    try:
        with SessionLocal() as session:
            total = len(session.scalars(count_stmt).all())
            ordered = stmt.order_by(
                AuditLog.timestamp.asc() if sort == "asc" else AuditLog.timestamp.desc(),
                AuditLog.id.asc() if sort == "asc" else AuditLog.id.desc(),
            ).offset(offset).limit(limit)
            entries = session.scalars(ordered).all()
            result = []
            for entry in entries:
                details = entry.payload or {}
                if entry.details:
                    redacted = redact_sensitive_text(entry.details, extra_keys=())
                    details = {"details": redacted[0] if isinstance(redacted, tuple) else str(redacted)}
                result.append({
                    "id": entry.id,
                    "entityType": entry.entity_type,
                    "entityId": entry.entity_id,
                    "action": entry.action,
                    "actorSub": entry.actor_sub,
                    "actorUsername": entry.actor_username or entry.user,
                    "details": details,
                    "outcome": "success" if "error" not in str(details).lower() else "error",
                    "createdAt": entry.timestamp.isoformat(),
                })
            session.add(AuditLog(
                action="audit.viewed",
                user=str(actor_claim.get("preferred_username") or sub or "unknown"),
                timestamp=datetime.now(timezone.utc),
                details="Audit log view",
                payload={"filters": {"start": start, "end": end, "actor": actor, "action": action, "outcome": outcome, "target": target}, "rowCount": len(result)},
                actor_sub=sub,
                actor_username=str(actor_claim.get("preferred_username") or sub or ""),
                entity_type="audit",
                entity_id=None,
            ))
            session.commit()
    except OperationalError as exc:
        raise HTTPException(status_code=504, detail="Audit log query timed out") from exc

    if not filters_present and limit <= 100:
        return result
    return {"items": result, "total": total, "limit": limit, "offset": offset}


@router.get("/volume")
def get_volume():
    state = database.get_application_state()
    return state["weeklyVolume"]


@router.get("/csf")
def get_csf():
    state = database.get_application_state()
    return state["csfFunctions"]


@router.get("/network")
def get_network():
    state = database.get_application_state()
    nodes = [
        node for node in state["networkNodes"]
        if node["label"].casefold() not in {"splunk", "iris"}
    ]
    node_ids = {node["id"] for node in nodes}
    links = [
        link for link in state["networkLinks"]
        if all(node_id in node_ids for node_id in link)
    ]
    return {"nodes": nodes, "links": links}


@router.post("/search")
def search(body: SearchRequest):
    started_at = perf_counter()
    try:
        start_time, end_time = resolve_search_window(body)
        bounded_request = body.model_copy(update={
            "start_time": start_time,
            "end_time": end_time,
            "time_range": None,
        })
        result = execute_search(
            bounded_request,
            timeout_seconds=10,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except OperationalError as exc:
        message = str(getattr(exc, "orig", exc)).lower()
        if "statement timeout" in message or "query canceled" in message or "57014" in message:
            raise HTTPException(
                status_code=504,
                detail="Search timed out; narrow the time range or add filters.",
            ) from exc
        raise
    return {
        "query": body.text if body.text is not None else body.query,
        "source": "postgresql",
        "tookMs": round((perf_counter() - started_at) * 1000, 2),
        "start_time": start_time,
        "end_time": end_time,
        **result,
    }


@router.get("/search/fields")
def get_search_fields():
    return {"fields": search_field_metadata(), "mode": "live"}


@router.get("/search/field-values")
def get_search_field_values(
    field: str = Query(min_length=1, max_length=32),
    prefix: str = Query(default="", max_length=128),
    limit: int = Query(default=20, ge=1, le=50),
):
    try:
        return {
            "field": field,
            "values": database.search_field_values(field, prefix, limit),
            "mode": "live",
        }
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except OperationalError as exc:
        message = str(getattr(exc, "orig", exc)).lower()
        if "statement timeout" in message or "query canceled" in message or "57014" in message:
            raise HTTPException(status_code=504, detail="Suggestions query timed out.") from exc
        raise


@router.get("/mitre")
def get_mitre():
    state = database.get_application_state()
    return state["mitre"]


@router.get("/iocs")
def get_iocs():
    state = database.get_application_state()
    return state["iocs"]


@router.get("/assets")
def get_assets():
    state = database.get_application_state()
    return state["assets"]


@router.post("/assets/{asset_id}/isolate", dependencies=[Depends(require_scoped_analyst)])
async def toggle_asset_isolation(asset_id: str):
    raise HTTPException(
        status_code=410,
        detail="Local isolation simulation is disabled; use the confirmed shuffle response action",
    )


@router.get("/playbooks")
def get_playbooks():
    state = database.get_application_state()
    return state["playbooks"]


@router.post("/playbooks/{playbook_id}/toggle", dependencies=[Depends(require_scoped_analyst)])
async def toggle_playbook(playbook_id: str):
    def toggle(state):
        playbook = next((item for item in state["playbooks"] if item["id"] == playbook_id), None)
        if playbook is not None:
            playbook["enabled"] = not playbook["enabled"]
        return playbook

    playbook = await asyncio.to_thread(database.update_application_state, toggle)
    if playbook is None:
        raise HTTPException(status_code=404, detail="not found")
    await broadcast("feed", {
        "tag": "soar",
        "level": "" if playbook["enabled"] else "warn",
        "text": f"Playbook '{playbook['name']}' {'enabled' if playbook['enabled'] else 'disabled'}",
        "ts": _now_iso(),
    })
    return playbook


@router.post("/playbooks/{playbook_id}/run", dependencies=[Depends(require_scoped_analyst)])
async def run_playbook(playbook_id: str):
    def run(state):
        playbook = next((item for item in state["playbooks"] if item["id"] == playbook_id), None)
        if playbook is not None:
            playbook["runs"] += 1
            playbook["lastRun"] = _now_iso()
        return playbook

    playbook = await asyncio.to_thread(database.update_application_state, run)
    if playbook is None:
        raise HTTPException(status_code=404, detail="not found")
    await broadcast("feed", {
        "tag": "soar",
        "level": "",
        "text": f"Playbook '{playbook['name']}' executed ({len(playbook['steps'])} steps)",
        "ts": playbook["lastRun"],
    })
    return playbook


@router.get("/analysts")
def get_analysts():
    state = database.get_application_state()
    return state["analysts"]


@router.get("/entity/{value:path}")
def get_entity(value: str):
    state = database.get_application_state()
    normalized = value.lower()
    ioc = next((item for item in state["iocs"] if item["value"].lower() == normalized), None)
    asset = next(
        (item for item in state["assets"]
         if item["hostname"].lower() == normalized or item["ip"] == normalized),
        None,
    )
    keys = {normalized}
    if asset:
        keys.update({asset["ip"].lower(), asset["hostname"].lower()})
    try:
        ip_scope = (
            "public"
            if ipaddress.ip_address(normalized).is_global
            else "non_public"
        )
    except ValueError:
        ip_scope = None
    related = [
        _frontend_alert(item)
        for item in database.get_alerts()
        if (item.get("source_ip") or "").lower() in keys
        or (item.get("hostname") or "").lower() in keys
    ]
    risk = min(100, max(
        ioc["score"] if ioc else 0,
        asset["risk"] if asset else 0,
        len(related) * 18,
    ))
    return {
        "value": value,
        "ioc": ioc,
        "asset": asset,
        "alerts": related,
        "risk": risk,
        "blocked": normalized in state["blocklist"],
        "ipScope": ip_scope,
    }


@router.post("/block/{value:path}", dependencies=[Depends(require_scoped_analyst)])
async def toggle_block(value: str):
    raise HTTPException(
        status_code=410,
        detail="Local blocklist simulation is disabled; use the confirmed shuffle response action",
    )


@router.get("/geo")
def get_geo():
    state = database.get_application_state()
    return {"target": state["geoTarget"], "origins": state["geo"]}


def _count_by(items, key):
    counts = Counter(value for item in items if (value := key(item)))
    return counts.most_common()


@router.get("/overview")
def get_overview(agent_id: str | None = Query(default=None, max_length=64)):
    alerts = [_frontend_alert(alert) for alert in database.get_alerts(limit=100, agent_id=agent_id)]
    target_counts = Counter(
        (alert.get("hostname") or "Unknown host", alert.get("target_ip"))
        for alert in alerts
        if alert.get("hostname") or alert.get("target_ip")
    )
    return {
        "record_limit": 100,
        "topAttackers": [
            {"ip": ip, "count": count}
            for ip, count in _count_by(alerts, lambda item: item.get("source_ip"))[:5]
        ],
        "topTargets": [
            {"hostname": hostname, "ip": target_ip, "count": count}
            for (hostname, target_ip), count in target_counts.most_common(5)
        ],
        "bySource": [
            {"name": name, "value": count}
            for name, count in _count_by(
                alerts, lambda item: item.get("source") or "Unspecified"
            )
        ],
    }


@router.get("/integrations")
def get_integrations():
    state = database.get_application_state()
    return state["integrations"]


@router.post("/integrations/{integration_id}/test", dependencies=[Depends(require_scoped_analyst)])
def test_integration(integration_id: str):
    def check(state):
        integration = next((item for item in state["integrations"] if item["id"] == integration_id), None)
        if integration is not None and integration["enabled"]:
            integration["latencyMs"] = math.floor(40 + random.random() * 180 + 0.5)
            integration["status"] = "degraded" if integration["latencyMs"] > 300 else "connected"
            integration["lastSync"] = _now_iso()
        return integration

    integration = database.update_application_state(check)
    if integration is None:
        raise HTTPException(status_code=404, detail="not found")
    if not integration["enabled"]:
        raise HTTPException(status_code=409, detail="integration disabled")
    return integration


@router.post("/integrations/{integration_id}/toggle", dependencies=[Depends(require_scoped_analyst)])
def toggle_integration(integration_id: str):
    def toggle(state):
        integration = next((item for item in state["integrations"] if item["id"] == integration_id), None)
        if integration is not None:
            integration["enabled"] = not integration["enabled"]
            integration["status"] = "connected" if integration["enabled"] else "disconnected"
            if integration["enabled"]:
                integration["latencyMs"] = 90
                integration["lastSync"] = _now_iso()
        return integration

    integration = database.update_application_state(toggle)
    if integration is None:
        raise HTTPException(status_code=404, detail="not found")
    return integration


@router.get("/stream")
async def stream(actor: dict[str, Any] = Depends(require_scoped_viewer)):
    async def events():
        queue = asyncio.Queue()
        _stream_clients.add(queue)
        actor_sub = str(actor.get("sub") or "")
        sees_all = database.sees_all_agents()
        try:
            await _alert_feed.join()
            yield f"event: hello\ndata: {{\"msg\":\"connected\"}}\n\n"
            while True:
                try:
                    item = await asyncio.wait_for(queue.get(), timeout=2)
                except asyncio.TimeoutError:
                    yield ": keep-alive\n\n"
                    continue
                if isinstance(item, _AlertChanges):
                    if frames := item.visible_to(actor_sub, sees_all):
                        yield frames
                    continue
                event, data = item
                if not _can_deliver_sse_event(event, data, actor):
                    continue
                # Updates go to every client, so look the alert up in this
                # caller's agent scope before sending it.
                if event == "alert-update":
                    await database.refresh_agent_scope(actor_sub)
                    if await asyncio.to_thread(
                        database.get_alert, str(data.get("id", ""))
                    ) is None:
                        continue
                yield f"event: {event}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n"
        finally:
            _stream_clients.discard(queue)

    return StreamingResponse(
        events(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"},
    )
