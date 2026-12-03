import asyncio
import ipaddress
import math
import random
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from time import perf_counter
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from pydantic import AnyHttpUrl, BaseModel, ConfigDict, Field, field_validator, model_validator

from ...repositories import database
from ...core.oidc import require_admin, require_analyst

router = APIRouter(dependencies=[Depends(require_analyst)])
_stream_clients: set[asyncio.Queue] = set()


class SearchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str = Field(default="", max_length=512)
    start_time: datetime | None = None
    end_time: datetime | None = None
    hostname: str | None = Field(default=None, max_length=128)
    agent_id: str | None = Field(default=None, max_length=64)
    source_type: str | None = Field(default=None, max_length=32)
    event_id: str | None = Field(default=None, max_length=64)
    record_type: Literal["all", "events", "alerts"] = "all"
    attack_types: Literal[
        "recon", "lateral_movement", "privilege_escalation", "exfiltration"
    ] | None = None
    limit: int = Field(default=50, ge=1, le=100)
    offset: int = Field(default=0, ge=0, le=10000)

    @field_validator("start_time", "end_time")
    @classmethod
    def normalize_search_time(cls, value: datetime | None) -> datetime | None:
        if value is not None and value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value

    @model_validator(mode="after")
    def validate_search_window(self):
        if self.start_time and self.end_time:
            if self.start_time >= self.end_time:
                raise ValueError("start_time must be earlier than end_time")
            if self.end_time - self.start_time > timedelta(days=90):
                raise ValueError("search window cannot exceed 90 days")
        return self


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
        "title": alert["description"],
        "attack_type": alert.get("attack_type"),
        "attack_category": alert.get("attack_category"),
        "attack_tool": alert.get("attack_tool"),
        "classification": f"Rule #{alert['rule_id']} · {alert['hostname']}",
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
    return [_frontend_alert(alert) for alert in database.get_alerts()]


@router.patch("/alerts/{alert_id}")
async def update_alert(
    alert_id: str,
    body: UpdateAlertRequest,
    actor: dict[str, Any] = Depends(require_analyst),
):
    alert = database.update_alert_status(alert_id, body.status, actor)
    if alert is None:
        raise HTTPException(status_code=404, detail="not found")
    updated = _frontend_alert(alert)
    await broadcast("alert-update", updated)
    return updated


@router.patch("/alerts/{alert_id}/case")
async def link_alert_case(
    alert_id: str,
    body: LinkAlertRequest,
    actor: dict[str, Any] = Depends(require_analyst),
):
    alert = database.link_alert_to_case(alert_id, body.case_id, actor)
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
    actor: dict[str, Any] = Depends(require_analyst),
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
    actor: dict[str, Any] = Depends(require_analyst),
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
    actor: dict[str, Any] = Depends(require_analyst),
):
    return database.get_case_sla_notifications(actor, limit=limit)


@router.get("/cases/assignees")
def get_case_assignees(
    actor: dict[str, Any] = Depends(require_analyst),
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
    actor: dict[str, Any] = Depends(require_analyst),
):
    try:
        task = database.create_case_task(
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
    actor: dict[str, Any] = Depends(require_analyst),
):
    try:
        task = database.update_case_task(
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
    actor: dict[str, Any] = Depends(require_analyst),
):
    try:
        case = database.create_case_from_incident(incident_id, actor)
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
    actor: dict[str, Any] = Depends(require_analyst),
):
    title = (body.title or "").strip()
    if not title:
        raise HTTPException(status_code=400, detail="title required")
    try:
        case = database.create_case(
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
    actor: dict[str, Any] = Depends(require_analyst),
):
    title = body.title.strip()
    if not title:
        raise HTTPException(status_code=400, detail="title required")
    try:
        case = database.create_case_from_alerts(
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
    actor: dict[str, Any] = Depends(require_analyst),
):
    try:
        case = database.assign_case(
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
    actor: dict[str, Any] = Depends(require_analyst),
):
    if body.status and body.status not in {"open", "investigating", "closed"}:
        raise HTTPException(status_code=400, detail="invalid status")
    try:
        case = database.update_case(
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
        "text": f"Case {case['id']} updated · {case['status']} · {case['owner']}",
        "ts": _now_iso(),
    })
    return case


@router.put("/cases/{case_id}/mitigation-checklist")
def update_case_mitigation_checklist(
    case_id: str,
    body: UpdateCaseMitigationChecklistRequest,
    actor: dict[str, Any] = Depends(require_analyst),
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
    actor: dict[str, Any] = Depends(require_analyst),
):
    try:
        case = database.mark_case_fully_recovered(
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
    actor: dict[str, Any] = Depends(require_analyst),
):
    title = body.title.strip()
    if not title:
        raise HTTPException(status_code=422, detail="evidence title required")
    evidence = database.add_case_evidence(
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
def get_audit_log(limit: int = Query(default=100, ge=1, le=500)):
    return database.get_audit_history(limit=limit)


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
    end_time = body.end_time or datetime.now(timezone.utc)
    start_time = body.start_time or end_time - timedelta(hours=24)
    if start_time >= end_time:
        raise HTTPException(status_code=422, detail="start_time must be earlier than end_time")
    if end_time - start_time > timedelta(days=90):
        raise HTTPException(status_code=422, detail="search window cannot exceed 90 days")

    started_at = perf_counter()
    result = database.search_records(
        query=body.query,
        start_time=start_time,
        end_time=end_time,
        hostname=body.hostname,
        agent_id=body.agent_id,
        source_type=body.source_type,
        event_id=body.event_id,
        record_type=body.record_type,
        attack_types=body.attack_types,
        limit=body.limit,
        offset=body.offset,
    )
    return {
        "query": body.query,
        "source": "postgresql",
        "tookMs": round((perf_counter() - started_at) * 1000, 2),
        "start_time": start_time,
        "end_time": end_time,
        **result,
    }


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


@router.post("/assets/{asset_id}/isolate")
async def toggle_asset_isolation(asset_id: str):
    raise HTTPException(
        status_code=410,
        detail="Local isolation simulation is disabled; use the confirmed shuffle response action",
    )


@router.get("/playbooks")
def get_playbooks():
    state = database.get_application_state()
    return state["playbooks"]


@router.post("/playbooks/{playbook_id}/toggle")
async def toggle_playbook(playbook_id: str):
    def toggle(state):
        playbook = next((item for item in state["playbooks"] if item["id"] == playbook_id), None)
        if playbook is not None:
            playbook["enabled"] = not playbook["enabled"]
        return playbook

    playbook = database.update_application_state(toggle)
    if playbook is None:
        raise HTTPException(status_code=404, detail="not found")
    await broadcast("feed", {
        "tag": "soar",
        "level": "" if playbook["enabled"] else "warn",
        "text": f"Playbook '{playbook['name']}' {'enabled' if playbook['enabled'] else 'disabled'}",
        "ts": _now_iso(),
    })
    return playbook


@router.post("/playbooks/{playbook_id}/run")
async def run_playbook(playbook_id: str):
    def run(state):
        playbook = next((item for item in state["playbooks"] if item["id"] == playbook_id), None)
        if playbook is not None:
            playbook["runs"] += 1
            playbook["lastRun"] = _now_iso()
        return playbook

    playbook = database.update_application_state(run)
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


@router.post("/block/{value:path}")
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


def _random_for(n: int) -> float:
    value = math.sin(n * 9301 + 49297) * 233280
    return value - math.floor(value)


@router.get("/overview")
def get_overview():
    state = database.get_application_state()
    stats = get_stats()
    alerts = [_frontend_alert(alert) for alert in database.get_alerts()]
    geo_by_ip = {item["topIp"]: item for item in state["geo"]}
    top_attackers = []
    for ip, count in _count_by(alerts, lambda item: item.get("attacker"))[:5]:
        location = geo_by_ip.get(ip, {})
        ioc = next((item for item in state["iocs"] if item["value"] == ip), None)
        top_attackers.append({
            "ip": ip,
            "count": count,
            "country": location.get("country", "Internal / Unknown"),
            "type": location.get("type", "Reconnaissance"),
            "reputation": ioc["score"] if ioc else None,
            "blocked": False,
        })
    top_targets = []
    for ip, count in _count_by(
        alerts, lambda item: item.get("target") if item.get("target") != "N/A" else None
    )[:5]:
        asset = next((item for item in state["assets"] if item["ip"] == ip), None)
        top_targets.append({
            "ip": ip,
            "count": count,
            "hostname": asset["hostname"] if asset else ip,
            "risk": asset["risk"] if asset else 40,
        })
    by_source = [{"name": name, "value": count} for name, count in _count_by(alerts, lambda item: item.get("source"))]
    tactics = state["mitre"]

    def technique_count(names):
        return sum(
            technique["count"]
            for tactic in tactics if tactic["tactic"] in names
            for technique in tactic["techniques"]
        )

    kill_chain = [
        {"stage": "Reconnaissance", "count": technique_count({"Reconnaissance", "Discovery"})},
        {"stage": "Initial Access", "count": technique_count({"Initial Access"})},
        {"stage": "Execution", "count": technique_count({"Execution"})},
        {"stage": "Persistence & PrivEsc", "count": technique_count({"Persistence", "Privilege Esc.", "Defense Evasion"})},
        {"stage": "Credential Access", "count": technique_count({"Credential Access"})},
        {"stage": "Lateral Movement", "count": technique_count({"Lateral Movement"})},
        {"stage": "C2 & Exfiltration", "count": technique_count({"Command & Control", "Exfiltration"})},
        {"stage": "Impact", "count": technique_count({"Impact"})},
    ]
    heatmap = []
    for day in range(7):
        row = []
        for hour in range(24):
            base = 4 if 8 <= hour <= 18 else 1.2
            value = base * (0.4 + _random_for(day * 24 + hour) * 1.6)
            if day == 4 and 2 <= hour <= 4:
                value += 9
            row.append(math.floor(value + 0.5))
        heatmap.append(row)
    unacked = sum(
        item["status"] == "new" and item["severity"] in {"critical", "high"}
        for item in alerts
    )
    isolated = sum(item["status"] == "isolated" for item in state["assets"])
    return {
        "posture": {
            "level": "CRITICAL" if stats["threatLevel"] >= 80 else "ELEVATED" if stats["threatLevel"] >= 50 else "GUARDED",
            "score": stats["threatLevel"],
            "unackedCritical": unacked,
            "isolated": isolated,
            "playbookRunsToday": sum(item["id"] != "PB-05" for item in state["playbooks"]) + 9,
        },
        "trends": {
            "casesOpen": {"delta": -8, "good": "down", "spark": [9, 11, 10, 13, 14, 12, 12]},
            "alertsAssigned": {"delta": 14, "good": "down", "spark": [4, 6, 5, 9, 11, 7, 8]},
            "mttd": {"delta": -12, "good": "down", "spark": [19, 18, 17, 17, 16, 15, 14]},
            "mttr": {"delta": -6, "good": "down", "spark": [64, 61, 60, 58, 57, 55, 52]},
        },
        "mini": {
            "blockedToday": 1284 + len(state["blocklist"]),
            "assetsAtRisk": sum(item["risk"] >= 75 for item in state["assets"]),
            "iocMatches": sum(item["verdict"] == "malicious" for item in state["iocs"]),
            "autoResolvedPct": 68,
            "slaBreaches": 2,
            "uniqueAttackers": len(state["geo"]) * 14,
        },
        "topAttackers": top_attackers,
        "topTargets": top_targets,
        "bySource": by_source,
        "killChain": kill_chain,
        "heatmap": heatmap,
    }


@router.get("/integrations")
def get_integrations():
    state = database.get_application_state()
    return state["integrations"]


@router.post("/integrations/{integration_id}/test")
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


@router.post("/integrations/{integration_id}/toggle")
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
async def stream(actor: dict[str, Any] = Depends(require_analyst)):
    async def events():
        import json

        queue = asyncio.Queue()
        _stream_clients.add(queue)
        try:
            initial_alerts = await asyncio.to_thread(
                database.get_alerts, limit=1000, include_synthetic=False
            )
            last_alert_id = max(
                (int(alert["id"]) for alert in initial_alerts if str(alert.get("id", "")).isdecimal()),
                default=0,
            )
            yield f"event: hello\ndata: {{\"msg\":\"connected\"}}\n\n"
            while True:
                try:
                    event, data = await asyncio.wait_for(queue.get(), timeout=2)
                except asyncio.TimeoutError:
                    # Detection workers (including the optional Redis worker) write
                    # directly to PostgreSQL, so poll persisted IDs to publish newly
                    # created alerts to every open SSE client.
                    current_alerts = await asyncio.to_thread(
                        database.get_alerts, limit=1000, include_synthetic=False
                    )
                    fresh_alerts = [alert for alert in current_alerts
                        if str(alert.get("id", "")).isdecimal()
                        and int(alert["id"]) > last_alert_id]
                    for alert in reversed(fresh_alerts):
                        yield "event: alert-created\ndata: " + json.dumps(
                            _frontend_alert(alert), separators=(",", ":"),
                            default=lambda value: value.isoformat() if isinstance(value, datetime) else str(value),
                        ) + "\n\n"
                    if fresh_alerts:
                        last_alert_id = max(int(alert["id"]) for alert in fresh_alerts)
                    yield ": keep-alive\n\n"
                    continue
                if not _can_deliver_sse_event(event, data, actor):
                    continue
                yield f"event: {event}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n"
        finally:
            _stream_clients.discard(queue)

    return StreamingResponse(
        events(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"},
    )
