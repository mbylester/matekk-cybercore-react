"""Analyst feedback, evaluation review, and detection operations endpoints."""
import csv
import json
import re
import uuid
from copy import deepcopy
from datetime import date, datetime, timezone
from io import StringIO
from threading import Lock
from time import monotonic
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy.exc import IntegrityError

from ...core.oidc import require_admin, require_analyst
from ...models.database_models import (
    AuditLog,
    RegressionFilterPreset,
    SharedRegressionFilterPreset,
)
from ...repositories import database, operations_repository
from ...services.operations_dashboard import get_operations_dashboard, get_source_health_snapshot

router = APIRouter(prefix="/detection")
_TECHNIQUE_ID = re.compile(r"^[A-Z]\d{4}(?:\.\d{3})?$")
_MAX_REPORT_BYTES = 1_000_000
_MAX_REGRESSION_EXPORT_EVENTS = 10_000
_OPERATIONS_DASHBOARD_CACHE_TTL_SECONDS = 60
_operations_dashboard_cache_lock = Lock()
_operations_dashboard_cache: dict[int, tuple[float, dict[str, Any]]] = {}


class FeedbackRequest(BaseModel):
    verdict: Literal["true_positive", "false_positive"]
    reason: str = Field(min_length=10, max_length=2000)

    @field_validator("reason")
    @classmethod
    def normalize_reason(cls, value: str) -> str:
        normalized = value.strip()
        if len(normalized) < 10:
            raise ValueError("reason must be at least 10 characters")
        return normalized


class ToolAttributionReportRequest(BaseModel):
    reported_tool: str = Field(min_length=2, max_length=100)

    @field_validator("reported_tool")
    @classmethod
    def normalize_reported_tool(cls, value: str) -> str:
        normalized = value.strip()
        if len(normalized) < 2 or any(ord(char) < 32 for char in normalized):
            raise ValueError("reported_tool must contain at least two printable characters")
        return normalized


class FeedbackReviewRequest(BaseModel):
    review_note: str = Field(min_length=10, max_length=2000)

    @field_validator("review_note")
    @classmethod
    def normalize_review_note(cls, value: str) -> str:
        normalized = value.strip()
        if len(normalized) < 10:
            raise ValueError("review_note must be at least 10 characters")
        return normalized


class CaseFeedbackDispositionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    disposition: Literal[
        "create_rule",
        "update_rule",
        "add_coverage",
        "add_regression_tests",
        "improve_telemetry",
        "no_action",
        "duplicate",
    ]
    review_note: str = Field(min_length=10, max_length=2000)
    action_owner_sub: str | None = Field(default=None, max_length=255)
    action_due_at: datetime | None = None

    @field_validator("review_note")
    @classmethod
    def normalize_review_note(cls, value: str) -> str:
        normalized = value.strip()
        if len(normalized) < 10:
            raise ValueError("review_note must be at least 10 characters")
        return normalized

    @field_validator("action_owner_sub")
    @classmethod
    def normalize_action_owner(cls, value: str | None) -> str | None:
        normalized = value.strip() if value else None
        return normalized or None

    @field_validator("action_due_at")
    @classmethod
    def normalize_action_due_at(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    @model_validator(mode="after")
    def validate_action_assignment(self):
        creates_action = self.disposition not in {"no_action", "duplicate"}
        if creates_action and (not self.action_owner_sub or self.action_due_at is None):
            raise ValueError("action dispositions require an analyst owner and due date")
        if not creates_action and (self.action_owner_sub or self.action_due_at is not None):
            raise ValueError("no-action and duplicate dispositions cannot have an active assignment")
        return self


class CaseFeedbackActionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action_status: Literal["open", "in_progress", "blocked", "completed"]
    action_owner_sub: str | None = Field(default=None, max_length=255)
    action_due_at: datetime | None = None
    baseline_run_id: int | None = Field(default=None, ge=1)
    validation_run_id: int | None = Field(default=None, ge=1)
    completion_note: str | None = Field(default=None, max_length=2000)

    @field_validator("action_owner_sub")
    @classmethod
    def normalize_action_owner(cls, value: str | None) -> str | None:
        normalized = value.strip() if value else None
        return normalized or None

    @field_validator("action_due_at")
    @classmethod
    def normalize_action_due_at(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    @field_validator("completion_note")
    @classmethod
    def normalize_completion_note(cls, value: str | None) -> str | None:
        normalized = value.strip() if value else None
        return normalized or None

    @model_validator(mode="after")
    def validate_action_status(self):
        if not self.action_owner_sub or self.action_due_at is None:
            raise ValueError("tracked actions require an analyst owner and due date")
        if self.action_status == "completed":
            if self.validation_run_id is None:
                raise ValueError("completion requires a verified detection evaluation run")
            if not self.completion_note or len(self.completion_note) < 10:
                raise ValueError("completion_note must be at least 10 characters")
        elif self.validation_run_id is not None or self.completion_note:
            raise ValueError("verification evidence can only be supplied when completing an action")
        return self


class CaseFeedbackActionOverrideRequest(CaseFeedbackActionRequest):
    regression_override_reason: str = Field(min_length=10, max_length=2000)

    @field_validator("regression_override_reason")
    @classmethod
    def normalize_override_reason(cls, value: str) -> str:
        normalized = value.strip()
        if len(normalized) < 10:
            raise ValueError("regression_override_reason must be at least 10 characters")
        return normalized


class EvaluationRunRequest(BaseModel):
    run_name: str = Field(min_length=1, max_length=128)
    dataset_name: str = Field(min_length=1, max_length=256)
    dataset_kind: Literal[
        "atomic_lab",
        "public_labeled",
        "benign_baseline",
        "mixed_labeled",
        "synthetic_fixture",
        "other",
    ]
    report: dict[str, Any]
    positive_test_ids: list[str] = Field(min_length=1, max_length=1000)
    negative_test_ids: list[str] = Field(min_length=1, max_length=1000)

    @field_validator("run_name", "dataset_name")
    @classmethod
    def normalize_name(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("value must not be blank")
        return normalized

    @field_validator("positive_test_ids", "negative_test_ids")
    @classmethod
    def validate_test_ids(cls, values: list[str]) -> list[str]:
        normalized = [value.strip() for value in values]
        if any(not value or len(value) > 256 for value in normalized):
            raise ValueError("test identifiers must contain 1 to 256 characters")
        return list(dict.fromkeys(normalized))

    @field_validator("report")
    @classmethod
    def validate_report(cls, value: dict[str, Any]) -> dict[str, Any]:
        try:
            encoded = json.dumps(value, allow_nan=False).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise ValueError("report must contain finite JSON values") from exc
        if len(encoded) > _MAX_REPORT_BYTES:
            raise ValueError("report cannot exceed 1 MB")
        return value


class EvaluationVerificationRequest(BaseModel):
    technique_ids: list[str] = Field(min_length=1, max_length=50)
    minimum_precision: float = Field(default=0.9, ge=0.8, le=1)
    minimum_recall: float = Field(default=0.8, ge=0.8, le=1)
    minimum_samples: int = Field(default=10, ge=10, le=10_000)
    reason: str = Field(min_length=10, max_length=2000)

    @field_validator("technique_ids")
    @classmethod
    def validate_techniques(cls, values: list[str]) -> list[str]:
        normalized = list(dict.fromkeys(value.strip() for value in values))
        if any(not _TECHNIQUE_ID.fullmatch(value) for value in normalized):
            raise ValueError("technique IDs must use ATT&CK format, e.g. T1059.001")
        return normalized

    @field_validator("reason")
    @classmethod
    def normalize_reason(cls, value: str) -> str:
        normalized = value.strip()
        if len(normalized) < 10:
            raise ValueError("reason must be at least 10 characters")
        return normalized


class RegressionFilterPresetFilters(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    start_date: str = Field(default="", max_length=10, alias="startDate")
    end_date: str = Field(default="", max_length=10, alias="endDate")
    target: str = Field(default="", max_length=128)
    outcome: Literal["", "blocked", "remediated", "overridden"] = ""

    @field_validator("start_date", "end_date")
    @classmethod
    def validate_filter_date(cls, value: str) -> str:
        if not value:
            return value
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            raise ValueError("dates must use YYYY-MM-DD format")
        try:
            date.fromisoformat(value)
        except ValueError as exc:
            raise ValueError("date is invalid") from exc
        return value

    @field_validator("target")
    @classmethod
    def normalize_filter_target(cls, value: str) -> str:
        return value.strip()

    @model_validator(mode="after")
    def validate_date_range(self):
        if self.start_date and self.end_date and self.start_date > self.end_date:
            raise ValueError("startDate must be on or before endDate")
        return self


class RegressionFilterPresetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=50)
    filters: RegressionFilterPresetFilters
    scope: Literal["personal", "team"] = "personal"
    team: str | None = Field(default=None, max_length=255)

    @field_validator("name")
    @classmethod
    def normalize_preset_name(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("name must not be blank")
        return normalized

    @field_validator("team")
    @classmethod
    def normalize_preset_team(cls, value: str | None) -> str | None:
        normalized = value.strip() if value else None
        return normalized or None

    @model_validator(mode="after")
    def validate_preset_scope(self):
        if self.scope == "team" and not self.team:
            raise ValueError("team is required for a team-shared preset")
        if self.scope == "personal" and self.team:
            raise ValueError("team can only be set for a team-shared preset")
        return self


class RegressionFilterPresetUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=50)
    filters: RegressionFilterPresetFilters

    @field_validator("name")
    @classmethod
    def normalize_preset_name(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("name must not be blank")
        return normalized


@router.get("/operations", dependencies=[Depends(require_analyst)])
def operations_dashboard(
    window_days: int = Query(default=30, ge=1, le=90),
):
    try:
        cache_entry = _operations_dashboard_cache.get(window_days)
        now = monotonic()
        if cache_entry is not None:
            if (
                now - cache_entry[0] < _OPERATIONS_DASHBOARD_CACHE_TTL_SECONDS
                or _operations_dashboard_cache_lock.locked()
            ):
                return deepcopy(cache_entry[1])

        if not _operations_dashboard_cache_lock.acquire(blocking=False):
            if cache_entry is not None:
                return deepcopy(cache_entry[1])
            raise HTTPException(
                status_code=503,
                detail="Operations metrics are refreshing; retry shortly.",
                headers={"Retry-After": "5"},
            )
        try:
            now = monotonic()
            cached = _operations_dashboard_cache.get(window_days)
            if (
                cached is not None
                and now - cached[0] < _OPERATIONS_DASHBOARD_CACHE_TTL_SECONDS
            ):
                return deepcopy(cached[1])

            result = get_operations_dashboard(window_days=window_days)
            _operations_dashboard_cache[window_days] = (
                monotonic(),
                deepcopy(result),
            )
            return result
        finally:
            _operations_dashboard_cache_lock.release()
    except ValueError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/case-actions")
def list_assigned_case_detection_actions(
    actor: dict[str, Any] = Depends(require_analyst),
):
    return operations_repository.get_assigned_case_detection_actions(actor)


def _normalize_effectiveness_filters(
    start_at: datetime | None,
    end_at: datetime | None,
    target: str | None,
) -> tuple[datetime | None, datetime | None, str | None]:
    for name, value in (("start_at", start_at), ("end_at", end_at)):
        if value is not None and (value.tzinfo is None or value.utcoffset() is None):
            raise HTTPException(
                status_code=422,
                detail=f"{name} must include a timezone",
            )
    if start_at is not None:
        start_at = start_at.astimezone(timezone.utc)
    if end_at is not None:
        end_at = end_at.astimezone(timezone.utc)
    if start_at is not None and end_at is not None and start_at > end_at:
        raise HTTPException(status_code=422, detail="start_at must be before end_at")
    normalized_target = target.strip() if target else None
    return start_at, end_at, normalized_target or None


def _csv_safe_cell(value: Any) -> str:
    if value is None:
        return ""
    text = str(value)
    if isinstance(value, str) and text.lstrip(" \t\r\n")[:1] in {"=", "+", "-", "@"}:
        return f"'{text}"
    return text


def _serialize_regression_filter_preset(
    preset: RegressionFilterPreset | SharedRegressionFilterPreset,
    *,
    scope: str = "personal",
    team: str | None = None,
    can_manage: bool = True,
) -> dict[str, Any]:
    payload = {
        "id": preset.id,
        "name": preset.name,
        "filters": preset.filters,
        "scope": scope,
        "team": team,
        "canManage": can_manage,
    }
    if isinstance(preset, SharedRegressionFilterPreset):
        payload.update({
            "createdBySub": preset.created_by_sub,
            "updatedBySub": preset.updated_by_sub,
        })
    return payload


def _actor_team_groups(actor: dict[str, Any]) -> list[str]:
    groups = actor.get("groups")
    if not isinstance(groups, list):
        return []
    return sorted(
        {
            group.strip()
            for group in groups
            if isinstance(group, str) and group.strip() and len(group) <= 255
        },
        key=str.casefold,
    )


def _actor_can_manage_shared_presets(actor: dict[str, Any]) -> bool:
    try:
        require_admin(actor)
    except HTTPException as exc:
        if exc.status_code == 403:
            return False
        raise
    return True


@router.get("/case-action-effectiveness/presets")
def list_regression_filter_presets(
    actor: dict[str, Any] = Depends(require_analyst),
):
    team_groups = _actor_team_groups(actor)
    can_manage_shared = _actor_can_manage_shared_presets(actor)
    with database.SessionLocal() as session:
        personal_presets = (
            session.query(RegressionFilterPreset)
            .filter(RegressionFilterPreset.owner_sub == actor["sub"])
            .order_by(RegressionFilterPreset.created_at, RegressionFilterPreset.id)
            .all()
        )
        shared_presets = (
            session.query(SharedRegressionFilterPreset)
            .filter(SharedRegressionFilterPreset.team.in_(team_groups))
            .order_by(
                SharedRegressionFilterPreset.team,
                SharedRegressionFilterPreset.created_at,
                SharedRegressionFilterPreset.id,
            )
            .all()
            if team_groups
            else []
        )
        return {
            "presets": [
                *(
                    _serialize_regression_filter_preset(preset)
                    for preset in personal_presets
                ),
                *(
                    _serialize_regression_filter_preset(
                        preset,
                        scope="team",
                        team=preset.team,
                        can_manage=can_manage_shared,
                    )
                    for preset in shared_presets
                ),
            ],
            "teamGroups": team_groups,
            "canManageShared": can_manage_shared,
        }


@router.post("/case-action-effectiveness/presets", status_code=201)
def create_regression_filter_preset(
    body: RegressionFilterPresetRequest,
    actor: dict[str, Any] = Depends(require_analyst),
):
    name_key = body.name.casefold()
    if body.scope == "team":
        require_admin(actor)
        if body.team not in _actor_team_groups(actor):
            raise HTTPException(
                status_code=403,
                detail="You must belong to the selected Keycloak group.",
            )
    with database.SessionLocal() as session:
        if body.scope == "team":
            preset_model = SharedRegressionFilterPreset
            owner_filter = SharedRegressionFilterPreset.team == body.team
            existing_filter = (
                SharedRegressionFilterPreset.team == body.team,
                SharedRegressionFilterPreset.name_key == name_key,
            )
            preset_count = (
                session.query(SharedRegressionFilterPreset)
                .filter(owner_filter)
                .count()
            )
            preset = SharedRegressionFilterPreset(
                id=str(uuid.uuid4()),
                team=body.team,
                name=body.name,
                name_key=name_key,
                filters=body.filters.model_dump(by_alias=True),
                created_by_sub=actor["sub"],
            )
        else:
            preset_model = RegressionFilterPreset
            owner_filter = RegressionFilterPreset.owner_sub == actor["sub"]
            existing_filter = (
                RegressionFilterPreset.owner_sub == actor["sub"],
                RegressionFilterPreset.name_key == name_key,
            )
            preset_count = (
                session.query(RegressionFilterPreset)
                .filter(owner_filter)
                .count()
            )
            preset = RegressionFilterPreset(
                id=str(uuid.uuid4()),
                owner_sub=actor["sub"],
                name=body.name,
                name_key=name_key,
                filters=body.filters.model_dump(by_alias=True),
            )

        existing = (
            session.query(preset_model.id)
            .filter(*existing_filter)
            .first()
        )
        if existing:
            raise HTTPException(
                status_code=409,
                detail="A saved filter with that name already exists in this scope.",
            )
        if preset_count >= 20:
            raise HTTPException(
                status_code=409,
                detail="You can save up to 20 filter presets in this scope.",
            )

        session.add(preset)
        try:
            session.commit()
        except IntegrityError as exc:
            session.rollback()
            raise HTTPException(
                status_code=409,
                detail="A saved filter with that name already exists.",
            ) from exc
        session.refresh(preset)
        if body.scope == "team":
            session.add(AuditLog(
                action="team_regression_filter_preset_created",
                user=actor.get("preferred_username") or actor.get("sub", "unknown"),
                entity_type="shared_regression_filter_preset",
                entity_id=preset.id,
                actor_sub=actor["sub"],
                actor_username=actor.get("preferred_username") or actor["sub"],
                payload={"team": preset.team, "name": preset.name},
            ))
            session.commit()
        return _serialize_regression_filter_preset(
            preset,
            scope=body.scope,
            team=body.team,
        )


@router.put("/case-action-effectiveness/presets/{preset_id}")
def update_team_regression_filter_preset(
    preset_id: str,
    body: RegressionFilterPresetUpdateRequest,
    actor: dict[str, Any] = Depends(require_analyst),
):
    team_groups = _actor_team_groups(actor)
    require_admin(actor)
    name_key = body.name.casefold()
    with database.SessionLocal() as session:
        preset = (
            session.query(SharedRegressionFilterPreset)
            .filter(
                SharedRegressionFilterPreset.id == preset_id,
                SharedRegressionFilterPreset.team.in_(team_groups),
            )
            .one_or_none()
            if team_groups
            else None
        )
        if preset is None:
            raise HTTPException(status_code=404, detail="Shared saved filter was not found.")
        duplicate = (
            session.query(SharedRegressionFilterPreset.id)
            .filter(
                SharedRegressionFilterPreset.team == preset.team,
                SharedRegressionFilterPreset.name_key == name_key,
                SharedRegressionFilterPreset.id != preset_id,
            )
            .first()
        )
        if duplicate:
            raise HTTPException(
                status_code=409,
                detail="A saved filter with that name already exists in this scope.",
            )

        preset.name = body.name
        preset.name_key = name_key
        preset.filters = body.filters.model_dump(by_alias=True)
        preset.updated_by_sub = actor["sub"]
        session.add(AuditLog(
            action="team_regression_filter_preset_updated",
            user=actor.get("preferred_username") or actor["sub"],
            entity_type="shared_regression_filter_preset",
            entity_id=preset.id,
            actor_sub=actor["sub"],
            actor_username=actor.get("preferred_username") or actor["sub"],
            payload={
                "team": preset.team,
                "name": preset.name,
                "filters": preset.filters,
            },
        ))
        session.commit()
        session.refresh(preset)
        return _serialize_regression_filter_preset(
            preset,
            scope="team",
            team=preset.team,
        )


@router.delete("/case-action-effectiveness/presets/{preset_id}")
def delete_regression_filter_preset(
    preset_id: str,
    actor: dict[str, Any] = Depends(require_analyst),
):
    team_groups = _actor_team_groups(actor)
    with database.SessionLocal() as session:
        personal_preset = (
            session.query(RegressionFilterPreset)
            .filter(
                RegressionFilterPreset.id == preset_id,
                RegressionFilterPreset.owner_sub == actor["sub"],
            )
            .one_or_none()
        )
        if personal_preset is not None:
            session.add(AuditLog(
                action="personal_regression_filter_preset_deleted",
                user=actor.get("preferred_username") or actor["sub"],
                entity_type="regression_filter_preset",
                entity_id=personal_preset.id,
                actor_sub=actor["sub"],
                actor_username=actor.get("preferred_username") or actor["sub"],
                payload={"name": personal_preset.name},
            ))
            session.delete(personal_preset)
            session.commit()
            return {"deleted": True}

        shared_preset = (
            session.query(SharedRegressionFilterPreset)
            .filter(
                SharedRegressionFilterPreset.id == preset_id,
                SharedRegressionFilterPreset.team.in_(team_groups),
            )
            .one_or_none()
            if team_groups
            else None
        )
        if shared_preset is None:
            raise HTTPException(status_code=404, detail="Saved filter was not found.")
        require_admin(actor)
        session.add(AuditLog(
            action="team_regression_filter_preset_deleted",
            user=actor.get("preferred_username") or actor["sub"],
            entity_type="shared_regression_filter_preset",
            entity_id=shared_preset.id,
            actor_sub=actor["sub"],
            actor_username=actor.get("preferred_username") or actor["sub"],
            payload={"team": shared_preset.team, "name": shared_preset.name},
        ))
        session.delete(shared_preset)
        session.commit()
    return {"deleted": True}


@router.get(
    "/case-action-effectiveness",
    dependencies=[Depends(require_analyst)],
)
def case_detection_action_effectiveness(
    start_at: datetime | None = Query(default=None),
    end_at: datetime | None = Query(default=None),
    target: str | None = Query(default=None, max_length=128),
    outcome: Literal["blocked", "remediated", "overridden"] | None = Query(default=None),
    offset: int = Query(default=0, ge=0, le=100000),
    limit: int = Query(default=50, ge=1, le=50),
):
    start_at, end_at, target = _normalize_effectiveness_filters(
        start_at,
        end_at,
        target,
    )
    return operations_repository.get_case_detection_action_effectiveness(
        start_at=start_at,
        end_at=end_at,
        target=target,
        outcome=outcome,
        offset=offset,
        limit=limit,
    )


@router.get(
    "/case-action-effectiveness/export",
    dependencies=[Depends(require_analyst)],
)
def export_case_detection_action_effectiveness(
    start_at: datetime | None = Query(default=None),
    end_at: datetime | None = Query(default=None),
    target: str | None = Query(default=None, max_length=128),
    outcome: Literal["blocked", "remediated", "overridden"] | None = Query(default=None),
):
    start_at, end_at, target = _normalize_effectiveness_filters(
        start_at,
        end_at,
        target,
    )
    data = operations_repository.get_case_detection_action_effectiveness(
        start_at=start_at,
        end_at=end_at,
        target=target,
        outcome=outcome,
        offset=0,
        limit=_MAX_REGRESSION_EXPORT_EVENTS + 1,
    )["regression_remediation"]
    if data["total_events"] > _MAX_REGRESSION_EXPORT_EVENTS:
        raise HTTPException(
            status_code=413,
            detail=(
                "The filtered history exceeds the 10,000-event export limit; "
                "narrow the date range or target filter."
            ),
        )

    output = StringIO(newline="")
    writer = csv.writer(output, lineterminator="\r\n")
    columns = (
        "audit_id",
        "feedback_id",
        "case_identifier",
        "case_title",
        "blocked_at",
        "outcome",
        "action_status_at_block",
        "current_action_status",
        "owner_username",
        "due_at",
        "baseline_run_id",
        "failed_run_id",
        "resolution_at",
        "resolution_actor",
        "resolution_run_id",
        "resolution_seconds",
        "override_reason",
        "regressions",
    )
    writer.writerow(columns)
    for event in data["recent_events"]:
        row = dict(event)
        row["resolution_run_id"] = (
            event["resolution_run"]["id"]
            if event["resolution_run"]
            else None
        )
        row["regressions"] = json.dumps(
            event["regressions"],
            ensure_ascii=False,
            separators=(",", ":"),
        )
        writer.writerow(_csv_safe_cell(row.get(column)) for column in columns)

    filename = f"regression-history-{datetime.now(timezone.utc):%Y-%m-%d}.csv"
    return Response(
        content=f"\ufeff{output.getvalue()}",
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "private, no-store, max-age=0",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/source-health", dependencies=[Depends(require_analyst)])
def source_health_snapshot():
    try:
        return get_source_health_snapshot()
    except ValueError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/feedback", dependencies=[Depends(require_analyst)])
def list_detection_feedback(
    limit: int = Query(default=100, ge=1, le=200),
):
    return operations_repository.get_feedback_snapshot(limit=limit)


@router.get("/alerts/{alert_id}/feedback", dependencies=[Depends(require_analyst)])
def get_alert_detection_feedback(alert_id: int):
    return operations_repository.get_feedback_for_alert(alert_id)


@router.post("/alerts/{alert_id}/feedback", status_code=201)
def submit_detection_feedback(
    alert_id: int,
    body: FeedbackRequest,
    actor: dict[str, Any] = Depends(require_analyst),
):
    try:
        record = operations_repository.submit_feedback(
            alert_id,
            body.verdict,
            body.reason,
            actor,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if record is None:
        raise HTTPException(status_code=404, detail="alert not found")
    return record


@router.post("/alerts/{alert_id}/tool-attribution", status_code=201)
def report_alert_tool_attribution(
    alert_id: int,
    body: ToolAttributionReportRequest,
    actor: dict[str, Any] = Depends(require_analyst),
):
    try:
        report = operations_repository.report_tool_attribution(
            alert_id,
            body.reported_tool,
            actor,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if report is None:
        raise HTTPException(status_code=404, detail="alert not found")
    return report


@router.put("/feedback/{feedback_id}/review")
def review_detection_feedback(
    feedback_id: int,
    body: FeedbackReviewRequest,
    actor: dict[str, Any] = Depends(require_analyst),
):
    record = operations_repository.review_feedback(
        feedback_id,
        body.review_note,
        actor,
    )
    if record is None:
        raise HTTPException(status_code=404, detail="feedback not found")
    return record


@router.put("/case-feedback/{feedback_id}/review")
def review_case_detection_feedback(
    feedback_id: int,
    body: CaseFeedbackDispositionRequest,
    actor: dict[str, Any] = Depends(require_analyst),
):
    try:
        record = operations_repository.review_case_detection_feedback(
            feedback_id,
            disposition=body.disposition,
            review_note=body.review_note,
            action_owner_sub=body.action_owner_sub,
            action_due_at=body.action_due_at,
            actor=actor,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if record is None:
        raise HTTPException(status_code=404, detail="case feedback not found")
    return record


@router.put("/case-feedback/{feedback_id}/action")
def update_case_detection_action(
    feedback_id: int,
    body: CaseFeedbackActionRequest,
    actor: dict[str, Any] = Depends(require_analyst),
):
    try:
        record = operations_repository.update_case_detection_action(
            feedback_id,
            action_status=body.action_status,
            action_owner_sub=body.action_owner_sub,
            action_due_at=body.action_due_at,
            baseline_run_id=body.baseline_run_id,
            baseline_run_id_provided="baseline_run_id" in body.model_fields_set,
            validation_run_id=body.validation_run_id,
            completion_note=body.completion_note,
            actor=actor,
        )
    except operations_repository.DetectionActionRegressionBlocked as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if record is None:
        raise HTTPException(status_code=404, detail="case improvement action not found")
    return record


@router.put("/case-feedback/{feedback_id}/action/override")
def override_case_detection_action_regression(
    feedback_id: int,
    body: CaseFeedbackActionOverrideRequest,
    actor: dict[str, Any] = Depends(require_admin),
):
    try:
        record = operations_repository.update_case_detection_action(
            feedback_id,
            action_status=body.action_status,
            action_owner_sub=body.action_owner_sub,
            action_due_at=body.action_due_at,
            baseline_run_id=body.baseline_run_id,
            baseline_run_id_provided="baseline_run_id" in body.model_fields_set,
            validation_run_id=body.validation_run_id,
            completion_note=body.completion_note,
            actor=actor,
            regression_override_reason=body.regression_override_reason,
        )
    except operations_repository.DetectionActionRegressionBlocked as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if record is None:
        raise HTTPException(status_code=404, detail="case improvement action not found")
    return record


@router.post("/evaluations", status_code=201)
def submit_detection_evaluation(
    body: EvaluationRunRequest,
    actor: dict[str, Any] = Depends(require_analyst),
):
    return operations_repository.create_evaluation_run(
        run_name=body.run_name,
        dataset_name=body.dataset_name,
        dataset_kind=body.dataset_kind,
        report=body.report,
        positive_test_ids=body.positive_test_ids,
        negative_test_ids=body.negative_test_ids,
        actor=actor,
    )


@router.get("/evaluations", dependencies=[Depends(require_analyst)])
def list_detection_evaluations(
    limit: int = Query(default=20, ge=1, le=100),
):
    return operations_repository.list_evaluation_runs(limit=limit)


@router.get("/evaluations/{run_id}", dependencies=[Depends(require_analyst)])
def get_detection_evaluation(run_id: int):
    record = operations_repository.get_evaluation_run(run_id)
    if record is None:
        raise HTTPException(status_code=404, detail="evaluation run not found")
    return record


@router.post("/evaluations/{run_id}/verify")
def verify_detection_evaluation(
    run_id: int,
    body: EvaluationVerificationRequest,
    actor: dict[str, Any] = Depends(require_admin),
):
    try:
        record = operations_repository.verify_evaluation_run(
            run_id,
            body.technique_ids,
            minimum_precision=body.minimum_precision,
            minimum_recall=body.minimum_recall,
            minimum_samples=body.minimum_samples,
            reason=body.reason,
            actor=actor,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if record is None:
        raise HTTPException(status_code=404, detail="evaluation run not found")
    return record
