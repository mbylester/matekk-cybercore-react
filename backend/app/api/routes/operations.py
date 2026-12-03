"""Analyst feedback, evaluation review, and detection operations endpoints."""
import json
import re
from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ...core.oidc import require_admin, require_analyst
from ...repositories import operations_repository
from ...services.operations_dashboard import get_operations_dashboard, get_source_health_snapshot

router = APIRouter(prefix="/detection")
_TECHNIQUE_ID = re.compile(r"^[A-Z]\d{4}(?:\.\d{3})?$")
_MAX_REPORT_BYTES = 1_000_000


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


@router.get("/operations", dependencies=[Depends(require_analyst)])
def operations_dashboard(
    window_days: int = Query(default=30, ge=1, le=90),
):
    try:
        return get_operations_dashboard(window_days=window_days)
    except ValueError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/case-actions")
def list_assigned_case_detection_actions(
    actor: dict[str, Any] = Depends(require_analyst),
):
    return operations_repository.get_assigned_case_detection_actions(actor)


@router.get(
    "/case-action-effectiveness",
    dependencies=[Depends(require_analyst)],
)
def case_detection_action_effectiveness():
    return operations_repository.get_case_detection_action_effectiveness()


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
