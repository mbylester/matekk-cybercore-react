"""Analyst feedback, evaluation review, and detection operations endpoints."""
import json
import re
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field, field_validator

from ...core.oidc import require_admin, require_analyst
from ...repositories import operations_repository
from ...services.mitre_coverage import compute_coverage
from ...services.operations_dashboard import get_operations_dashboard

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


class ManualCoverageOverrideRequest(BaseModel):
    alert_id: int = Field(gt=0)
    reason: str = Field(min_length=10, max_length=2000)
    confirm_true_positive: bool = False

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


def _manual_coverage_technique(technique_id: str) -> dict[str, Any]:
    if not _TECHNIQUE_ID.fullmatch(technique_id):
        raise HTTPException(status_code=422, detail="invalid ATT&CK technique ID")
    coverage = compute_coverage()
    technique = next(
        (item for item in coverage["techniques"] if item["id"] == technique_id),
        None,
    )
    if technique is None:
        raise HTTPException(status_code=404, detail="technique not found")
    if technique["out_of_scope_reason"]:
        raise HTTPException(
            status_code=422,
            detail="out-of-scope techniques cannot receive a manual coverage override",
        )
    if not technique["has_rule"]:
        raise HTTPException(
            status_code=422,
            detail="a mapped detection rule is required before this technique can be covered",
        )
    return technique


@router.get("/coverage/{technique_id}/eligible-alerts")
def list_eligible_coverage_alerts(
    technique_id: str,
    _actor: dict[str, Any] = Depends(require_admin),
):
    technique = _manual_coverage_technique(technique_id)
    return operations_repository.get_coverage_alert_candidates(technique["rule_ids"])


@router.post("/coverage/{technique_id}/manual-override")
def mark_technique_manually_covered(
    technique_id: str,
    body: ManualCoverageOverrideRequest,
    actor: dict[str, Any] = Depends(require_admin),
):
    technique = _manual_coverage_technique(technique_id)
    try:
        record = operations_repository.set_manual_coverage_override(
            technique_id=technique_id,
            alert_id=body.alert_id,
            reason=body.reason,
            mapped_rule_ids=technique["rule_ids"],
            actor=actor,
            confirm_true_positive=body.confirm_true_positive,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if record is None:
        raise HTTPException(status_code=404, detail="alert not found")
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
