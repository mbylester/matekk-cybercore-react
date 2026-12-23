"""Authenticated attacker-detection scans and response-history endpoints."""
import ipaddress
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, field_validator

from ...core.oidc import require_analyst, require_scoped_analyst, require_approver, require_scoped_viewer
from ...services import attacker_detection

router = APIRouter(prefix="/detection-agent", tags=["attacker-detection"])


class MitigationUpdate(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    step_id: str = Field(
        alias="stepId", min_length=1, max_length=64, pattern=r"^[a-z0-9-]+$"
    )
    status: Literal["not_started", "in_progress", "done"]


class ApprovalRequest(BaseModel):
    action: Literal["block_ip"] = "block_ip"
    reason: str = Field(min_length=10, max_length=1000)

    @field_validator("reason")
    @classmethod
    def normalize_reason(cls, value: str) -> str:
        normalized = value.strip()
        if len(normalized) < 10:
            raise ValueError("reason must be at least 10 non-whitespace characters")
        return normalized


class ApprovalReview(BaseModel):
    decision: Literal["approved", "declined"]
    review_note: str = Field(default="", alias="reviewNote", max_length=1000)
    model_config = ConfigDict(populate_by_name=True)


def _validated_source_ip(source_ip: str) -> str:
    try:
        return str(ipaddress.ip_address(source_ip))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="A valid source IP is required") from exc


@router.post("/run", dependencies=[Depends(require_scoped_analyst)])
def run_attacker_detection(include_synthetic: bool = Query(default=False)):
    return attacker_detection.run_attacker_detection(
        include_synthetic=include_synthetic
    )


@router.get("/history", dependencies=[Depends(require_scoped_viewer)])
def get_attacker_history(include_synthetic: bool = Query(default=False)):
    return attacker_detection.get_attacker_history(
        include_synthetic=include_synthetic
    )


@router.patch("/mitigations/{source_ip}", dependencies=[Depends(require_scoped_analyst)])
def update_attacker_mitigation(
    source_ip: str,
    body: MitigationUpdate,
    actor: dict = Depends(require_scoped_analyst),
):
    return attacker_detection.update_mitigation(
        _validated_source_ip(source_ip), body.step_id, body.status, actor
    )


@router.post("/approvals/{source_ip}", dependencies=[Depends(require_scoped_analyst)])
def request_attacker_approval(
    source_ip: str,
    body: ApprovalRequest,
    actor: dict = Depends(require_scoped_analyst),
):
    try:
        return attacker_detection.request_block_approval(
            _validated_source_ip(source_ip), body.reason, actor
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.patch("/approvals/{source_ip}/{approval_id}")
def review_attacker_approval(
    source_ip: str,
    approval_id: str,
    body: ApprovalReview,
    actor: dict = Depends(require_approver),
):
    try:
        return attacker_detection.review_block_approval(
            _validated_source_ip(source_ip),
            approval_id,
            body.decision,
            body.review_note,
            actor,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
