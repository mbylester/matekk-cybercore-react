import asyncio
import hashlib
import json
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field, ConfigDict

from ...core.oidc import require_admin, require_analyst, require_scoped_analyst, require_approver, require_viewer, require_scoped_viewer
from ...repositories import database
from ...services import soar
from ...services import connectors
from ...services import safety

router = APIRouter()


class WorkflowCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    description: str | None = None
    definition: dict
    mode: Literal["native", "shuffle_webhook", "shuffle_api"] = "native"
    shuffle_workflow_id: str | None = Field(default=None, max_length=128)
    dry_run_default: bool = True
    enabled: bool = True


class ConnectorConfigWrite(BaseModel):
    connector_type: str = Field(min_length=1, max_length=32)
    config: dict = Field(default_factory=dict)
    credentials: dict[str, str] | None = None
    enabled: bool = False


class ApprovalDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    approve: bool
    comment: str | None = Field(default=None, max_length=1000)


class SafetyControlUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    automation_paused: bool | None = None
    global_dry_run: bool | None = None
    pause_reason: str | None = Field(default=None, max_length=1000)


class ProtectedAssetWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: str
    value: str = Field(min_length=1, max_length=255)
    label: str = Field(min_length=1, max_length=128)
    reason: str | None = Field(default=None, max_length=1000)


@router.get("/soar/workflows", dependencies=[Depends(require_scoped_viewer)])
def list_workflows():
    return database.list_soar_workflows()


@router.post("/soar/workflows", dependencies=[Depends(require_scoped_analyst)], status_code=201)
def create_workflow(body: WorkflowCreate):
    definition = soar.validate_workflow(body.definition, body.mode)
    if body.mode == "shuffle_api" and not body.shuffle_workflow_id:
        raise HTTPException(status_code=422, detail="shuffle_workflow_id is required for shuffle_api mode")
    if body.mode != "shuffle_api" and body.shuffle_workflow_id:
        raise HTTPException(status_code=422, detail="shuffle_workflow_id is only used by shuffle_api mode")
    return database.create_soar_workflow(body.name, body.description, definition, body.enabled,
                                         mode=body.mode, dry_run_default=body.dry_run_default,
                                         shuffle_workflow_id=body.shuffle_workflow_id)


@router.get("/soar/workflows/{workflow_id}", dependencies=[Depends(require_scoped_viewer)])
def get_workflow(workflow_id: int):
    workflow = database.get_soar_workflow(workflow_id)
    if workflow is None:
        raise HTTPException(status_code=404, detail="workflow not found")
    return workflow


@router.delete("/soar/workflows/{workflow_id}", dependencies=[Depends(require_scoped_analyst)])
def delete_workflow(workflow_id: int):
    if not database.delete_soar_workflow(workflow_id):
        raise HTTPException(status_code=404, detail="workflow not found")
    return {"deleted": True}


@router.put("/soar/workflows/{workflow_id}", dependencies=[Depends(require_scoped_analyst)])
def update_workflow(workflow_id: int, body: WorkflowCreate):
    existing = database.get_soar_workflow(workflow_id)
    if existing is None:
        raise HTTPException(status_code=404, detail="workflow not found")
    definition = soar.validate_workflow(body.definition, body.mode)
    if body.mode == "shuffle_api" and not body.shuffle_workflow_id:
        raise HTTPException(status_code=422, detail="shuffle_workflow_id is required for shuffle_api mode")
    if body.mode != "shuffle_api" and body.shuffle_workflow_id:
        raise HTTPException(status_code=422, detail="shuffle_workflow_id is only used by shuffle_api mode")
    try:
        updated = database.update_soar_workflow(workflow_id, body.name, body.description, definition,
            body.enabled, body.mode, body.dry_run_default, body.shuffle_workflow_id)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return updated


@router.get("/soar/executions", dependencies=[Depends(require_scoped_viewer)])
def list_executions(limit: int = 50):
    return database.list_soar_executions(limit=limit)


@router.get("/soar/executions/{execution_id}", dependencies=[Depends(require_scoped_viewer)])
def get_execution(execution_id: int):
    execution = database.get_soar_execution(execution_id)
    if execution is None:
        raise HTTPException(status_code=404, detail="execution not found")
    return execution


@router.get("/soar/connectors/catalog", dependencies=[Depends(require_scoped_viewer)])
def connector_catalog():
    return connectors.catalog()


@router.get("/soar/connectors", dependencies=[Depends(require_scoped_viewer)])
def list_connectors():
    return connectors.list_configs()


@router.put("/soar/connectors/{name}")
def save_connector(name: str, body: ConnectorConfigWrite,
                   actor: dict = Depends(require_admin)):
    return connectors.save_config(name, body.connector_type, body.config, body.enabled,
                                  body.credentials, actor)


@router.post("/soar/connectors/{name}/test")
async def test_connector(name: str, _actor: dict = Depends(require_admin)):
    return await connectors.test_config(name)


@router.get("/soar/approvals", dependencies=[Depends(require_approver)])
def list_approvals(limit: int = 100):
    return safety.list_pending_approvals(limit)


@router.post("/soar/approvals/{request_id}/decision", dependencies=[Depends(require_approver)])
def decide_approval(request_id: str, body: ApprovalDecision,
                    actor: dict = Depends(require_approver)):
    return safety.decide_approval(request_id, actor, body.approve, body.comment)


@router.get("/soar/response-actions", dependencies=[Depends(require_viewer)])
def list_response_actions(target: str | None = None, limit: int = 100):
    return safety.list_response_actions(target, limit)


@router.get("/soar/safety/controls", dependencies=[Depends(require_viewer)])
def get_safety_controls():
    return safety.get_controls()


@router.patch("/soar/safety/controls")
def update_safety_controls(body: SafetyControlUpdate, actor: dict = Depends(require_admin)):
    if body.automation_paused is None and body.global_dry_run is None:
        raise HTTPException(status_code=422, detail="Provide at least one safety control to update")
    pause_reason = body.pause_reason.strip() if body.pause_reason else None
    if body.automation_paused and pause_reason is not None and len(pause_reason) < 10:
        raise HTTPException(status_code=422, detail="Pause reason must contain at least 10 characters")
    return safety.set_controls(actor, automation_paused=body.automation_paused,
        global_dry_run=body.global_dry_run, pause_reason=pause_reason)


@router.get("/soar/safety/protected-assets", dependencies=[Depends(require_viewer)])
def list_protected_assets():
    return safety.list_protected_assets()


@router.post("/soar/safety/protected-assets", dependencies=[Depends(require_admin)], status_code=201)
def add_protected_asset(body: ProtectedAssetWrite, actor: dict = Depends(require_admin)):
    return safety.add_protected_asset(actor, body.kind, body.value, body.label, body.reason)


@router.delete("/soar/safety/protected-assets/{asset_id}", dependencies=[Depends(require_admin)])
def deactivate_protected_asset(asset_id: int, actor: dict = Depends(require_admin)):
    if not safety.deactivate_protected_asset(asset_id, actor):
        raise HTTPException(status_code=404, detail="protected asset not found")
    return {"deactivated": True}


@router.post("/soar/callbacks/response-actions")
async def response_action_callback(
    request: Request,
    signature: str | None = Header(default=None, alias="X-SOAR-Signature"),
    delivery_id: str | None = Header(default=None, alias="X-SOAR-Delivery-ID"),
    timestamp: str | None = Header(default=None, alias="X-SOAR-Timestamp"),
):
    raw = await request.body()
    if len(raw) > 65536:
        raise HTTPException(status_code=413, detail="Callback payload is too large")
    safety.verify_callback_signature(raw, signature, timestamp, delivery_id)
    try:
        body = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise HTTPException(status_code=400, detail="Callback body must be valid JSON") from exc
    if not isinstance(body, dict) or not isinstance(body.get("request_id"), str) or not isinstance(body.get("status"), str):
        raise HTTPException(status_code=422, detail="Callback requires request_id and status")
    return await asyncio.to_thread(safety.apply_response_callback, "connector", delivery_id or "", body["request_id"],
                                          body["status"], body)


@router.post("/soar/callbacks/shuffle")
async def shuffle_execution_callback(
    request: Request,
    signature: str | None = Header(default=None, alias="X-SOAR-Signature"),
    delivery_id: str | None = Header(default=None, alias="X-SOAR-Delivery-ID"),
    timestamp: str | None = Header(default=None, alias="X-SOAR-Timestamp"),
):
    raw = await request.body()
    if len(raw) > 65536:
        raise HTTPException(status_code=413, detail="Callback payload is too large")
    safety.verify_callback_signature(raw, signature, timestamp, delivery_id)
    try:
        body = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise HTTPException(status_code=400, detail="Callback body must be valid JSON") from exc
    if not isinstance(body, dict) or not isinstance(body.get("request_id"), str) or not isinstance(body.get("status"), str):
        raise HTTPException(status_code=422, detail="Callback requires request_id and status")
    return await asyncio.to_thread(safety.apply_shuffle_execution_callback, "shuffle", delivery_id or "",
        body["request_id"], body["status"], body)


@router.post("/soar/webhooks/{workflow_id}", status_code=202)
async def trigger_workflow_webhook(
    workflow_id: int,
    request: Request,
    signature: str | None = Header(default=None, alias="X-SOAR-Signature"),
    delivery_id: str | None = Header(default=None, alias="X-SOAR-Delivery-ID"),
    timestamp: str | None = Header(default=None, alias="X-SOAR-Timestamp"),
):
    raw = await request.body()
    if len(raw) > 65536:
        raise HTTPException(status_code=413, detail="Webhook payload is too large")
    safety.verify_callback_signature(raw, signature, timestamp, delivery_id)
    if not delivery_id or len(delivery_id) > 48:
        raise HTTPException(status_code=422, detail="X-SOAR-Delivery-ID must be 1 to 48 characters")
    try:
        body = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise HTTPException(status_code=400, detail="Webhook body must be valid JSON") from exc
    if not isinstance(body, dict):
        raise HTTPException(status_code=422, detail="Webhook body must be a JSON object")
    workflow = await asyncio.to_thread(database.get_soar_workflow, workflow_id)
    if workflow is None or not workflow.get("enabled"):
        raise HTTPException(status_code=404, detail="workflow not found or disabled")
    if (workflow.get("definition", {}).get("trigger", {}).get("type", "manual") != "webhook"):
        raise HTTPException(status_code=409, detail="workflow is not configured for webhook triggers")
    context = {"trigger_type": "webhook", "webhook": body,
               "synthetic": bool(body.get("synthetic", False))}
    request_id = f"wh:{workflow_id}:{delivery_id}"
    queued = await asyncio.to_thread(database.enqueue_soar_execution, workflow_id, context, request_id, trigger_type="webhook",
        delivery_id=delivery_id, payload_hash=hashlib.sha256(raw).hexdigest())
    if queued is None:
        raise HTTPException(status_code=404, detail="workflow not found")
    if queued["duplicate"]:
        raise HTTPException(status_code=409, detail=safety.DELIVERY_ID_USED)
    return queued


@router.post("/soar/workflows/{workflow_id}/execute", dependencies=[Depends(require_scoped_analyst)])
async def execute_workflow(workflow_id: int, context: dict | None = None,
                           idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
                           actor: dict = Depends(require_scoped_analyst)):
    workflow = await asyncio.to_thread(database.get_soar_workflow, workflow_id)
    if workflow is None:
        raise HTTPException(status_code=404, detail="workflow not found")
    try:
        definition = soar.validate_workflow(workflow.get("definition", {}), workflow.get("mode", "native"))
    except HTTPException:
        raise
    workflow_context = dict(context or {})
    has_destructive_steps = any(step.get("type") in soar.DESTRUCTIVE_STEPS for step in definition["steps"])
    needs_live_confirmation = workflow.get("mode") in {"shuffle_webhook", "shuffle_api"}
    if has_destructive_steps or needs_live_confirmation:
        if workflow_context.get("confirmation") != "EXECUTE":
            raise HTTPException(status_code=422, detail="Explicit EXECUTE confirmation is required for this workflow")
        reason = str(workflow_context.get("reason") or "").strip()
        if len(reason) < 10:
            raise HTTPException(status_code=422, detail="A reason of at least 10 characters is required")
        workflow_context["reason"] = reason[:1000]
    request_id = idempotency_key or soar.new_request_id()
    if len(request_id) > 64:
        raise HTTPException(status_code=422, detail="Idempotency-Key must be at most 64 characters")
    execution_context = workflow_context
    execution_context["_actor"] = {
        "sub": actor.get("sub"),
        "username": actor.get("preferred_username") or actor.get("username"),
    }
    queued = await asyncio.to_thread(database.enqueue_soar_execution, workflow_id, execution_context, request_id)
    if queued is None:
        raise HTTPException(status_code=404, detail="workflow not found")
    return {**queued, "mode": workflow.get("mode", "native"), "step_count": len(definition["steps"])}
