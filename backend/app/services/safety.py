"""Server-enforced response safety, approvals, controls, and action lifecycle."""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import HTTPException
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError

from ..core.config import SOAR_CALLBACK_SECRET
from ..models.database_models import Agent, DetectionAlert, SoarExecution, SoarWorkflow
from ..models.soar_models import (
    SoarApproval, SoarAuditEvent, SoarConnector, SoarExecutionEvent,
    SoarOutbox, SoarProtectedAsset, SoarRateLimitPolicy,
    SoarResponseAction, SoarSettings, SoarWebhookDelivery,
)
from ..repositories import database

BLOCK_TTL_HOURS = 24
ACTOR_RATE_LIMIT = 10
TARGET_RATE_LIMIT = 3
RATE_WINDOW_MINUTES = 60
CALLBACK_MAX_SKEW_SECONDS = 300
DELIVERY_ID_USED = "X-SOAR-Delivery-ID was already used; the earlier request was accepted"
_HOSTNAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")


def _actor_name(actor: dict[str, Any]) -> str:
    return str(actor.get("preferred_username") or actor.get("username")
               or actor.get("name") or actor.get("sub") or "unknown")


def _canonical_hash(payload: dict[str, Any]) -> str:
    packed = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(packed.encode("utf-8")).hexdigest()


def _audit(session, actor: dict[str, Any], action: str, entity_type: str,
           entity_id: str, request_id: str | None, payload: dict[str, Any]) -> None:
    if session.get_bind().dialect.name == "postgresql":
        session.execute(text("SELECT pg_advisory_xact_lock(734921, 1)"))
    previous = session.scalar(select(SoarAuditEvent.entry_hash).order_by(SoarAuditEvent.id.desc()).limit(1))
    payload_hash = _canonical_hash(payload)
    event_id = str(uuid.uuid4())
    entry_hash = _canonical_hash({"event_id": event_id, "prev_hash": previous,
        "action": action, "entity_type": entity_type, "entity_id": entity_id,
        "request_id": request_id, "payload_hash": payload_hash})
    session.add(SoarAuditEvent(event_id=event_id, prev_hash=previous, entry_hash=entry_hash,
        actor_type="user" if actor.get("sub") else "system", actor_sub=actor.get("sub"),
        actor_username=_actor_name(actor), action=action, entity_type=entity_type,
        entity_id=entity_id, request_id=request_id, payload_hash=payload_hash, payload=payload))


def _settings(session, lock: bool = False) -> SoarSettings:
    query = select(SoarSettings).where(SoarSettings.id == 1)
    if lock:
        query = query.with_for_update()
    setting = session.scalar(query)
    if setting is None:
        setting = SoarSettings(id=1, automation_paused=False, global_dry_run=True)
        session.add(setting)
        session.flush()
    return setting


def get_controls() -> dict[str, Any]:
    with database.SessionLocal() as session:
        row = _settings(session)
        session.commit()
        return {"automation_paused": row.automation_paused,
            "pause_reason": row.pause_reason, "global_dry_run": row.global_dry_run,
            "paused_at": row.paused_at.isoformat() if row.paused_at else None,
            "updated_at": row.updated_at.isoformat() if row.updated_at else None}


def set_controls(actor: dict[str, Any], *, automation_paused: bool | None = None,
                 global_dry_run: bool | None = None, pause_reason: str | None = None) -> dict[str, Any]:
    with database.SessionLocal() as session:
        row = _settings(session, lock=True)
        changes = {}
        if automation_paused is not None:
            row.automation_paused = automation_paused
            row.paused_by_sub = actor.get("sub") if automation_paused else None
            row.paused_by_username = _actor_name(actor) if automation_paused else None
            row.paused_at = datetime.now(timezone.utc) if automation_paused else None
            row.pause_reason = (pause_reason or "Automation paused by administrator")[:1000] if automation_paused else None
            changes["automation_paused"] = automation_paused
        if global_dry_run is not None:
            row.global_dry_run = global_dry_run
            changes["global_dry_run"] = global_dry_run
        _audit(session, actor, "safety_controls_updated", "safety_settings", "1", None, changes)
        session.commit()
        return get_controls()


def _target_guard(session, action: str, target: str, source_ip: str | None,
                  allow_non_public: bool = False) -> tuple[str, str]:
    if action == "block_ip":
        try:
            address = ipaddress.ip_address(target.strip())
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="A valid IP address is required") from exc
        if not address.is_global and not allow_non_public:
            raise HTTPException(status_code=422, detail="Private, loopback, reserved, and documentation IPs cannot be blocked")
        target = str(address)
        if source_ip:
            try:
                if ipaddress.ip_address(source_ip) == address:
                    raise HTTPException(status_code=422, detail="Your own source IP is protected")
            except ValueError:
                pass
        alert_id = session.scalar(select(DetectionAlert.id).where(DetectionAlert.source_ip == target).limit(1))
        if alert_id is None:
            raise HTTPException(status_code=422, detail="The IP must appear in an existing detection alert")
        target_type = "ip"
    elif action == "isolate_host":
        if not _HOSTNAME.fullmatch(target):
            raise HTTPException(status_code=422, detail="A valid registered host name is required")
        agent = session.scalar(select(Agent).where(func.lower(Agent.hostname) == target.lower()).limit(1))
        if agent is None:
            raise HTTPException(status_code=422, detail="The host must have a registered detection agent")
        target = agent.hostname
        target_type = "host"
    else:
        raise HTTPException(status_code=422, detail="Unsupported response action")

    assets = session.scalars(select(SoarProtectedAsset).where(SoarProtectedAsset.active.is_(True))).all()
    for asset in assets:
        kind, value = asset.kind, asset.value.strip()
        blocked = False
        if action == "block_ip":
            if kind == "ip":
                try:
                    blocked = ipaddress.ip_address(value) == address
                except ValueError:
                    blocked = value == target
            elif kind == "cidr":
                try:
                    blocked = address in ipaddress.ip_network(value, strict=False)
                except ValueError:
                    blocked = False
        else:
            blocked = ((kind == "hostname" and value.casefold() == target.casefold()) or
                       (kind == "agent_id" and value == agent.agent_id))
        if blocked:
            raise HTTPException(status_code=422, detail="This target is on the protected assets list")
    return target, target_type


def _rate_limit(session, actor: dict[str, Any], target: str) -> None:
    since = datetime.now(timezone.utc) - timedelta(minutes=RATE_WINDOW_MINUTES)
    actor_count = session.scalar(select(func.count(SoarResponseAction.id)).where(
        SoarResponseAction.requested_by_sub == str(actor.get("sub")),
        SoarResponseAction.created_at >= since)) or 0
    target_count = session.scalar(select(func.count(SoarResponseAction.id)).where(
        SoarResponseAction.target == target, SoarResponseAction.created_at >= since)) or 0
    if actor_count >= ACTOR_RATE_LIMIT:
        raise HTTPException(status_code=429, detail="Response action rate limit reached for this analyst")
    if target_count >= TARGET_RATE_LIMIT:
        raise HTTPException(status_code=429, detail="Response action rate limit reached for this target")


def request_response_action(actor: dict[str, Any], action: str, target: str, reason: str,
                            confirmation: str, *, source_ip: str | None = None,
                            request_id: str | None = None, execution_id: int | None = None,
                            step_run_id: int | None = None, dry_run: bool = False) -> dict[str, Any]:
    if not dry_run and confirmation != "EXECUTE":
        raise HTTPException(status_code=422, detail="Explicit EXECUTE confirmation is required")
    reason = reason.strip()
    if len(reason) < 10:
        raise HTTPException(status_code=422, detail="Reason must contain at least 10 characters")
    if len(reason) > 1000:
        raise HTTPException(status_code=422, detail="Reason must be at most 1000 characters")
    request_id = request_id or uuid.uuid4().hex
    if len(request_id) > 64:
        raise HTTPException(status_code=422, detail="Idempotency key must be at most 64 characters")
    with database.SessionLocal() as session:
        existing = session.scalar(select(SoarResponseAction).where(SoarResponseAction.request_id == request_id))
        if existing:
            requested_target = target.strip()
            if action == "block_ip":
                try:
                    requested_target = str(ipaddress.ip_address(requested_target))
                except ValueError:
                    pass
            if (existing.action != action or existing.target.casefold() != requested_target.casefold()
                    or existing.reason != reason):
                raise HTTPException(status_code=409,
                    detail="Idempotency-Key was already used for a different response action")
            approval = session.scalar(select(SoarApproval).where(SoarApproval.request_id == request_id))
            return {"request_id": existing.request_id, "action": existing.action, "target": existing.target,
                    "status": existing.status, "approval_status": approval.status if approval else None,
                    "dry_run": existing.dry_run, "duplicate": True}
        setting = _settings(session, lock=True)
        if setting.automation_paused:
            raise HTTPException(status_code=423, detail="Automation is paused by an administrator")
        is_dry_run = bool(dry_run or setting.global_dry_run)
        target, target_type = _target_guard(session, action, target, source_ip, allow_non_public=is_dry_run)
        _rate_limit(session, actor, target)
        expires_at = datetime.now(timezone.utc) + timedelta(hours=BLOCK_TTL_HOURS) if action == "block_ip" and not is_dry_run else None
        payload = {"request_id": request_id, "action": action, "target": target,
                   "target_type": target_type, "reason": reason}
        payload_hash = _canonical_hash(payload)
        row = SoarResponseAction(execution_id=execution_id, step_run_id=step_run_id,
            request_id=request_id, action=action, target=target, target_type=target_type,
            reason=reason, status="dry_run" if is_dry_run else "accepted", dry_run=is_dry_run,
            payload_hash=payload_hash, requested_by_sub=str(actor.get("sub") or "system"),
            requested_by_username=_actor_name(actor), expires_at=expires_at)
        session.add(row)
        if not is_dry_run:
            session.add(SoarApproval(execution_id=execution_id, step_run_id=step_run_id,
                request_id=request_id, action=action, target=target, target_type=target_type,
                reason=reason, payload_hash=payload_hash, required_role="approver",
                approval_level=1, status="pending", requested_by_sub=str(actor.get("sub") or "system"),
                requested_by_username=_actor_name(actor), expires_at=datetime.now(timezone.utc)+timedelta(hours=24)))
        _audit(session, actor, "response_action_requested", "response_action", request_id,
            request_id, {**payload, "status": row.status, "dry_run": is_dry_run})
        session.commit()
        if execution_id is not None:
            database.update_soar_execution(execution_id, "waiting_approval" if not is_dry_run else "dry_run",
                                           {"response_action": request_id, "status": row.status})
        return {"request_id": request_id, "action": action, "target": target,
                "status": row.status, "approval_status": "pending" if not is_dry_run else None,
                "dry_run": is_dry_run, "duplicate": False,
                "expires_at": expires_at.isoformat() if expires_at else None}


def list_pending_approvals(limit: int = 100) -> list[dict[str, Any]]:
    limit = min(max(limit, 1), 250)
    with database.SessionLocal() as session:
        rows = session.scalars(select(SoarApproval).where(SoarApproval.status == "pending")
            .order_by(SoarApproval.requested_at).limit(limit)).all()
        return [{"id": row.id, "request_id": row.request_id, "action": row.action,
            "target": row.target, "target_type": row.target_type, "reason": row.reason,
            "requested_by_sub": row.requested_by_sub, "requested_by_username": row.requested_by_username,
            "requested_at": row.requested_at.isoformat(), "expires_at": row.expires_at.isoformat(),
            "execution_id": row.execution_id} for row in rows]


def shuffle_approval_hash(execution_id: int, workflow: dict[str, Any], context: dict[str, Any]) -> str:
    """Bind approval to the complete local execution request and remote target."""
    return _canonical_hash({"execution_id": execution_id, "workflow_id": workflow.get("id"),
        "mode": workflow.get("mode"), "remote_workflow_id": workflow.get("shuffle_workflow_id"),
        "definition": workflow.get("definition") or {}, "context": context})


def ensure_shuffle_execution_approval(execution_id: int, workflow: dict[str, Any],
                                     context: dict[str, Any], actor: dict[str, Any]) -> dict[str, Any]:
    request_id = f"shuffle:{execution_id}"
    reason = str(context.get("reason") or "Signed Shuffle request requires local approval before forwarding").strip()[:1000]
    if len(reason) < 10:
        reason = "Shuffle execution requires local approval before forwarding"
    target = str(workflow.get("shuffle_workflow_id") or "configured-webhook")[:128]
    payload_hash = shuffle_approval_hash(execution_id, workflow, context)
    with database.SessionLocal() as session:
        approval = session.scalar(select(SoarApproval).where(SoarApproval.request_id == request_id).with_for_update())
        if approval is None:
            approval = SoarApproval(execution_id=execution_id, request_id=request_id,
                action="shuffle_workflow", target=target, target_type="workflow", reason=reason,
                payload_hash=payload_hash, required_role="approver", approval_level=1,
                status="pending", requested_by_sub=str(actor.get("sub") or "system"),
                requested_by_username=_actor_name(actor), expires_at=datetime.now(timezone.utc)+timedelta(hours=24))
            session.add(approval)
            execution = session.get(SoarExecution, execution_id)
            if execution:
                execution.status = "waiting_approval"
                execution.finished_at = None
                session.add(SoarExecutionEvent(execution_id=execution_id, event_type="approval_requested",
                    actor_sub=str(actor.get("sub")) if actor.get("sub") else None,
                    actor_username=_actor_name(actor), data={"request_id": request_id, "action": "shuffle_workflow", "target": target}))
            _audit(session, actor, "shuffle_execution_approval_requested", "soar_execution",
                str(execution_id), request_id, {"workflow_id": workflow.get("id"), "target": target, "payload_hash": payload_hash})
            session.commit()
            return {"approved": False, "status": "pending", "request_id": request_id}
        if approval.payload_hash != payload_hash:
            raise HTTPException(status_code=409, detail="Shuffle execution payload changed after approval was requested")
        return {"approved": approval.status == "approved", "status": approval.status,
                "request_id": request_id, "approved_by": approval.decided_by_username,
                "approval_id": approval.id}


def decide_approval(request_id: str, actor: dict[str, Any], approve: bool,
                    comment: str | None = None) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    with database.SessionLocal() as session:
        approval = session.scalar(select(SoarApproval).where(
            SoarApproval.request_id == request_id).with_for_update())
        if approval is None:
            raise HTTPException(status_code=404, detail="approval request not found")
        if approval.status != "pending":
            raise HTTPException(status_code=409, detail="approval request is no longer pending")
        expires_at = approval.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        if expires_at <= now:
            approval.status = "expired"
            action_row = session.scalar(select(SoarResponseAction).where(
                SoarResponseAction.request_id == request_id).with_for_update())
            if action_row:
                action_row.status = "expired"
            if approval.execution_id is not None:
                execution = session.get(SoarExecution, approval.execution_id)
                if execution and execution.status == "waiting_approval":
                    execution.status = "expired"
                    execution.finished_at = now
                    execution.result = {"status": "expired", "error": "approval_expired"}
            _audit(session, {"sub": None, "name": "SOAR expiry worker"},
                "response_action_approval_expired", "response_action", request_id,
                request_id, {"request_id": request_id})
            session.commit()
            raise HTTPException(status_code=410, detail="approval request expired")
        if str(actor.get("sub")) == approval.requested_by_sub:
            raise HTTPException(status_code=403, detail="A different authorized user must approve this action")
        action_row = session.scalar(select(SoarResponseAction).where(
            SoarResponseAction.request_id == request_id).with_for_update())
        if approval.action == "shuffle_workflow":
            execution = session.get(SoarExecution, approval.execution_id) if approval.execution_id else None
            workflow = session.get(SoarWorkflow, execution.workflow_id) if execution and execution.workflow_id else None
            if execution is None or workflow is None:
                raise HTTPException(status_code=409, detail="Shuffle execution no longer exists")
            workflow_data = {"id": workflow.id, "mode": workflow.mode,
                "shuffle_workflow_id": workflow.shuffle_workflow_id, "definition": workflow.definition}
            if approval.payload_hash != shuffle_approval_hash(execution.id, workflow_data, execution.input or {}):
                raise HTTPException(status_code=409, detail="Shuffle execution payload changed after approval was requested")
            approval.status = "approved" if approve else "denied"
            approval.decided_by_sub = str(actor.get("sub"))
            approval.decided_by_username = _actor_name(actor)
            approval.decided_at = now
            approval.decision_comment = comment.strip()[:1000] if comment else None
            execution.status = "queued" if approve else "denied"
            execution.finished_at = None if approve else now
            execution.result = None if approve else {"status": "denied", "error": "shuffle_execution_denied"}
            if approve:
                session.add(SoarOutbox(topic="workflow.execute",
                    idempotency_key=f"workflow.execute:shuffle-approved:{execution.id}",
                    aggregate_type="execution", aggregate_id=str(execution.id),
                    payload={"request_id": execution.request_id, "workflow_id": execution.workflow_id,
                             "execution_id": execution.id, "context": execution.input or {}}, status="pending"))
            _audit(session, actor, "shuffle_execution_approved" if approve else "shuffle_execution_denied",
                "soar_execution", str(execution.id), request_id,
                {"request_id": request_id, "decision": approval.status, "comment": approval.decision_comment})
            session.add(SoarExecutionEvent(execution_id=execution.id,
                event_type="approval_approved" if approve else "approval_denied",
                actor_sub=str(actor.get("sub")), actor_username=_actor_name(actor),
                data={"request_id": request_id, "comment": approval.decision_comment}))
            session.commit()
            return {"request_id": request_id, "approval_status": approval.status,
                    "action_status": approval.status, "decided_by": _actor_name(actor)}
        if action_row is None or action_row.payload_hash != approval.payload_hash:
            raise HTTPException(status_code=409, detail="response action payload changed after approval was requested")
        payload = {"request_id": request_id, "action": approval.action, "target": approval.target,
                   "target_type": approval.target_type, "reason": approval.reason}
        if _canonical_hash(payload) != approval.payload_hash:
            raise HTTPException(status_code=409, detail="approval payload hash did not match")
        approval.status = "approved" if approve else "denied"
        approval.decided_by_sub = str(actor.get("sub"))
        approval.decided_by_username = _actor_name(actor)
        approval.decided_at = now
        approval.decision_comment = comment.strip()[:1000] if comment else None
        action_row.approved_by_sub = str(actor.get("sub")) if approve else None
        action_row.approved_by_username = _actor_name(actor) if approve else None
        action_row.status = "accepted" if approve else "denied"
        if approve:
            execution = session.get(SoarExecution, approval.execution_id) if approval.execution_id else None
            workflow = session.get(SoarWorkflow, execution.workflow_id) if execution and execution.workflow_id else None
            if workflow and workflow.mode in {"shuffle_webhook", "shuffle_api"}:
                pending_count = session.scalar(select(func.count(SoarApproval.id)).where(
                    SoarApproval.execution_id == execution.id,
                    SoarApproval.status == "pending")) or 0
                if pending_count == 0:
                    execution.status = "queued"
                    execution.finished_at = None
                    session.add(SoarOutbox(topic="workflow.execute",
                        idempotency_key=f"workflow.execute:shuffle-approved:{execution.id}",
                        aggregate_type="execution", aggregate_id=str(execution.id),
                        payload={"request_id": execution.request_id,
                                 "workflow_id": execution.workflow_id,
                                 "execution_id": execution.id,
                                 "context": execution.input or {}}, status="pending"))
            else:
                session.add(SoarOutbox(topic="response.execute", idempotency_key=f"response.execute:{request_id}",
                    aggregate_type="response_action", aggregate_id=str(action_row.id),
                    payload={"request_id": request_id}, status="pending"))
        elif approval.execution_id is not None:
            execution = session.get(SoarExecution, approval.execution_id)
            workflow = session.get(SoarWorkflow, execution.workflow_id) if execution and execution.workflow_id else None
            if workflow and workflow.mode in {"shuffle_webhook", "shuffle_api"}:
                pending = session.scalars(select(SoarApproval).where(
                    SoarApproval.execution_id == execution.id,
                    SoarApproval.status == "pending").with_for_update()).all()
                for other in pending:
                    other.status = "cancelled"
                    other_action = session.scalar(select(SoarResponseAction).where(
                        SoarResponseAction.request_id == other.request_id).with_for_update())
                    if other_action:
                        other_action.status = "rejected"
                execution.status = "denied"
                execution.finished_at = now
                execution.result = {"status": "denied", "error": "response_action_denied"}
        _audit(session, actor, "response_action_approved" if approve else "response_action_denied",
            "response_action", request_id, request_id, {"request_id": request_id,
            "action": approval.action, "target": approval.target, "decision": approval.status,
            "comment": approval.decision_comment})
        if approval.execution_id is not None:
            session.add(SoarExecutionEvent(execution_id=approval.execution_id,
                event_type="approval_approved" if approve else "approval_denied",
                actor_sub=str(actor.get("sub")), actor_username=_actor_name(actor),
                data={"request_id": request_id, "comment": approval.decision_comment}))
        session.commit()
        if approval.execution_id is not None and not approve:
            execution = session.get(SoarExecution, approval.execution_id)
            workflow = session.get(SoarWorkflow, execution.workflow_id) if execution and execution.workflow_id else None
            if workflow and workflow.mode in {"shuffle_webhook", "shuffle_api"}:
                return {"request_id": request_id, "approval_status": approval.status,
                        "action_status": action_row.status, "decided_by": _actor_name(actor)}
            database.update_soar_execution(approval.execution_id, "denied", {"response_action": request_id})
        return {"request_id": request_id, "approval_status": approval.status,
                "action_status": action_row.status, "decided_by": _actor_name(actor)}


def list_response_actions(target: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
    limit = min(max(limit, 1), 250)
    with database.SessionLocal() as session:
        query = select(SoarResponseAction).order_by(SoarResponseAction.created_at.desc()).limit(limit)
        if target:
            query = query.where(SoarResponseAction.target == target)
        rows = session.scalars(query).all()
        return [{"request_id": row.request_id, "action": row.action, "target": row.target,
            "target_type": row.target_type, "status": row.status, "dry_run": row.dry_run,
            "requested_by": row.requested_by_username, "approved_by": row.approved_by_username,
            "expires_at": row.expires_at.isoformat() if row.expires_at else None,
            "verified_at": row.verified_at.isoformat() if row.verified_at else None,
            "result": row.result} for row in rows]


async def process_response_action(request_id: str) -> None:
    with database.SessionLocal() as session:
        row = session.scalar(select(SoarResponseAction).where(
            SoarResponseAction.request_id == request_id).with_for_update())
        if row is None or row.status not in {"accepted", "requested"}:
            return
        controls = _settings(session)
        is_rollback = row.rollback_of_id is not None
        if controls.automation_paused and not is_rollback:
            row.status = "rejected"
            row.result = {"error": "automation_paused"}
            _audit(session, {"sub": None}, "response_action_rejected_paused", "response_action",
                   request_id, request_id, {"request_id": request_id})
            session.commit()
            return
        if controls.global_dry_run and not is_rollback:
            row.dry_run, row.status = True, "dry_run"
            row.result = {"message": "Global dry-run enabled before dispatch"}
            _audit(session, {"sub": None}, "response_action_dry_run", "response_action",
                   request_id, request_id, {"request_id": request_id})
            session.commit()
            return
        row.status = "running"
        action, target, reason = row.action, row.target, row.reason
        row_id = row.id
        session.commit()
    if action in {"block_ip", "unblock_ip"}:
        with database.SessionLocal() as session:
            connector = session.scalar(select(SoarConnector).where(
                SoarConnector.connector_type == "cloudflare_firewall", SoarConnector.enabled.is_(True))
                .order_by(SoarConnector.id).limit(1))
            connector_name = connector.name if connector else None
        if not connector_name:
            result = {"status": "failed", "error": "firewall_connector_not_configured"}
        else:
            from .connectors import execute_action
            try:
                params = {"ip": target}
                if action == "block_ip":
                    params["reason"] = reason
                result = await execute_action(connector_name, action, params)
            except Exception as exc:
                result = {"status": "failed", "error": getattr(exc, "detail", "connector_action_failed")}
    else:
        result = {"status": "failed", "error": "isolation_connector_not_configured"}
    with database.SessionLocal() as session:
        row = session.get(SoarResponseAction, row_id)
        if row is None:
            return
        provider_status = result.get("status", "failed")
        row.status = "accepted" if provider_status == "accepted" else provider_status
        row.provider = "cloudflare_firewall" if action in {"block_ip", "unblock_ip"} else None
        row.provider_ref = str(result.get("operation_id"))[:128] if result.get("operation_id") else None
        row.result = result
        _audit(session, {"sub": None}, "response_action_provider_result", "response_action",
               request_id, request_id, {"request_id": request_id, "status": row.status,
                                       "provider_ref": row.provider_ref, "result": result})
        session.commit()


def expire_due_blocks() -> int:
    now = datetime.now(timezone.utc)
    count = 0
    with database.SessionLocal() as session:
        rows = session.scalars(select(SoarResponseAction).where(
            SoarResponseAction.action == "block_ip",
            SoarResponseAction.status.in_(("accepted", "completed")),
            SoarResponseAction.expires_at.is_not(None), SoarResponseAction.expires_at <= now,
            SoarResponseAction.rollback_of_id.is_(None)).with_for_update(skip_locked=True).limit(100)).all()
        for original in rows:
            existing = session.scalar(select(SoarResponseAction.id).where(
                SoarResponseAction.rollback_of_id == original.id).limit(1))
            if existing:
                continue
            request_id = uuid.uuid4().hex
            reason = f"Automatic expiry rollback for {original.request_id}"
            payload = {"request_id": request_id, "action": "unblock_ip", "target": original.target,
                       "target_type": "ip", "reason": reason}
            rollback = SoarResponseAction(execution_id=original.execution_id,
                request_id=request_id, action="unblock_ip", target=original.target, target_type="ip",
                reason=reason, status="accepted", dry_run=False, payload_hash=_canonical_hash(payload),
                requested_by_sub="system", requested_by_username="SOAR expiry worker",
                rollback_of_id=original.id)
            original.status = "expired"
            session.add(rollback)
            session.flush()
            session.add(SoarOutbox(topic="response.execute", idempotency_key=f"response.execute:{request_id}",
                aggregate_type="response_action", aggregate_id=str(rollback.id),
                payload={"request_id": request_id}, status="pending"))
            _audit(session, {"sub": None, "name": "SOAR expiry worker"},
                "response_action_expiry_rollback_queued", "response_action", original.request_id,
                request_id, {"original_request_id": original.request_id,
                             "rollback_request_id": request_id, "target": original.target})
            count += 1
        session.commit()
    return count


def verify_callback_signature(raw_body: bytes, signature: str | None,
                              timestamp: str | None, delivery_id: str | None) -> None:
    """Check the HMAC over "<timestamp>\\n<delivery id>\\n<raw body>" and the request's age.

    This does not detect repeats: each handler claims the delivery ID in the same
    transaction that saves its result, so a failed request can still be retried.
    """
    if len(SOAR_CALLBACK_SECRET.encode("utf-8")) < 32:
        raise HTTPException(status_code=503,
            detail="SOAR_CALLBACK_SECRET must be configured with at least 32 bytes")
    if not signature or not timestamp or not delivery_id:
        raise HTTPException(status_code=401,
            detail="X-SOAR-Signature, X-SOAR-Timestamp and X-SOAR-Delivery-ID are required")
    # Header values are latin-1 text and cannot contain a newline, so the three
    # signed parts cannot be shifted into one another.
    signed = f"{timestamp}\n{delivery_id}\n".encode("latin-1") + raw_body
    expected = "sha256=" + hmac.new(SOAR_CALLBACK_SECRET.encode(), signed, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature.encode("latin-1"), expected.encode()):
        raise HTTPException(status_code=401, detail="Invalid callback signature")
    if (not re.fullmatch(r"[0-9]{1,12}", timestamp)
            or abs(time.time() - int(timestamp)) > CALLBACK_MAX_SKEW_SECONDS):
        raise HTTPException(status_code=401,
            detail=f"X-SOAR-Timestamp must be Unix seconds within {CALLBACK_MAX_SKEW_SECONDS} seconds of server time")


def apply_response_callback(source: str, delivery_id: str, request_id: str,
                            status: str, payload: dict[str, Any]) -> dict[str, Any]:
    allowed = {"accepted", "running", "completed", "failed", "denied", "rejected", "expired"}
    if status not in allowed:
        raise HTTPException(status_code=422, detail="Invalid response action status")
    if not delivery_id or len(delivery_id) > 128:
        raise HTTPException(status_code=422, detail="A valid callback delivery ID is required")
    with database.SessionLocal() as session:
        if database.webhook_delivery_used(session, delivery_id):
            raise HTTPException(status_code=409, detail=DELIVERY_ID_USED)
        row = session.scalar(select(SoarResponseAction).where(
            SoarResponseAction.request_id == request_id).with_for_update())
        if row is None:
            raise HTTPException(status_code=404, detail="response action not found")
        terminal = {"completed", "failed", "denied", "rejected", "expired"}
        if row.status in terminal and row.status != status:
            raise HTTPException(status_code=409, detail="response action is already in a terminal state")
        allowed_transitions = {
            "accepted": {"accepted", "running", "completed", "failed", "denied", "rejected", "expired"},
            "running": {"running", "completed", "failed", "denied", "rejected", "expired"},
        }
        if status not in allowed_transitions.get(row.status, {row.status}):
            raise HTTPException(status_code=409, detail="invalid response action status transition")
        payload_hash = _canonical_hash(payload)
        delivery = SoarWebhookDelivery(source=source, delivery_id=delivery_id,
            request_id=request_id, payload_hash=payload_hash, signature_valid=True,
            status="processed")
        session.add(delivery)
        row.status = status
        row.result = {key: value for key, value in payload.items() if key not in {"request_id", "status"}}
        if status == "completed":
            row.verified_at = datetime.now(timezone.utc)
            row.verification = {"source": source, "delivery_id": delivery_id}
        _audit(session, {"sub": None, "name": source}, "response_action_callback",
            "response_action", request_id, request_id, {"request_id": request_id,
            "status": status, "delivery_id": delivery_id, "payload_hash": payload_hash})
        session.commit()
        return {"accepted": True, "duplicate": False, "status": status}


def record_shuffle_dispatch(execution_id: int, actor: dict[str, Any], mode: str,
                            status: str, external_execution_id: str | None = None) -> None:
    with database.SessionLocal() as session:
        execution = session.get(SoarExecution, execution_id)
        if execution is None:
            return
        result = {"provider": "shuffle", "mode": mode, "status": status}
        if external_execution_id:
            result["external_execution_id"] = external_execution_id[:128]
        execution.status = status
        execution.result = result
        if status in {"completed", "failed", "denied", "rejected", "expired", "dry_run", "cancelled"}:
            execution.finished_at = datetime.now(timezone.utc)
        session.add(SoarExecutionEvent(execution_id=execution_id,
            event_type="shuffle_execution_dispatched", data=result,
            actor_sub=actor.get("sub"), actor_username=_actor_name(actor)))
        _audit(session, actor, "shuffle_execution_dispatched", "execution", str(execution_id),
            execution.request_id, result)
        session.commit()


def apply_shuffle_execution_callback(source: str, delivery_id: str, request_id: str,
                                    status: str, payload: dict[str, Any]) -> dict[str, Any]:
    allowed = {"accepted", "running", "completed", "failed", "denied", "rejected", "expired"}
    if status not in allowed:
        raise HTTPException(status_code=422, detail="Invalid Shuffle execution status")
    if not delivery_id or len(delivery_id) > 128:
        raise HTTPException(status_code=422, detail="A valid callback delivery ID is required")
    with database.SessionLocal() as session:
        if database.webhook_delivery_used(session, delivery_id):
            raise HTTPException(status_code=409, detail=DELIVERY_ID_USED)
        execution = session.scalar(select(SoarExecution).where(
            SoarExecution.request_id == request_id).with_for_update())
        if execution is None:
            raise HTTPException(status_code=404, detail="Shuffle execution request not found")
        if execution.mode not in {"shuffle_webhook", "shuffle_api"}:
            raise HTTPException(status_code=409, detail="execution is not a Shuffle workflow")
        expected_remote_id = (execution.result or {}).get("external_execution_id")
        supplied_remote_id = payload.get("external_execution_id")
        if expected_remote_id and supplied_remote_id != expected_remote_id:
            raise HTTPException(status_code=409, detail="Shuffle execution ID does not match")
        terminal = {"completed", "failed", "denied", "rejected", "expired"}
        if execution.status in terminal and execution.status != status:
            raise HTTPException(status_code=409, detail="execution is already in a terminal state")
        transitions = {
            "queued": {"accepted", "running", "completed", "failed", "denied", "rejected", "expired"},
            "accepted": {"accepted", "running", "completed", "failed", "denied", "rejected", "expired"},
            "running": {"running", "completed", "failed", "denied", "rejected", "expired"},
        }
        if status not in transitions.get(execution.status, {execution.status}):
            raise HTTPException(status_code=409, detail="invalid Shuffle execution status transition")
        safe_payload = {"provider": "shuffle", "status": status}
        remote_id = payload.get("external_execution_id")
        if isinstance(remote_id, str):
            safe_payload["external_execution_id"] = remote_id[:128]
        payload_hash = _canonical_hash(payload)
        session.add(SoarWebhookDelivery(source=source, delivery_id=delivery_id,
            request_id=request_id, payload_hash=payload_hash, signature_valid=True,
            status="processed", execution_id=execution.id,
            processed_at=datetime.now(timezone.utc)))
        execution.status = status
        execution.result = safe_payload
        if status in terminal:
            execution.finished_at = datetime.now(timezone.utc)
        actor = {"sub": None, "name": source}
        session.add(SoarExecutionEvent(execution_id=execution.id,
            event_type="shuffle_execution_callback", data=safe_payload))
        _audit(session, actor, "shuffle_execution_callback", "execution", str(execution.id),
            request_id, {**safe_payload, "delivery_id": delivery_id, "payload_hash": payload_hash})
        session.commit()
        return {"accepted": True, "duplicate": False, "status": status}


def add_protected_asset(actor: dict[str, Any], kind: str, value: str, label: str,
                        reason: str | None = None) -> dict[str, Any]:
    if kind not in {"ip", "cidr", "hostname", "agent_id"}:
        raise HTTPException(status_code=422, detail="Invalid protected asset kind")
    value = value.strip()
    if kind == "ip":
        try:
            value = str(ipaddress.ip_address(value))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="Invalid IP address") from exc
    elif kind == "cidr":
        try:
            value = str(ipaddress.ip_network(value, strict=False))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="Invalid CIDR range") from exc
    elif not _HOSTNAME.fullmatch(value):
        raise HTTPException(status_code=422, detail="Invalid hostname or agent ID")
    try:
        with database.SessionLocal() as session:
            row = session.scalar(select(SoarProtectedAsset).where(
                SoarProtectedAsset.kind == kind, SoarProtectedAsset.value == value
            ).with_for_update())
            if row is not None and row.active:
                raise HTTPException(status_code=409, detail="This protected asset is already on the list")
            if row is None:
                row = SoarProtectedAsset(kind=kind, value=value, source="manual", active=True)
                row.created_by_sub = actor.get("sub")
                row.created_by_username = _actor_name(actor)
                session.add(row)
                event = "protected_asset_added"
            else:
                row.active = True
                row.source = "manual"
                event = "protected_asset_reactivated"
            row.label = label.strip()[:128]
            row.reason = reason.strip()[:1000] if reason else None
            session.flush()
            _audit(session, actor, event, "protected_asset", str(row.id), None,
                   {"kind": kind, "value": value, "label": row.label, "reason": row.reason})
            session.commit()
            return {"id": row.id, "kind": row.kind, "value": row.value,
                    "label": row.label, "active": row.active}
    except IntegrityError as exc:
        raise HTTPException(status_code=409,
            detail="This protected asset already exists; refresh the list before retrying") from exc


def list_protected_assets() -> list[dict[str, Any]]:
    with database.SessionLocal() as session:
        rows = session.scalars(select(SoarProtectedAsset).order_by(SoarProtectedAsset.id)).all()
        return [{"id": row.id, "kind": row.kind, "value": row.value,
            "label": row.label, "reason": row.reason, "active": row.active,
            "created_at": row.created_at.isoformat()} for row in rows]


def deactivate_protected_asset(asset_id: int, actor: dict[str, Any]) -> bool:
    with database.SessionLocal() as session:
        row = session.get(SoarProtectedAsset, asset_id)
        if row is None:
            return False
        row.active = False
        _audit(session, actor, "protected_asset_deactivated", "protected_asset", str(asset_id), None,
               {"kind": row.kind, "value": row.value, "label": row.label})
        session.commit()
        return True
