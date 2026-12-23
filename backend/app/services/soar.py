"""Native SOAR workflow definition validation and execution primitives.

Execution is deliberately fail-closed: this phase only runs non-destructive
actions implemented locally. Response actions are persisted as waiting for the
approval/safety phase and are never dispatched from this engine.
"""
from __future__ import annotations

import asyncio
import json
import re
import uuid
from typing import Any
from urllib.parse import quote, urlsplit

import httpx
from fastapi import HTTPException
from sqlalchemy import select

from ..core.config import (
    SHUFFLE_API_KEY, SHUFFLE_API_URL, SHUFFLE_ORG_ID,
    SOAR_CALLBACK_SECRET, SOAR_PUBLIC_API_BASE_URL,
)
from ..models.database_models import SoarExecution
from ..models.soar_models import SoarExecutionEvent, SoarStepRun
from ..repositories import database

ALLOWED_MODES = {"native", "shuffle_webhook", "shuffle_api"}
ALLOWED_TRIGGERS = {"alert_created", "manual", "webhook"}
ALLOWED_STEPS = {
    "enrich", "notify", "create_case", "block_ip", "isolate_host",
    "http_request", "run_script", "wait_for_approval", "callback",
}
DESTRUCTIVE_STEPS = {"block_ip", "isolate_host"}
WORKFLOW_TOPICS = ("workflow.execute", "workflow.resume")
RESPONSE_TOPICS = ("response.execute",)
_REF = re.compile(r"\$(exec|[A-Za-z_][A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_.]*)")


def _validate_condition(expression: Any, step_id: str) -> None:
    if isinstance(expression, bool):
        return
    if not isinstance(expression, dict) or len(expression) != 1:
        raise HTTPException(status_code=422, detail=f"step {step_id} condition must use one supported operator")
    operator, args = next(iter(expression.items()))
    if operator in {"all", "any"}:
        if not isinstance(args, list) or not args:
            raise HTTPException(status_code=422, detail=f"step {step_id} {operator} condition needs a non-empty list")
        for child in args:
            _validate_condition(child, step_id)
        return
    if operator == "not":
        _validate_condition(args, step_id)
        return
    if operator not in {"eq", "ne", "gt", "gte", "lt", "lte", "in", "contains", "exists"}:
        raise HTTPException(status_code=422, detail=f"step {step_id} has an unsupported condition operator")
    expected = 1 if operator == "exists" else 2
    if not isinstance(args, list) or len(args) != expected:
        raise HTTPException(status_code=422, detail=f"step {step_id} {operator} condition expects {expected} value(s)")


def validate_workflow(definition: dict[str, Any], mode: str = "native") -> dict[str, Any]:
    """Validate and normalize the JSON workflow schema before persistence."""
    if mode not in ALLOWED_MODES:
        raise HTTPException(status_code=422, detail="unsupported workflow mode")
    if not isinstance(definition, dict):
        raise HTTPException(status_code=422, detail="workflow definition must be an object")
    trigger = definition.get("trigger", {"type": "manual"})
    if not isinstance(trigger, dict) or trigger.get("type", "manual") not in ALLOWED_TRIGGERS:
        raise HTTPException(status_code=422, detail="workflow trigger is invalid")
    steps = definition.get("steps", definition.get("actions", []))
    if not isinstance(steps, list) or len(steps) > 100:
        raise HTTPException(status_code=422, detail="workflow steps must be a list of at most 100 items")
    normalized: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, raw in enumerate(steps):
        if not isinstance(raw, dict):
            raise HTTPException(status_code=422, detail=f"step {index + 1} must be an object")
        step_id = raw.get("id", raw.get("name", f"step_{index + 1}"))
        step_type = raw.get("type", raw.get("action"))
        if not isinstance(step_id, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,63}", step_id):
            raise HTTPException(status_code=422, detail=f"step {index + 1} has an invalid id")
        if step_id in seen:
            raise HTTPException(status_code=422, detail=f"duplicate step id: {step_id}")
        if step_type not in ALLOWED_STEPS:
            raise HTTPException(status_code=422, detail=f"step {step_id} has an unsupported type")
        seen.add(step_id)
        timeout = raw.get("timeout_seconds", 30)
        retries = raw.get("retries", 0)
        params = raw.get("params") or {}
        if not isinstance(params, dict):
            raise HTTPException(status_code=422, detail=f"step {step_id} params must be an object")
        if not isinstance(timeout, int) or not 1 <= timeout <= 3600:
            raise HTTPException(status_code=422, detail=f"step {step_id} timeout must be 1..3600 seconds")
        if not isinstance(retries, int) or not 0 <= retries <= 5:
            raise HTTPException(status_code=422, detail=f"step {step_id} retries must be 0..5")
        normalized.append({**raw, "id": step_id, "type": step_type, "params": params,
                           "timeout_seconds": timeout, "retries": retries})
    positions = {step["id"]: index for index, step in enumerate(normalized)}
    for index, step in enumerate(normalized):
        if "when" in step and step["when"] is not None:
            _validate_condition(step["when"], step["id"])
        for edge in ("on_success", "on_error"):
            target = step.get(edge)
            if target is None or (edge == "on_error" and isinstance(target, str) and target in {"continue", "fail"}):
                continue
            if not isinstance(target, str) or target not in positions:
                raise HTTPException(status_code=422, detail=f"step {step['id']} {edge} must reference another step")
            if positions[target] <= index:
                raise HTTPException(status_code=422, detail=f"step {step['id']} {edge} must point forward; workflow loops are not allowed")
    result = dict(definition)
    result["trigger"] = {"type": trigger.get("type", "manual"), **{k: v for k, v in trigger.items() if k != "type"}}
    result["steps"] = normalized
    result.pop("actions", None)
    return result


def _lookup(context: dict[str, Any], path: str) -> Any:
    current: Any = context
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def resolve(value: Any, context: dict[str, Any]) -> Any:
    """Resolve exact $exec.* and $step_id.output.path references recursively."""
    if isinstance(value, str):
        match = _REF.fullmatch(value)
        if match:
            namespace, path = match.groups()
            return _lookup(context.get("exec" if namespace == "exec" else namespace, {}), path)
        def substitute(match: re.Match[str]) -> str:
            resolved = _lookup(context.get("exec" if match.group(1) == "exec" else match.group(1), {}), match.group(2))
            return "" if resolved is None else str(resolved)
        return _REF.sub(substitute, value)
    if isinstance(value, list):
        return [resolve(item, context) for item in value]
    if isinstance(value, dict):
        return {key: resolve(item, context) for key, item in value.items()}
    return value


def _condition(expression: Any, context: dict[str, Any]) -> bool:
    """Small declarative condition language; never evaluates Python code."""
    if expression is None:
        return True
    if isinstance(expression, bool):
        return expression
    if not isinstance(expression, dict) or len(expression) != 1:
        raise ValueError("condition must use one supported operator")
    op, args = next(iter(expression.items()))
    if op in {"all", "any"} and isinstance(args, list):
        values = [_condition(item, context) for item in args]
        return all(values) if op == "all" else any(values)
    if op == "not":
        return not _condition(args, context)
    if op not in {"eq", "ne", "gt", "gte", "lt", "lte", "in", "contains", "exists"} or not isinstance(args, list) or len(args) not in {1, 2}:
        raise ValueError(f"unsupported condition operator: {op}")
    left = resolve(args[0], context)
    right = resolve(args[1], context) if len(args) == 2 else None
    if op == "eq": return left == right
    if op == "ne": return left != right
    if op == "gt": return left is not None and right is not None and left > right
    if op == "gte": return left is not None and right is not None and left >= right
    if op == "lt": return left is not None and right is not None and left < right
    if op == "lte": return left is not None and right is not None and left <= right
    if op == "in": return left in right if right is not None else False
    if op == "contains": return right in left if left is not None else False
    return left is not None


async def execute_action(action: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
    """Run a supported, non-destructive built-in action.

    Connector-backed actions are intentionally rejected until the connector
    phase supplies bounded network policies and credential handling.
    """
    action_type = action["type"]
    params = action.get("params", {})
    if action_type in DESTRUCTIVE_STEPS:
        return {"status": "waiting_approval", "message": "response actions are held for safety and approval processing"}
    if action_type in {"wait_for_approval", "callback"}:
        return {"status": "waiting_approval" if action_type == "wait_for_approval" else "accepted"}
    if action_type == "create_case":
        from ..models.database_models import Case
        with database.SessionLocal() as session:
            case = Case(title=str(params.get("title", "SOAR case"))[:128], status="open",
                        level=int(params.get("level", 5)), owner=str(params.get("owner", "SOAR"))[:64],
                        log=params.get("log"))
            session.add(case)
            session.commit()
            session.refresh(case)
            return {"case_id": case.id, "status": "completed"}
    if action_type == "enrich":
        from .connectors import execute_action as execute_connector_action
        connector_name = params.get("connector", "abuseipdb")
        ip = params.get("ip") or params.get("indicator") or context.get("ip")
        return await execute_connector_action(connector_name, params.get("action", "lookup_ip"), {"ip": ip})
    if action_type == "notify":
        from .connectors import execute_action as execute_connector_action
        connector_name = params.get("connector", "slack")
        message = params.get("text") or params.get("message")
        action_params = {"text": message}
        if params.get("channel"):
            action_params["channel"] = params["channel"]
        return await execute_connector_action(connector_name, params.get("action", "send_message"), action_params)
    if action_type in {"http_request", "run_script"}:
        return {"status": "failed", "error": f"{action_type} is not enabled in this connector release"}
    raise ValueError("unsupported action")


def _record_step(execution_id: int, step_id: str, step_type: str, status: str,
                 input_data: dict[str, Any], output_data: dict[str, Any] | None,
                 error: str | None = None, attempt: int = 1, dry_run: bool = False) -> None:
    with database.SessionLocal() as session:
        run = SoarStepRun(execution_id=execution_id, step_id=step_id, step_type=step_type,
                          status=status, input=input_data, output=output_data, error=error,
                          attempt=attempt, dry_run=dry_run)
        session.add(run)
        session.flush()
        session.add(SoarExecutionEvent(execution_id=execution_id, step_run_id=run.id,
                                       event_type=f"step_{status}", data={"step_id": step_id, "error": error}))
        session.commit()


def _load_step_results(execution_id: int) -> list[dict[str, Any]]:
    """Return the latest recorded outcome of each step, in the order they ran."""
    with database.SessionLocal() as session:
        runs = session.scalars(select(SoarStepRun).where(
            SoarStepRun.execution_id == execution_id).order_by(SoarStepRun.id)).all()
        latest: dict[str, dict[str, Any]] = {}
        for run in runs:
            latest[run.step_id] = {**(run.output or {}), "step_id": run.step_id, "status": run.status}
        return list(latest.values())


async def execute_workflow(workflow: dict[str, Any], context: dict[str, Any] | None = None,
                           execution_id: int | None = None,
                           resume_step_id: str | None = None) -> dict[str, Any]:
    """Run a workflow, or continue it after ``resume_step_id`` was decided."""
    definition = validate_workflow(workflow.get("definition", {}), workflow.get("mode", "native"))
    if workflow.get("mode", "native") != "native":
        raise HTTPException(status_code=501, detail="Shuffle execution modes are not enabled yet")
    if not workflow.get("enabled", True):
        raise HTTPException(status_code=409, detail="workflow is disabled")
    exec_context = dict(context or {})
    synthetic = bool(exec_context.get("synthetic") or (exec_context.get("alert") or {}).get("synthetic"))
    from .safety import get_controls
    controls = await asyncio.to_thread(get_controls)
    if controls["automation_paused"]:
        execution = ({"id": execution_id} if execution_id is not None else
                     await asyncio.to_thread(database.create_soar_execution, workflow.get("id"), status="cancelled"))
        await asyncio.to_thread(database.update_soar_execution, execution["id"], "cancelled", {"error": "automation_paused"})
        return {"execution_id": execution["id"], "status": "cancelled", "error": "automation_paused"}
    # Dry-run is a server-side workflow policy. Never let the execution payload
    # opt out of it; a future admin control may explicitly override this policy.
    dry_run = bool(synthetic or controls["global_dry_run"] or workflow.get("dry_run_default", True))
    execution = ({"id": execution_id} if execution_id is not None else
                 await asyncio.to_thread(database.create_soar_execution, workflow.get("id"), status="running"))
    if execution_id is not None:
        await asyncio.to_thread(database.update_soar_execution, execution_id, "running", {"started": True})
    trigger_context = exec_context.get("trigger")
    if not isinstance(trigger_context, dict):
        trigger_context = {key: value for key, value in exec_context.items()
                           if key not in {"exec", "steps", "_actor", "_request_id", "confirmation"}}
    exec_values = dict(exec_context.get("exec") or {}) if isinstance(exec_context.get("exec"), dict) else {}
    exec_values.update({key: value for key, value in exec_context.items()
                        if key not in {"exec", "steps", "trigger", "_actor"}})
    exec_values.update({"execution_id": execution["id"], "request_id": exec_context.get("_request_id"),
                        "dry_run": dry_run, "synthetic": synthetic})
    exec_context.update({"trigger": trigger_context, "exec": exec_values, "steps": {},
                         "synthetic": synthetic, "dry_run": dry_run})
    results: list[dict[str, Any]] = []
    overall = "dry_run" if dry_run else "completed"
    try:
        step_positions = {step["id"]: index for index, step in enumerate(definition["steps"])}
        step_index = 0
        if resume_step_id is not None:
            results = await asyncio.to_thread(_load_step_results, execution["id"])
            for previous in results:
                output = {key: value for key, value in previous.items() if key != "step_id"}
                exec_context[previous["step_id"]] = {"output": output}
                exec_context["steps"][previous["step_id"]] = {"output": output, "status": previous["status"],
                    "decision": output.get("decision")}
                if previous["status"] == "failed":
                    overall = "failed"
            step_index = step_positions[resume_step_id]
            resumed_step = definition["steps"][step_index]
            if exec_context["steps"][resume_step_id]["status"] in {"failed", "rejected"}:
                overall = "failed"
                target = resumed_step.get("on_error", "fail")
                stop = len(definition["steps"])
                step_index = step_index + 1 if target == "continue" else step_positions.get(target, stop)
            else:
                step_index = step_positions.get(resumed_step.get("on_success"), step_index + 1)
        while step_index < len(definition["steps"]):
            step = definition["steps"][step_index]
            step_id, step_type = step["id"], step["type"]
            resolved = resolve(step.get("params", {}), exec_context)
            try:
                should_run = _condition(step.get("when"), exec_context)
            except (TypeError, ValueError, KeyError):
                outcome = {"status": "failed", "error": "condition_evaluation_failed"}
                _record_step(execution["id"], step_id, step_type, "failed", resolved, outcome, outcome["error"])
                results.append({"step_id": step_id, **outcome})
                exec_context["steps"][step_id] = {"output": outcome, "status": "failed"}
                exec_context[step_id] = {"output": outcome}
                overall = "failed"
                error_target = step.get("on_error", "fail")
                if error_target == "continue":
                    step_index += 1
                elif error_target in step_positions:
                    step_index = step_positions[error_target]
                else:
                    break
                continue
            if not should_run:
                results.append({"step_id": step_id, "status": "skipped"})
                _record_step(execution["id"], step_id, step_type, "skipped", resolved, None)
                exec_context["steps"][step_id] = {"output": {}, "status": "skipped"}
                exec_context[step_id] = {"output": {}}
                step_index += 1
                continue
            if dry_run and step_type in DESTRUCTIVE_STEPS:
                from .safety import request_response_action
                action_target = (resolved.get("target") or resolved.get("ip") or resolved.get("hostname") or
                                 exec_context.get("ip") or exec_context.get("hostname"))
                action_reason = resolved.get("reason") or exec_context.get("reason")
                actor = exec_context.get("_actor") or {"sub": "soar-system", "preferred_username": "SOAR workflow"}
                try:
                    recorded = request_response_action(actor, step_type, str(action_target or ""),
                        str(action_reason or "Dry-run workflow response preview"),
                        resolved.get("confirmation") or exec_context.get("confirmation"),
                        request_id=f"wf:{execution['id']}:{step_id}", execution_id=execution["id"], dry_run=True)
                    outcome = {"status": "dry_run", "request_id": recorded["request_id"],
                               "message": "response action recorded without dispatch"}
                except Exception as exc:
                    outcome = {"status": "failed", "error": getattr(exc, "detail", "response_action_rejected")}
            elif dry_run and step_type not in {"wait_for_approval"}:
                outcome = {"status": "dry_run", "message": "workflow is in dry-run mode; side effects suppressed"}
            elif step_type == "isolate_host":
                outcome = {"status": "failed", "error": "isolation_connector_not_configured"}
            elif step_type in DESTRUCTIVE_STEPS:
                from .safety import request_response_action
                action_target = (resolved.get("target") or resolved.get("ip") or resolved.get("hostname") or
                                 exec_context.get("ip") or exec_context.get("hostname"))
                action_reason = resolved.get("reason") or exec_context.get("reason") or "Automated workflow response"
                actor = exec_context.get("_actor") or {"sub": "soar-system", "preferred_username": "SOAR workflow"}
                try:
                    queued_action = request_response_action(actor, step_type, str(action_target or ""),
                        str(action_reason), resolved.get("confirmation") or exec_context.get("confirmation"),
                        request_id=f"wf:{execution['id']}:{step_id}", execution_id=execution["id"])
                    outcome = {"status": "waiting_approval" if queued_action["approval_status"] == "pending"
                               else queued_action["status"], "request_id": queued_action["request_id"],
                               "dry_run": queued_action["dry_run"]}
                except Exception as exc:
                    outcome = {"status": "failed", "error": getattr(exc, "detail", "response_action_rejected")}
            else:
                outcome = None
                for attempt in range(1, step["retries"] + 2):
                    try:
                        outcome = await asyncio.wait_for(execute_action({**step, "params": resolved}, exec_context), timeout=step["timeout_seconds"])
                        break
                    except Exception as exc:  # fail closed and retain a safe error summary
                        if attempt > step["retries"]:
                            outcome = {"status": "failed", "error": type(exc).__name__}
                        else:
                            await asyncio.sleep(min(2 ** (attempt - 1), 30))
            status = outcome.get("status", "completed")
            _record_step(execution["id"], step_id, step_type, status, resolved, outcome,
                         outcome.get("error"), dry_run=status == "dry_run")
            results.append({"step_id": step_id, **outcome})
            exec_context[step_id] = {"output": outcome}
            exec_context["steps"][step_id] = {"output": outcome, "status": status,
                "decision": outcome.get("decision")}
            if status == "waiting_approval":
                overall = "waiting_approval"
                break
            if status == "failed":
                overall = "failed"
                error_target = step.get("on_error", "fail")
                if error_target == "continue":
                    step_index += 1
                elif error_target in step_positions:
                    step_index = step_positions[error_target]
                else:
                    break
            elif step.get("on_success") in step_positions:
                step_index = step_positions[step["on_success"]]
            else:
                step_index += 1
        await asyncio.to_thread(database.update_soar_execution, execution["id"], overall, {"results": results})
        return {"execution_id": execution["id"], "status": overall, "results": results}
    except Exception as exc:
        await asyncio.to_thread(database.update_soar_execution, execution["id"], "failed", {"error": type(exc).__name__, "results": results})
        return {"execution_id": execution["id"], "status": "failed", "error": type(exc).__name__, "results": results}


async def process_one_queued_workflow(worker_id: str = "api-worker",
                                      topics: tuple[str, ...] | None = None) -> bool:
    """Process one durable workflow message; return False when the queue is empty."""
    message = await asyncio.to_thread(database.claim_soar_outbox, worker_id, topics)
    if message is None:
        return False
    payload = message["payload"]
    try:
        if message["topic"] == "response.execute":
            from .safety import process_response_action
            await process_response_action(str(payload["request_id"]))
        elif message["topic"] in WORKFLOW_TOPICS:
            workflow = await asyncio.to_thread(database.get_soar_workflow_for_execution,
                int(payload["workflow_id"]), int(payload["execution_id"]))
            if workflow is None:
                await asyncio.to_thread(database.update_soar_execution, int(payload["execution_id"]), "failed", {"error": "workflow_missing"})
            elif workflow.get("mode", "native") in {"shuffle_webhook", "shuffle_api"}:
                await dispatch_external_workflow(workflow, payload.get("context") or {},
                                                 int(payload["execution_id"]))
            else:
                await execute_workflow(workflow, payload.get("context") or {}, int(payload["execution_id"]),
                                       resume_step_id=payload.get("step_id"))
        else:
            raise ValueError("unsupported_outbox_topic")
        await asyncio.to_thread(database.finish_soar_outbox, message["id"])
        from .metrics import record_job

        record_job("soar", "success")
    except Exception as exc:  # queue-level failures are retried with backoff
        from .metrics import record_job

        record_job("soar", "failure")
        await asyncio.to_thread(database.finish_soar_outbox, message["id"], type(exc).__name__)
    return True


def new_request_id() -> str:
    return str(uuid.uuid4())


def _safe_service_base(value: str, setting: str) -> str | None:
    if not value:
        return None
    try:
        parsed = urlsplit(value)
        if (parsed.scheme not in {"https", "http"} or not parsed.hostname
                or parsed.username is not None or parsed.password is not None
                or parsed.query or parsed.fragment):
            return None
        if parsed.scheme == "http":
            loopback = parsed.hostname in {"localhost", "127.0.0.1", "::1"}
            docker_host_callback = setting == "SOAR_PUBLIC_API_BASE_URL" and parsed.hostname == "host.docker.internal"
            if not loopback and not docker_host_callback:
                return None
        if setting == "SHUFFLE_API_URL" and parsed.path not in {"", "/", "/api/v1"}:
            return None
        return value.rstrip("/")
    except ValueError:
        return None


async def dispatch_external_workflow(workflow: dict[str, Any], context: dict[str, Any],
                                     execution_id: int) -> dict[str, Any]:
    """Forward a safe workflow event to Shuffle through the durable outbox."""
    from .safety import ensure_shuffle_execution_approval, get_controls, record_shuffle_dispatch

    mode = workflow.get("mode")
    if mode not in {"shuffle_webhook", "shuffle_api"}:
        raise ValueError("unsupported_external_workflow_mode")
    controls = await asyncio.to_thread(get_controls)
    synthetic = bool(context.get("synthetic") or (context.get("alert") or {}).get("synthetic"))
    dry_run = bool(synthetic or controls["global_dry_run"] or workflow.get("dry_run_default", True))
    actor = context.get("_actor") or {"sub": None, "username": "SOAR workflow"}
    if controls["automation_paused"]:
        record_shuffle_dispatch(execution_id, actor, mode, "cancelled")
        return {"execution_id": execution_id, "status": "cancelled", "error": "automation_paused"}
    if dry_run:
        record_shuffle_dispatch(execution_id, actor, mode, "dry_run")
        return {"execution_id": execution_id, "status": "dry_run",
                "message": "Shuffle forwarding suppressed by dry-run policy"}

    definition = workflow.get("definition") or {}
    steps = definition.get("steps") or definition.get("actions") or []
    if any(isinstance(step, dict) and step.get("type", step.get("action")) in DESTRUCTIVE_STEPS for step in steps):
        record_shuffle_dispatch(execution_id, actor, mode, "rejected")
        return {"execution_id": execution_id, "status": "rejected",
                "error": "Remote workflows with declared destructive steps must use native mode so local approvals can gate dispatch"}

    if not SOAR_CALLBACK_SECRET:
        record_shuffle_dispatch(execution_id, actor, mode, "failed")
        return {"execution_id": execution_id, "status": "failed", "error": "SOAR_CALLBACK_SECRET is not configured"}
    callback_base = _safe_service_base(SOAR_PUBLIC_API_BASE_URL, "SOAR_PUBLIC_API_BASE_URL")
    if not callback_base:
        record_shuffle_dispatch(execution_id, actor, mode, "failed")
        return {"execution_id": execution_id, "status": "failed", "error": "SOAR_PUBLIC_API_BASE_URL must be configured with an HTTPS or loopback URL"}

    request_id = str(context.get("_request_id") or "")
    if not request_id:
        record_shuffle_dispatch(execution_id, actor, mode, "failed")
        return {"execution_id": execution_id, "status": "failed", "error": "execution request ID is missing"}
    # Shuffle owns the remote graph, so CyberCore cannot inspect every remote
    # node for side effects. Require a distinct local approver before any live
    # webhook/API forwarding, including workflows whose local definition looks benign.
    approval = ensure_shuffle_execution_approval(execution_id, workflow, context, actor)
    if approval["status"] == "pending":
        return {"execution_id": execution_id, "status": "waiting_approval",
                "approval_request_id": approval["request_id"],
                "message": "Live Shuffle forwarding waits for a second local approver"}
    if not approval["approved"]:
        record_shuffle_dispatch(execution_id, actor, mode, "rejected")
        return {"execution_id": execution_id, "status": "rejected",
                "error": "Shuffle forwarding has no approved local authorization"}
    payload = {
        "schema_version": "soar.event.v1",
        "request_id": request_id,
        "execution_id": execution_id,
        "workflow_id": workflow.get("id"),
        "mode": mode,
        "trigger": context.get("trigger") or {"type": context.get("trigger_type", "manual")},
        "alert": context.get("alert"),
        "actor": {"sub": actor.get("sub"), "username": actor.get("username")},
        "reason": str(context.get("reason") or "")[:1000],
        "synthetic": synthetic,
        "dry_run": False,
        "approved_by": [approval.get("approved_by")] if approval.get("approved_by") else [],
        "approval_ids": [approval["approval_id"]],
        "callback_url": f"{callback_base}/api/soar/callbacks/shuffle",
    }
    if mode == "shuffle_webhook":
        from .response_actions import dispatch_shuffle_action
        try:
            provider_status = await dispatch_shuffle_action(payload, request_id)
        except HTTPException as exc:
            if exc.status_code in {502, 504}:
                raise
            record_shuffle_dispatch(execution_id, actor, mode, "failed")
            return {"execution_id": execution_id, "status": "failed", "error": "shuffle_webhook_configuration_invalid"}
        status = "accepted" if provider_status in {200, 201, 202, 204} else "failed"
        record_shuffle_dispatch(execution_id, actor, mode, status)
        return {"execution_id": execution_id, "status": status, "provider": "shuffle_webhook"}

    api_base = _safe_service_base(SHUFFLE_API_URL, "SHUFFLE_API_URL")
    remote_workflow_id = workflow.get("shuffle_workflow_id")
    if (not api_base or not SHUFFLE_API_KEY or not isinstance(remote_workflow_id, str)
            or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", remote_workflow_id)):
        record_shuffle_dispatch(execution_id, actor, mode, "failed")
        return {"execution_id": execution_id, "status": "failed",
                "error": "Shuffle API URL, API key, and a valid remote workflow ID are required"}
    root = api_base.rstrip("/")
    api_root = root if root.endswith("/api/v1") else f"{root}/api/v1"
    headers = {"Authorization": f"Bearer {SHUFFLE_API_KEY}", "Content-Type": "application/json"}
    if SHUFFLE_ORG_ID:
        headers["Org-Id"] = SHUFFLE_ORG_ID
    async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
        try:
            started = await client.post(
                f"{api_root}/workflows/{quote(remote_workflow_id, safe='')}/execute",
                headers=headers,
                json={"execution_argument": json.dumps(payload, separators=(",", ":")), "start": ""},
            )
        except httpx.TimeoutException:
            raise RuntimeError("shuffle_api_timeout")
        except httpx.RequestError:
            raise RuntimeError("shuffle_api_unreachable")
        if started.status_code < 200 or started.status_code >= 300:
            raise RuntimeError("shuffle_api_rejected_execution")
        try:
            start_data = started.json()
        except ValueError as exc:
            raise RuntimeError("shuffle_api_invalid_response") from exc
        remote_execution_id = start_data.get("execution_id")
        authorization = start_data.get("authorization")
        if start_data.get("success") is not True or not isinstance(remote_execution_id, str) or not isinstance(authorization, str):
            raise RuntimeError("shuffle_api_invalid_response")
        status = "accepted"
        # A short bounded poll gives fast workflows a real completion state;
        # longer runs finish through the signed callback endpoint.
        for attempt in range(3):
            if attempt:
                await asyncio.sleep(1)
            try:
                result_response = await client.post(
                    f"{api_root}/streams/results", headers={"Content-Type": "application/json"},
                    json={"execution_id": remote_execution_id, "authorization": authorization},
                )
                if result_response.status_code < 200 or result_response.status_code >= 300:
                    continue
                result_data = result_response.json()
            except (httpx.RequestError, ValueError):
                continue
            remote_status = str(result_data.get("status", "")).upper()
            if remote_status in {"FINISHED", "COMPLETED", "SUCCESS"}:
                status = "completed"
                break
            if remote_status in {"ABORTED", "FAILED", "ERROR"}:
                status = "failed"
                break
            if remote_status in {"EXECUTING", "RUNNING"}:
                status = "running"
                break
    record_shuffle_dispatch(execution_id, actor, mode, status, remote_execution_id)
    return {"execution_id": execution_id, "status": status, "provider": "shuffle_api",
            "external_execution_id": remote_execution_id}
