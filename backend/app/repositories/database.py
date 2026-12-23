"""Database access for detection alerts, agents, and cases."""
import asyncio
from contextlib import contextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from collections import Counter
from copy import deepcopy
from functools import lru_cache
from pathlib import Path
import json
import hashlib
import os
import ntpath
import re
import time
import uuid
from threading import Lock
from typing import Any, Callable, Iterator, Optional, Sequence, TypeVar

from sqlalchemy import (
    Boolean,
    Integer,
    JSON,
    String,
    Text,
    and_,
    case,
    cast,
    create_engine,
    delete,
    false,
    func,
    inspect,
    insert,
    literal,
    literal_column,
    or_,
    select,
    text as sql_text,
    type_coerce,
    union_all,
)
from sqlalchemy.exc import DBAPIError, DataError, IntegrityError
from sqlalchemy.orm import Session, aliased, selectinload, sessionmaker, with_loader_criteria
from sqlalchemy import event as sqlalchemy_event
from sqlalchemy.dialects.postgresql import insert as postgresql_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from ..core.config import (
    ALERT_CREATED_WORKFLOWS_ENABLED,
    CASE_SLA_DUE_SOON_HOURS,
    CASE_SLA_TARGET_HOURS,
    DATABASE_URL,
    DETECTION_ENVIRONMENTS,
    EVENT_RETENTION_DAYS,
    SIMULATED_ATTACKS_ENABLED,
    TASK_SLA_DUE_SOON_HOURS,
    USING_DEFAULT_DATABASE,
)
from ..core.identity_directory import get_keycloak_assignment_directory
from ..ingestion.event_identity import repeated_indexes
from ..models.database_models import (
    Agent, ApplicationState, AuditLog, Base, Case, CaseClosureReview, CaseDetectionFeedback, CaseDetectionFeedbackAction, CaseEvidence, CaseNote, CaseSlaNotification, CaseTask,
    CaseTaskDetectionFollowUp, DetectionAlert, DetectionEvaluationRun, DetectionIncident, DetectionRuleState,
    DetectionRuleStateHistory, EntityRiskState, IngestedEvent,
    ProcessedEventKey, ProcessedQueueMessage, SavedSearchNotification, SoarExecution, SoarWorkflow, ThreatIntelFeedState,
    ThreatIntelIndicator, ThreatIntelLookup, ReportSchedule, alert_change_marker,
)
from ..models.soar_models import (SoarApproval, SoarConnector, SoarExecutionEvent, SoarOutbox,
                                  SoarResponseAction, SoarStepRun, SoarWebhookDelivery, SoarWorkflowVersion)
from ..services.attack_taxonomy import classify_attack
from ..services.entity_evidence_redaction import redact_evidence_payload, redact_sensitive_text
from ..services.search_fields import SEARCH_FIELD_DEFINITIONS
from ..services.telemetry_correlation import CORRELATION_COVERAGE_EVENT_LIMIT

if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL must be set before starting the backend.")

def _engine_options(url: str) -> dict[str, Any]:
    """Pool and timeout settings sized for the API's 40 request threads.

    The SQLAlchemy defaults (5 + 10 connections, 30 s pool wait) let the API
    run out of connections under dashboard polling plus the ingest worker, and
    a request then waits longer than the frontend's 15 s fetch timeout.
    """
    options: dict[str, Any] = {
        "echo": False,
        "future": True,
        "pool_pre_ping": True,
        "pool_recycle": 1800,
    }
    if not url.startswith("postgresql"):
        return options
    options.update(
        pool_size=int(os.getenv("DB_POOL_SIZE", "20")),
        max_overflow=int(os.getenv("DB_MAX_OVERFLOW", "10")),
        pool_timeout=float(os.getenv("DB_POOL_TIMEOUT_SECONDS", "10")),
    )
    # Server-side cap so one runaway query fails loudly instead of holding a
    # connection forever. Queries that already SET LOCAL their own
    # statement_timeout keep it. 0 disables the cap.
    statement_timeout_ms = int(os.getenv("DB_STATEMENT_TIMEOUT_MS", "60000"))
    if statement_timeout_ms > 0:
        options["connect_args"] = {
            "options": f"-c statement_timeout={statement_timeout_ms}"
        }
    return options


engine = create_engine(DATABASE_URL, **_engine_options(DATABASE_URL))
if USING_DEFAULT_DATABASE or (
    SIMULATED_ATTACKS_ENABLED and engine.dialect.name == "sqlite"
):
    Base.metadata.create_all(engine)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
_agent_scope: ContextVar[frozenset[str] | None] = ContextVar("agent_scope", default=None)


def set_agent_scope(agent_ids: set[str] | list[str] | None) -> Token:
    return _agent_scope.set(None if agent_ids is None else frozenset(str(value) for value in agent_ids))


def reset_agent_scope(token: Token) -> None:
    _agent_scope.reset(token)


def sees_all_agents() -> bool:
    """Whether the current request may see every agent, not only those its user owns."""
    return _agent_scope.get() is None


def get_agent_ids_for_owner(owner_user_id: str) -> set[str]:
    if not owner_user_id:
        return set()
    with SessionLocal() as session:
        return set(session.scalars(select(Agent.agent_id).where(Agent.owner_user_id == owner_user_id)).all())


@contextmanager
def owner_agent_scope(owner_user_id: str, *, sees_all_agents: bool) -> Iterator[None]:
    """Limit a background job run for a user to the agents that user may see."""
    token = set_agent_scope(
        None if sees_all_agents else get_agent_ids_for_owner(owner_user_id)
    )
    try:
        yield
    finally:
        reset_agent_scope(token)


async def refresh_agent_scope(owner_user_id: str) -> None:
    """Re-read ownership for a long-lived request. Does nothing for unscoped callers."""
    if _agent_scope.get() is None:
        return

    def owned() -> set[str]:
        # Runs in a copied context, so lifting the scope here affects only this
        # lookup. The old scope would hide agents the caller has just been given.
        _agent_scope.set(None)
        return get_agent_ids_for_owner(owner_user_id)

    set_agent_scope(await asyncio.to_thread(owned))


@sqlalchemy_event.listens_for(Session, "do_orm_execute")
def _apply_agent_ownership_scope(execute_state):
    if not execute_state.is_select:
        return
    scope = _agent_scope.get()
    if scope is None:
        return
    execute_state.statement = execute_state.statement.options(
        with_loader_criteria(IngestedEvent, IngestedEvent.agent_id.in_(scope), include_aliases=True),
        with_loader_criteria(DetectionAlert, DetectionAlert.agent_id.in_(scope), include_aliases=True),
        with_loader_criteria(Agent, Agent.agent_id.in_(scope), include_aliases=True),
        with_loader_criteria(
            DetectionIncident,
            DetectionIncident.id.in_(
                select(DetectionAlert.incident_id).where(
                    DetectionAlert.agent_id.in_(scope),
                    DetectionAlert.incident_id.is_not(None),
                )
            ),
            include_aliases=True,
        ),
    )

SEVERITY_LEVELS = {"low": 3, "medium": 6, "high": 10, "critical": 13}
_SEARCH_ATTACK_TYPE_TACTICS = {
    "recon": {"reconnaissance", "discovery"},
    "lateral_movement": {"lateral-movement"},
    "privilege_escalation": {"privilege-escalation"},
    "exfiltration": {"exfiltration"},
}
_DASHBOARD_STATE_KEY = "dashboard"
_SAVED_SEARCHES_STATE_KEY = "saved-searches"
_MAX_SAVED_SEARCHES_PER_USER = 500
_MAX_SCHEDULED_SEARCHES_PER_USER = 25
_SUPPRESSION_CACHE_TTL_SECONDS = 10.0
_suppression_cache_lock = Lock()
_suppression_cache_expiry = 0.0
_suppression_cache_records: list[dict[str, Any]] | None = None
_ALLOWED_SCHEDULE_INTERVALS = {5, 15, 30, 60, 240, 1440}
_SEED_PATH = Path(__file__).resolve().parents[1] / "data" / "mock_data.json"
_STATE_RESULT = TypeVar("_STATE_RESULT")
_ENTITY_RISK_HALF_LIFE_SECONDS = 6 * 60 * 60
_ENTITY_RISK_RETENTION_DAYS = 30
_MAX_ENTITY_RISK_STATES = 100_000
_INCIDENT_WINDOW_SECONDS = 10 * 60
_MAX_INCIDENT_TIMELINE_ENTRIES = 200
_MAX_INCIDENT_FINGERPRINTS = 2_000
_ATTACK_V14_DATA_PATH = (
    Path(__file__).resolve().parents[1] / "data" / "attack_v14_techniques.json"
)
_ATTACKER_DETECTION_STATE_KEY = "attacker-detection"
_IDENTITY_ROLE_WRITE_LOCK_KEY = "identity-role-write-lock"
_IDENTITY_ROLE_WRITE_LOCK_TIMEOUT_SECONDS = 5.0
_identity_role_write_process_lock = Lock()


class IdentityRoleWriteLockTimeout(RuntimeError):
    """Raised when an admin role-write lock cannot be acquired promptly."""


_ATTACKER_DETECTION_DEFAULT = {
    "mitigations": {},
    "approvals": {},
    "events": [],
    "seenAlertIds": [],
}


class IncidentCaseConflict(ValueError):
    """An incident contains alerts that are already assigned to another case."""


class CaseAlertConflict(ValueError):
    """One or more selected alerts are already assigned to a case."""


def _seed_application_state() -> dict:
    """Load the bundled demo content once as initial persisted application data."""
    seed = json.loads(_SEED_PATH.read_text(encoding="utf-8"))
    seed["blocklist"] = []
    return seed


def _decode_application_state(payload: dict) -> dict:
    state = deepcopy(payload)
    state["blocklist"] = set(state.get("blocklist", []))
    return state


def _encode_application_state(state: dict) -> dict:
    payload = deepcopy(state)
    payload["blocklist"] = sorted(payload.get("blocklist", set()))
    return payload


def get_application_state() -> dict:
    """Read the persisted dashboard document, creating its initial seed once."""
    with SessionLocal() as session:
        row = session.get(ApplicationState, _DASHBOARD_STATE_KEY)
        if row is not None:
            return _decode_application_state(row.payload)
        row = ApplicationState(
            state_key=_DASHBOARD_STATE_KEY,
            payload=_seed_application_state(),
        )
        session.add(row)
        try:
            session.commit()
            return _decode_application_state(row.payload)
        except IntegrityError:
            # Another API worker may initialize the row at the same time.
            session.rollback()
            row = session.get(ApplicationState, _DASHBOARD_STATE_KEY)
            if row is None:
                raise
            return _decode_application_state(row.payload)


def update_application_state(
    update: Callable[[dict], _STATE_RESULT],
    *,
    audit: dict[str, Any] | None = None,
) -> _STATE_RESULT:
    """Apply one serialized state change and commit it to PostgreSQL."""
    with SessionLocal() as session:
        row = session.scalar(
            select(ApplicationState)
            .where(ApplicationState.state_key == _DASHBOARD_STATE_KEY)
            .with_for_update()
        )
        if row is None:
            row = ApplicationState(
                state_key=_DASHBOARD_STATE_KEY,
                payload=_seed_application_state(),
            )
            session.add(row)
            try:
                session.flush()
            except IntegrityError:
                # A concurrent first request initialized the state row.
                session.rollback()
                row = session.scalar(
                    select(ApplicationState)
                    .where(ApplicationState.state_key == _DASHBOARD_STATE_KEY)
                    .with_for_update()
                )
                if row is None:
                    raise
        state = _decode_application_state(row.payload)
        result = update(state)
        row.payload = _encode_application_state(state)
        if audit is not None:
            _record_audit(
                session,
                audit["entity_type"],
                audit["entity_id"],
                audit["action"],
                audit["actor"],
                audit["details"],
            )
        session.commit()
        return result


def list_saved_searches(owner_sub: str) -> list[dict[str, Any]]:
    with SessionLocal() as session:
        row = session.get(ApplicationState, _SAVED_SEARCHES_STATE_KEY)
        if row is None:
            return []
        items = row.payload.get("items", []) if isinstance(row.payload, dict) else []
        return [
            deepcopy(item)
            for item in items
            if isinstance(item, dict) and item.get("owner_sub") == owner_sub
        ]


def pause_user_schedules(owner_sub: str) -> dict[str, int]:
    with SessionLocal() as session:
        saved_search_count = 0
        row = session.get(ApplicationState, _SAVED_SEARCHES_STATE_KEY)
        if row is not None:
            payload = row.payload if isinstance(row.payload, dict) else {}
            items = deepcopy(payload.get("items", []))
            if not isinstance(items, list):
                raise ValueError("saved-search state is malformed")
            for item in items:
                if not isinstance(item, dict) or item.get("owner_sub") != owner_sub:
                    continue
                schedule = item.get("schedule")
                if not isinstance(schedule, dict) or schedule.get("enabled") is not True:
                    continue
                schedule["enabled"] = False
                schedule["next_run_at"] = None
                schedule["pause_reason"] = "owner_disabled"
                saved_search_count += 1
            row.payload = {"items": items}

        report_schedules = session.scalars(
            select(ReportSchedule).where(
                ReportSchedule.owner_sub == owner_sub,
                ReportSchedule.enabled.is_(True),
            )
        ).all()
        for schedule in report_schedules:
            schedule.enabled = False
            schedule.claimed_at = None
            schedule.pause_reason = "Schedule paused: owner is disabled"

        session.commit()
        return {
            "saved_searches": saved_search_count,
            "report_schedules": len(report_schedules),
        }


def save_saved_search(
    owner_sub: str,
    name: str,
    query: str | dict[str, Any],
    schedule: Optional[dict[str, Any]] = None,
    actor: Optional[dict[str, Any]] = None,
    description: Optional[str] = None,
) -> dict[str, Any]:
    with SessionLocal() as session:
        row = session.scalar(
            select(ApplicationState)
            .where(ApplicationState.state_key == _SAVED_SEARCHES_STATE_KEY)
            .with_for_update()
        )
        if row is None:
            row = ApplicationState(
                state_key=_SAVED_SEARCHES_STATE_KEY,
                payload={"items": []},
            )
            session.add(row)
            try:
                session.flush()
            except IntegrityError:
                session.rollback()
                row = session.scalar(
                    select(ApplicationState)
                    .where(ApplicationState.state_key == _SAVED_SEARCHES_STATE_KEY)
                    .with_for_update()
                )
                if row is None:
                    raise

        payload = row.payload if isinstance(row.payload, dict) else {}
        items = payload.get("items", [])
        if not isinstance(items, list):
            raise ValueError("saved-search state is malformed")
        owner_search_count = sum(
            isinstance(item, dict) and item.get("owner_sub") == owner_sub
            for item in items
        )
        if owner_search_count >= _MAX_SAVED_SEARCHES_PER_USER:
            raise ValueError(
                f"Each user can save at most {_MAX_SAVED_SEARCHES_PER_USER} searches"
            )
        schedule_state = {
            "enabled": False,
            "interval_minutes": 15,
            "threshold": 1,
            "next_run_at": None,
            "last_run_at": None,
            "last_run_status": None,
            "failure_count": 0,
            "last_breached": False,
            "last_notification_at": None,
        }
        if schedule:
            schedule_state.update(deepcopy(schedule))
        if schedule_state["enabled"]:
            if schedule_state["interval_minutes"] not in _ALLOWED_SCHEDULE_INTERVALS:
                raise ValueError(
                    "Schedule interval must be one of 5, 15, 30, 60, 240, or 1440 minutes"
                )
            scheduled_count = sum(
                isinstance(item, dict)
                and item.get("owner_sub") == owner_sub
                and (item.get("schedule") or {}).get("enabled") is True
                for item in items
            )
            if scheduled_count >= _MAX_SCHEDULED_SEARCHES_PER_USER:
                raise ValueError(
                    f"Each user can schedule at most {_MAX_SCHEDULED_SEARCHES_PER_USER} searches"
                )
            schedule_state["next_run_at"] = (
                datetime.now(timezone.utc)
                + timedelta(minutes=schedule_state["interval_minutes"])
            ).isoformat()
        record = {
            "id": uuid.uuid4().hex,
            "owner_sub": owner_sub,
            "name": name,
            "query": deepcopy(query),
            "description": description,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "schedule": schedule_state,
        }
        row.payload = {"items": [record, *items]}
        _record_audit(
            session,
            "saved_search",
            record["id"],
            "saved_search_created",
            actor or {"sub": owner_sub},
            {"name": name, "scheduled": bool(record["schedule"]["enabled"])},
        )
        session.commit()
        return deepcopy(record)


def update_saved_search(
    owner_sub: str,
    search_id: str,
    updates: dict[str, Any],
    actor: dict[str, Any],
) -> Optional[dict[str, Any]]:
    with SessionLocal() as session:
        row = session.scalar(
            select(ApplicationState)
            .where(ApplicationState.state_key == _SAVED_SEARCHES_STATE_KEY)
            .with_for_update()
        )
        if row is None or not isinstance(row.payload, dict):
            return None
        items = deepcopy(row.payload.get("items", []))
        if not isinstance(items, list):
            raise ValueError("saved-search state is malformed")
        record = next(
            (
                item for item in items
                if isinstance(item, dict)
                and item.get("id") == search_id
                and item.get("owner_sub") == owner_sub
            ),
            None,
        )
        if record is None:
            return None
        if "name" in updates:
            record["name"] = updates["name"]
        if "query" in updates:
            record["query"] = deepcopy(updates["query"])
        if "description" in updates:
            record["description"] = updates["description"]
        if "schedule" in updates:
            prior_schedule = record.get("schedule", {})
            schedule = deepcopy(updates["schedule"])
            if schedule.get("interval_minutes") not in _ALLOWED_SCHEDULE_INTERVALS:
                raise ValueError(
                    "Schedule interval must be one of 5, 15, 30, 60, 240, or 1440 minutes"
                )
            if schedule.get("enabled") and not prior_schedule.get("enabled"):
                scheduled_count = sum(
                    isinstance(item, dict)
                    and item.get("id") != search_id
                    and item.get("owner_sub") == owner_sub
                    and (item.get("schedule") or {}).get("enabled") is True
                    for item in items
                )
                if scheduled_count >= _MAX_SCHEDULED_SEARCHES_PER_USER:
                    raise ValueError(
                        f"Each user can schedule at most {_MAX_SCHEDULED_SEARCHES_PER_USER} searches"
                    )
            schedule.update({
                "last_run_at": prior_schedule.get("last_run_at"),
                "last_run_status": prior_schedule.get("last_run_status"),
                "failure_count": prior_schedule.get("failure_count", 0),
                "last_breached": prior_schedule.get("last_breached", False),
                "last_notification_at": prior_schedule.get("last_notification_at"),
            })
            if schedule.get("enabled"):
                schedule.pop("pause_reason", None)
            else:
                schedule["pause_reason"] = (
                    schedule.get("pause_reason")
                    or prior_schedule.get("pause_reason")
                )
            schedule["next_run_at"] = (
                (datetime.now(timezone.utc) + timedelta(
                    minutes=schedule["interval_minutes"]
                )).isoformat()
                if schedule["enabled"] else None
            )
            record["schedule"] = schedule
        row.payload = {"items": items}
        _record_audit(
            session,
            "saved_search",
            search_id,
            "saved_search_updated",
            actor,
            {
                "fields": sorted(updates),
                "scheduled": bool(record.get("schedule", {}).get("enabled")),
            },
        )
        session.commit()
        return deepcopy(record)


def delete_saved_search(
    owner_sub: str,
    search_id: str,
    actor: dict[str, Any],
) -> bool:
    with SessionLocal() as session:
        row = session.scalar(
            select(ApplicationState)
            .where(ApplicationState.state_key == _SAVED_SEARCHES_STATE_KEY)
            .with_for_update()
        )
        if row is None or not isinstance(row.payload, dict):
            return False
        items = deepcopy(row.payload.get("items", []))
        if not isinstance(items, list):
            raise ValueError("saved-search state is malformed")
        record = next(
            (
                item for item in items
                if isinstance(item, dict)
                and item.get("id") == search_id
                and item.get("owner_sub") == owner_sub
            ),
            None,
        )
        if record is None:
            return False
        row.payload = {
            "items": [
                item for item in items
                if not (
                    isinstance(item, dict)
                    and item.get("id") == search_id
                    and item.get("owner_sub") == owner_sub
                )
            ]
        }
        session.execute(
            delete(SavedSearchNotification).where(
                SavedSearchNotification.owner_sub == owner_sub,
                SavedSearchNotification.saved_search_id == search_id,
            )
        )
        _record_audit(
            session,
            "saved_search",
            search_id,
            "saved_search_deleted",
            actor,
            {"name": record.get("name", "")},
        )
        session.commit()
        return True


def claim_due_saved_searches(
    now: Optional[datetime] = None,
    limit: int = 10,
) -> list[dict[str, Any]]:
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    with SessionLocal() as session:
        row = session.scalar(
            select(ApplicationState)
            .where(ApplicationState.state_key == _SAVED_SEARCHES_STATE_KEY)
            .with_for_update()
        )
        if row is None or not isinstance(row.payload, dict):
            return []
        items = deepcopy(row.payload.get("items", []))
        claimed = []
        for item in items:
            if not isinstance(item, dict):
                continue
            schedule = item.get("schedule")
            if not isinstance(schedule, dict) or not schedule.get("enabled"):
                continue
            due = schedule.get("next_run_at")
            try:
                due_at = datetime.fromisoformat(due.replace("Z", "+00:00"))
            except (AttributeError, ValueError):
                continue
            if due_at.tzinfo is None:
                due_at = due_at.replace(tzinfo=timezone.utc)
            claim_until = schedule.get("claim_until")
            try:
                claim_expired_at = datetime.fromisoformat(
                    claim_until.replace("Z", "+00:00")
                )
                if claim_expired_at.tzinfo is None:
                    claim_expired_at = claim_expired_at.replace(tzinfo=timezone.utc)
            except (AttributeError, ValueError):
                claim_expired_at = None
            if due_at > current and not (
                schedule.get("last_run_status") == "running"
                and claim_expired_at is not None
                and claim_expired_at <= current
            ):
                continue
            schedule["last_run_status"] = "running"
            schedule["claim_until"] = (current + timedelta(minutes=5)).isoformat()
            schedule["next_run_at"] = (
                current + timedelta(minutes=schedule.get("interval_minutes", 15))
            ).isoformat()
            claimed.append(deepcopy(item))
            if len(claimed) >= max(1, min(limit, 50)):
                break
        if claimed:
            row.payload = {"items": items}
            session.commit()
        return claimed


def complete_scheduled_search(
    search_id: str,
    owner_sub: str,
    *,
    result_count: Optional[int],
    error: Optional[str] = None,
    now: Optional[datetime] = None,
    cooldown_minutes: int = 60,
) -> Optional[dict[str, Any]]:
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    with SessionLocal() as session:
        row = session.scalar(
            select(ApplicationState)
            .where(ApplicationState.state_key == _SAVED_SEARCHES_STATE_KEY)
            .with_for_update()
        )
        if row is None or not isinstance(row.payload, dict):
            return None
        items = deepcopy(row.payload.get("items", []))
        record = next(
            (
                item for item in items
                if isinstance(item, dict)
                and item.get("id") == search_id
                and item.get("owner_sub") == owner_sub
            ),
            None,
        )
        if record is None:
            return None
        schedule = record.get("schedule")
        if not isinstance(schedule, dict):
            return None
        schedule["last_run_at"] = current.isoformat()
        schedule.pop("claim_until", None)
        if error is not None:
            failures = min(int(schedule.get("failure_count", 0)) + 1, 10)
            schedule["failure_count"] = failures
            schedule["last_run_status"] = "failed"
            delay = min(schedule.get("interval_minutes", 15) * (2 ** failures), 1440)
            schedule["next_run_at"] = (current + timedelta(minutes=delay)).isoformat()
            status = "failed"
        else:
            schedule["failure_count"] = 0
            schedule["last_run_status"] = "success"
            schedule["next_run_at"] = (
                current + timedelta(minutes=schedule.get("interval_minutes", 15))
            ).isoformat()
            threshold = int(schedule.get("threshold", 1))
            breached = bool(result_count is not None and result_count >= threshold)
            last_notification = schedule.get("last_notification_at")
            try:
                last_notification_at = datetime.fromisoformat(
                    last_notification.replace("Z", "+00:00")
                )
                if last_notification_at.tzinfo is None:
                    last_notification_at = last_notification_at.replace(tzinfo=timezone.utc)
            except (AttributeError, ValueError):
                last_notification_at = None
            cooled_down = (
                last_notification_at is None
                or current - last_notification_at >= timedelta(minutes=cooldown_minutes)
            )
            should_notify = breached and (
                not schedule.get("last_breached", False) or cooled_down
            )
            schedule["last_breached"] = breached
            if should_notify:
                session.add(SavedSearchNotification(
                    id=uuid.uuid4().hex,
                    owner_sub=owner_sub,
                    saved_search_id=search_id,
                    search_name=record.get("name", "Saved search"),
                    result_count=result_count or 0,
                    threshold=threshold,
                    created_at=current,
                ))
                schedule["last_notification_at"] = current.isoformat()
            status = "success"
        row.payload = {"items": items}
        _record_audit(
            session,
            "saved_search",
            search_id,
            "saved_search_scheduled_run",
            {"sub": "system:saved-search-scheduler", "preferred_username": "saved-search-scheduler"},
            {
                "owner_sub": owner_sub,
                "outcome": status,
                "result_count": result_count,
                "error": error[:256] if error else None,
            },
        )
        session.commit()
        return deepcopy(record)


def list_saved_search_notifications(owner_sub: str, limit: int = 50) -> list[dict[str, Any]]:
    with SessionLocal() as session:
        rows = session.scalars(
            select(SavedSearchNotification)
            .where(SavedSearchNotification.owner_sub == owner_sub)
            .order_by(SavedSearchNotification.created_at.desc())
            .limit(max(1, min(limit, 100)))
        ).all()
        return [
            {
                "id": item.id,
                "saved_search_id": item.saved_search_id,
                "search_name": item.search_name,
                "result_count": item.result_count,
                "threshold": item.threshold,
                "created_at": item.created_at.isoformat(),
                "read_at": item.read_at.isoformat() if item.read_at else None,
            }
            for item in rows
        ]


def mark_saved_search_notification_read(
    owner_sub: str,
    notification_id: str,
) -> bool:
    with SessionLocal() as session:
        item = session.scalar(
            select(SavedSearchNotification)
            .where(
                SavedSearchNotification.id == notification_id,
                SavedSearchNotification.owner_sub == owner_sub,
            )
            .with_for_update()
        )
        if item is None:
            return False
        if item.read_at is None:
            item.read_at = datetime.now(timezone.utc)
            session.commit()
        return True


def mark_all_saved_search_notifications_read(owner_sub: str) -> int:
    with SessionLocal() as session:
        now = datetime.now(timezone.utc)
        result = session.query(SavedSearchNotification).filter(
            SavedSearchNotification.owner_sub == owner_sub,
            SavedSearchNotification.read_at.is_(None),
        ).update(
            {SavedSearchNotification.read_at: now},
            synchronize_session=False,
        )
        if result:
            session.commit()
        return int(result)


def get_attacker_detection_state() -> dict:
    """Read persisted attacker-response state without creating a row."""
    with SessionLocal() as session:
        row = session.get(ApplicationState, _ATTACKER_DETECTION_STATE_KEY)
        if row is None:
            return deepcopy(_ATTACKER_DETECTION_DEFAULT)
        return deepcopy(row.payload or _ATTACKER_DETECTION_DEFAULT)


def update_attacker_detection_state(
    update: Callable[[dict], _STATE_RESULT],
) -> _STATE_RESULT:
    """Apply one serialized attacker-response state change."""
    try:
        with SessionLocal() as session:
            row = session.scalar(
                select(ApplicationState)
                .where(ApplicationState.state_key == _ATTACKER_DETECTION_STATE_KEY)
                .with_for_update()
            )
            if row is None:
                row = ApplicationState(
                    state_key=_ATTACKER_DETECTION_STATE_KEY,
                    payload=deepcopy(_ATTACKER_DETECTION_DEFAULT),
                )
                session.add(row)
                session.flush()
            state = deepcopy(row.payload or _ATTACKER_DETECTION_DEFAULT)
            result = update(state)
            row.payload = state
            session.commit()
            return deepcopy(result)
    except IntegrityError:
        # If two first writes race, the winner created the state row; apply the
        # losing update against that row instead of losing analyst input.
        with SessionLocal() as session:
            row = session.scalar(
                select(ApplicationState)
                .where(ApplicationState.state_key == _ATTACKER_DETECTION_STATE_KEY)
                .with_for_update()
            )
            if row is None:
                raise
            state = deepcopy(row.payload or _ATTACKER_DETECTION_DEFAULT)
            result = update(state)
            row.payload = state
            session.commit()
            return deepcopy(result)


def _severity(level: int) -> str:
    if level >= 12:
        return "critical"
    if level >= 8:
        return "high"
    if level >= 5:
        return "medium"
    return "low"


def _case_number(case_id: str) -> Optional[int]:
    prefix, separator, number = case_id.partition("-")
    if prefix != "C" or not separator or not number.isdecimal():
        return None
    value = int(number)
    return value if value > 0 else None


def _serialize_case_alert(alert: DetectionAlert) -> dict:
    matched_fields = alert.matched_fields or {}
    matched_events = alert.matched_events or []
    latest_event = next(
        (event for event in reversed(matched_events) if isinstance(event, dict)),
        {},
    )
    source_ip = alert.source_ip or latest_event.get("source_ip") or next((
        matched_fields.get(key) for key in (
            "source_ip", "src_ip", "SourceIp", "SourceAddress",
            "SourceNetworkAddress", "IpAddress",
        ) if matched_fields.get(key)
    ), None)
    target_ip = next((value for value in (
        latest_event.get("target_ip"), matched_fields.get("destination_ip"),
        matched_fields.get("dst_ip"), matched_fields.get("DestinationIp"),
        matched_fields.get("DestinationAddress"), latest_event.get("host_ip"),
        matched_fields.get("host_ip"),
    ) if value), None)
    return {
        "id": str(alert.id),
        "occurrence_count": alert.occurrence_count,
        "first_seen": _as_utc(alert.first_seen).isoformat(),
        "last_seen": _as_utc(alert.ts).isoformat(),
        "rule_id": alert.rule_id,
        "mitre_technique": alert.mitre_technique,
        "title": alert.description,
        "status": alert.status,
        "severity": _severity(alert.level),
        "createdAt": alert.ts.isoformat(),
        "hostname": alert.hostname or latest_event.get("hostname"),
        "source_ip": source_ip,
        "target_ip": target_ip,
        "event_id": alert.event_id or latest_event.get("event_id") or latest_event.get("EventID"),
        "source": latest_event.get("source_type") or latest_event.get("source"),
    }


def _serialize_case(case: Case) -> dict:
    opened = case.created_at
    if opened.tzinfo is not None:
        opened = opened.astimezone(timezone.utc)
    owner_sub = case.owner_sub
    return {
        "id": f"C-{case.id:03d}",
        "title": case.title,
        "summary": case.log or "",
        "owner": case.owner,
        "ownerSub": owner_sub,
        "ownerType": "user" if owner_sub else "unassigned" if case.owner == "Unassigned" else "team",
        "status": case.status,
        "severity": _severity(case.level),
        "openedAt": opened.isoformat(),
        "opened": opened.date().isoformat(),
        "recoveryChecklist": case.recovery_checklist or [],
        "closureReview": _serialize_case_closure_review(case.closure_review),
        "notes": [
            {
                "text": note.content,
                "author": note.author,
                "createdAt": note.created_at.isoformat(),
            }
            for note in sorted(
                case.notes,
                key=lambda item: (item.created_at, item.id),
                reverse=True,
            )
        ],
        "alerts": [
            _serialize_case_alert(alert)
            for alert in sorted(case.alerts, key=lambda item: item.id, reverse=True)
        ],
        "evidence": [
            {
                "id": evidence.id,
                "title": evidence.title,
                "uri": evidence.uri,
                "description": evidence.description,
                "createdBy": evidence.created_by_username,
                "createdAt": evidence.created_at.isoformat(),
            }
            for evidence in sorted(
                case.evidence,
                key=lambda item: (item.created_at, item.id),
                reverse=True,
            )
        ],
    }


def _serialize_case_closure_review(
    review: Optional[CaseClosureReview],
) -> Optional[dict[str, Any]]:
    if review is None:
        return None
    return {
        "outcome": review.outcome,
        "rootCause": review.root_cause,
        "impact": review.impact,
        "resolution": review.resolution,
        "lessonsLearned": review.lessons_learned,
        "updatedAt": _as_utc(review.updated_at).isoformat() if review.updated_at else None,
        "updatedBy": review.updated_by_username,
        "closedAt": _as_utc(review.closed_at).isoformat() if review.closed_at else None,
        "closedBy": review.closed_by_username,
    }


def _serialize_alert(
    alert: DetectionAlert,
    *,
    include_event_details: bool = True,
) -> dict:
    intel_matches = alert.threat_intel_matches or []
    matched_fields = alert.matched_fields or {}
    matched_events = alert.matched_events or []
    latest_event = next(
        (event for event in reversed(matched_events) if isinstance(event, dict)),
        {},
    )
    attack = classify_attack(
        description=alert.description,
        mitre_technique=alert.mitre_technique,
        evidence=alert.log,
    )
    source_ip = alert.source_ip or latest_event.get("source_ip")
    if not source_ip:
        source_ip = next((matched_fields.get(key) for key in (
            "source_ip", "src_ip", "SourceIp", "SourceAddress", "SourceNetworkAddress", "IpAddress"
        ) if matched_fields.get(key)), None)
    target_ip = next((value for value in (
        latest_event.get("target_ip"), matched_fields.get("destination_ip"),
        matched_fields.get("dst_ip"), matched_fields.get("DestinationIp"),
        matched_fields.get("DestinationAddress"), matched_fields.get("host_ip"),
        latest_event.get("host_ip"),
    ) if value), None)
    serialized = {
        "id": alert.id,
        "ts": alert.ts,
        "first_seen": alert.first_seen,
        "last_seen": alert.ts,
        "occurrence_count": alert.occurrence_count,
        "agent_id": alert.agent_id,
        "hostname": alert.hostname,
        "rule_id": alert.rule_id,
        "level": alert.level,
        "status": alert.status,
        "description": alert.description,
        "attack_type": attack["attack_type"],
        "attack_category": attack["attack_category"],
        "attack_tool": attack["attack_tool"],
        "source_ip": source_ip,
        "synthetic": alert.synthetic,
        "user_name": alert.user_name,
        "case_id": f"C-{alert.case_id:03d}" if alert.case_id else None,
        "incident_id": alert.incident_id,
        "risk_scores": alert.risk_scores or {},
        "threat_intel_matches": intel_matches,
        "threat_intel_confidence": max(
            (int(match.get("confidence", 0)) for match in intel_matches),
            default=None,
        ),
        "mitre_technique": alert.mitre_technique,
        "target_ip": target_ip,
        "confidence": alert.confidence,
    }
    if include_event_details:
        serialized.update({
            "log": alert.log,
            "event_id": alert.event_id,
            "matched_fields": matched_fields,
            "matched_events": matched_events,
            "source": latest_event.get("source_type") or latest_event.get("source"),
        })
    return serialized


def _serialize_incident(incident: DetectionIncident) -> dict:
    timeline = incident.event_timeline or []
    techniques = _attack_v14_techniques()
    mitre_chain = []
    for entry in timeline:
        for technique_id in entry.get("mitre_techniques", []):
            technique = techniques.get(technique_id, {})
            mitre_chain.append(
                {
                    "alert_id": entry.get("alert_id"),
                    "timestamp": entry.get("timestamp"),
                    "technique_id": technique_id,
                    "technique_name": technique.get("name"),
                    "tactics": technique.get("tactics", []),
                }
            )
    return {
        "id": incident.id,
        "title": incident.title,
        "hostname": incident.hostname,
        "status": incident.status,
        "severity": _severity(incident.level),
        "level": incident.level,
        "risk_score": round(incident.risk_score, 2),
        "started_at": _as_utc(incident.started_at).isoformat(),
        "last_seen": _as_utc(incident.last_seen).isoformat(),
        "synthetic": bool(incident.synthetic),
        "alert_count": incident.alert_count,
        "alerts": [
            {
                "id": entry.get("alert_id"),
                "rule_id": entry.get("rule_id"),
                "title": entry.get("title"),
                "timestamp": entry.get("timestamp"),
            }
            for entry in timeline
        ],
        "entities": incident.entities or {},
        "mitre_techniques": incident.mitre_techniques or [],
        "mitre_chain": mitre_chain,
        "timeline": timeline,
        "case_id": f"C-{incident.case_id:03d}" if incident.case_id else None,
    }


@lru_cache(maxsize=1)
def _attack_v14_techniques() -> dict[str, dict[str, Any]]:
    try:
        data = json.loads(_ATTACK_V14_DATA_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RuntimeError(
            f"could not load ATT&CK v14 technique metadata: {_ATTACK_V14_DATA_PATH}"
        ) from exc
    if (
        not isinstance(data, dict)
        or data.get("version") != "14"
        or data.get("release") != "14.1"
        or not isinstance(data.get("techniques"), list)
    ):
        raise RuntimeError(
            f"invalid ATT&CK v14.1 technique metadata: {_ATTACK_V14_DATA_PATH}"
        )
    return {
        item["id"]: {
            "name": item.get("name"),
            "tactics": item.get("tactics", []),
        }
        for item in data["techniques"]
        if isinstance(item, dict)
        and isinstance(item.get("id"), str)
        and isinstance(item.get("tactics", []), list)
    }


def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _entity_risk_values(alert: DetectionAlert) -> list[tuple[str, str]]:
    entities = [("host", alert.hostname)]
    if alert.user_name:
        entities.append(("user", alert.user_name))
    if alert.source_ip:
        entities.append(("source_ip", alert.source_ip))
    return [
        (entity_type, value[:256].casefold())
        for entity_type, value in entities
        if value and value.strip()
    ]


# When each event fired an alert, and at what level.
_Firings = list[tuple[datetime, int]]


def _is_repeated_alert(session, alert: DetectionAlert) -> bool:
    return session.scalar(
        select(DetectionAlert.id)
        .where(
            DetectionAlert.id != alert.id,
            DetectionAlert.hostname == alert.hostname,
            DetectionAlert.ts == alert.ts,
            DetectionAlert.rule_id == alert.rule_id,
            DetectionAlert.level == alert.level,
            DetectionAlert.event_id == alert.event_id,
            DetectionAlert.source_ip == alert.source_ip,
            DetectionAlert.user_name == alert.user_name,
            DetectionAlert.log == alert.log,
            DetectionAlert.synthetic.is_(bool(alert.synthetic)),
        )
        .limit(1)
    ) is not None


def _lock_entity_risk_states(
    session, wanted: dict[tuple[str, str, bool], datetime], observed_at: datetime
) -> dict[tuple[str, str, bool], EntityRiskState]:
    """Lock the risk rows of ``wanted``, adding those that do not exist yet.

    One source can attack hosts handled by different workers. All of them lock rows
    in the same order, so none waits for a row while holding one the other needs.
    """
    identity = (
        EntityRiskState.entity_type, EntityRiskState.entity_value, EntityRiskState.synthetic
    )
    if not wanted:
        return {}
    matches = or_(*(
        and_(
            EntityRiskState.entity_type == entity_type,
            EntityRiskState.synthetic.is_(synthetic),
            EntityRiskState.entity_value.in_(sorted(
                value for kind, value, flag in wanted if (kind, flag) == (entity_type, synthetic)
            )),
        )
        for entity_type, synthetic in sorted({(kind, flag) for kind, _value, flag in wanted})
    ))
    insert_state = (
        postgresql_insert(EntityRiskState)
        if session.get_bind().dialect.name == "postgresql"
        else sqlite_insert(EntityRiskState)
    )
    while True:
        existing = {tuple(row) for row in session.execute(select(*identity).where(matches))}
        missing = sorted(set(wanted) - existing)
        if missing:
            session.execute(
                insert_state.values([
                    {
                        "entity_type": entity_type,
                        "entity_value": value,
                        "synthetic": synthetic,
                        "risk_score": 0.0,
                        "last_seen": wanted[(entity_type, value, synthetic)],
                        "updated_at": observed_at,
                    }
                    for entity_type, value, synthetic in missing
                ]).on_conflict_do_nothing()
            )
        states = {
            (state.entity_type, state.entity_value, bool(state.synthetic)): state
            for state in session.scalars(
                select(EntityRiskState).where(matches).order_by(*identity)
                .with_for_update().execution_options(populate_existing=True)
            )
        }
        # The cleanup job may delete an old row just before it is locked.
        if len(states) == len(wanted):
            return states


def _update_entity_risks(session, saved: list[tuple[DetectionAlert, _Firings]]) -> None:
    """Add each firing to the risk of the alert's host, user and source address."""
    observed_at = datetime.now(timezone.utc)
    repeated = {alert.id for alert, _firings in saved if _is_repeated_alert(session, alert)}
    wanted: dict[tuple[str, str, bool], datetime] = {}
    for alert, firings in saved:
        if alert.id not in repeated:
            for entity_type, value in _entity_risk_values(alert):
                wanted.setdefault((entity_type, value, bool(alert.synthetic)), firings[0][0])
    states = _lock_entity_risk_states(session, wanted, observed_at)
    for alert, firings in saved:
        scores = {}
        for entity_type, value in _entity_risk_values(alert):
            state = states.get((entity_type, value, bool(alert.synthetic)))
            if alert.id not in repeated:
                for event_time, level in firings:
                    contribution = min(30.0, max(1.0, float(level * 2)))
                    _accumulate_entity_risk(state, event_time, contribution, observed_at)
            elif state is None:
                state = session.scalar(select(EntityRiskState).where(
                    EntityRiskState.entity_type == entity_type,
                    EntityRiskState.entity_value == value,
                    EntityRiskState.synthetic.is_(bool(alert.synthetic)),
                ))
            if state is not None:
                scores[entity_type] = round(state.risk_score, 2)
        alert.risk_scores = scores


def _accumulate_entity_risk(
    state: EntityRiskState,
    event_time: datetime,
    contribution: float,
    observed_at: datetime,
) -> float:
    previous_time = _as_utc(state.last_seen)
    elapsed = (event_time - previous_time).total_seconds()
    if elapsed >= 0:
        state.risk_score = state.risk_score * (
            2 ** (-elapsed / _ENTITY_RISK_HALF_LIFE_SECONDS)
        ) + contribution
        state.last_seen = event_time
    else:
        state.risk_score += contribution * (
            2 ** (elapsed / _ENTITY_RISK_HALF_LIFE_SECONDS)
        )
    state.risk_score = min(100.0, state.risk_score)
    state.updated_at = observed_at
    return state.risk_score


def _incident_fingerprint(alert: DetectionAlert) -> str:
    if alert.aggregation_key and alert.aggregation_bucket:
        identity = {
            "aggregation_bucket": _as_utc(alert.aggregation_bucket).isoformat(),
            "aggregation_key": alert.aggregation_key,
        }
        return hashlib.sha256(
            json.dumps(identity, sort_keys=True, ensure_ascii=True).encode("utf-8")
        ).hexdigest()
    identity = {
        "event_id": alert.event_id or "",
        "hostname": alert.hostname.casefold(),
        "level": alert.level,
        "log": alert.log or "",
        "rule_id": alert.rule_id,
        "source_ip": alert.source_ip or "",
        "synthetic": bool(alert.synthetic),
        "ts": _as_utc(alert.ts).isoformat(),
        "user_name": (alert.user_name or "").casefold(),
    }
    return hashlib.sha256(
        json.dumps(identity, sort_keys=True, ensure_ascii=True).encode("utf-8")
    ).hexdigest()


def _incident_timeline_entry(alert: DetectionAlert, fingerprint: str) -> dict[str, Any]:
    evidence = alert.log or ""
    technique_values = set()
    for match in re.findall(r"MITRE=([A-Za-z0-9.,_-]+)", evidence):
        technique_values.update(
            value for value in match.split(",") if value.startswith("T")
        )
    if alert.mitre_technique:
        technique_values.add(alert.mitre_technique)
    return {
        "fingerprint": fingerprint,
        "alert_id": alert.id,
        "timestamp": _as_utc(alert.ts).isoformat(),
        "first_seen": _as_utc(alert.first_seen).isoformat(),
        "occurrence_count": alert.occurrence_count,
        "rule_id": alert.rule_id,
        "title": alert.description,
        "level": alert.level,
        "event_id": alert.event_id,
        "source_ip": alert.source_ip,
        "user": alert.user_name,
        "mitre_techniques": sorted(technique_values),
        "matched_fields": alert.matched_fields or {},
        "matched_events": alert.matched_events or [],
        "confidence": alert.confidence,
        "evidence": evidence,
    }


def _update_alert_incident(
    session, alerts: list[DetectionAlert], event_time: datetime
) -> None:
    """Correlate alerts of one host, in time order, that fall in one incident window.

    ``event_time`` is when the first of them fired in this batch.
    """
    alert = alerts[0]
    level = max(item.level for item in alerts)
    risk_score = max(
        (score for item in alerts for score in (item.risk_scores or {}).values()), default=0.0
    )
    lower_bound = event_time - timedelta(seconds=_INCIDENT_WINDOW_SECONDS)
    upper_bound = _as_utc(alerts[-1].ts) + timedelta(seconds=120)
    nearby_alerts = session.scalars(
        select(DetectionAlert)
        .where(
            DetectionAlert.hostname == alert.hostname,
            DetectionAlert.synthetic.is_(bool(alert.synthetic)),
            DetectionAlert.ts >= lower_bound,
            DetectionAlert.ts <= upper_bound,
        )
        .order_by(DetectionAlert.ts, DetectionAlert.id)
        .limit(500)
    ).all()
    distinct: dict[str, DetectionAlert] = {}
    for row in nearby_alerts:
        distinct.setdefault(_incident_fingerprint(row), row)
    if not distinct:
        distinct = {_incident_fingerprint(item): item for item in alerts}

    incident = session.scalar(
        select(DetectionIncident)
        .where(
            DetectionIncident.hostname == alert.hostname,
            DetectionIncident.synthetic.is_(bool(alert.synthetic)),
            DetectionIncident.last_seen >= lower_bound,
            DetectionIncident.started_at <= upper_bound,
        )
        .order_by(DetectionIncident.last_seen.desc())
        .limit(1)
        .with_for_update()
    )
    if incident is None and len(distinct) < 2 and level < 10 and risk_score < 20:
        return

    if incident is None:
        incident = DetectionIncident(
            incident_key=uuid.uuid4().hex,
            hostname=alert.hostname,
            title=f"Correlated detection activity on {alert.hostname}"[:256],
            status="open",
            level=level,
            risk_score=risk_score,
            started_at=event_time,
            last_seen=event_time,
            synthetic=bool(alert.synthetic),
            alert_count=0,
            event_timeline=[],
            event_fingerprints=[],
            entities={},
            mitre_techniques=[],
        )
        session.add(incident)
        session.flush()

    fingerprints = list(incident.event_fingerprints or [])
    fingerprint_set = set(fingerprints)
    timeline_by_fingerprint = {
        entry.get("fingerprint"): entry
        for entry in incident.event_timeline or []
        if entry.get("fingerprint")
    }
    for fingerprint, row in distinct.items():
        if fingerprint not in fingerprint_set:
            fingerprints.append(fingerprint)
            fingerprint_set.add(fingerprint)
        timeline_by_fingerprint[fingerprint] = _incident_timeline_entry(
            row, fingerprint
        )
    timeline = sorted(
        timeline_by_fingerprint.values(),
        key=lambda item: (item["timestamp"], item["alert_id"]),
    )
    incident.event_timeline = timeline[-_MAX_INCIDENT_TIMELINE_ENTRIES:]
    incident.event_fingerprints = fingerprints[-_MAX_INCIDENT_FINGERPRINTS:]
    incident.alert_count = min(
        sum(max(1, int(row.occurrence_count or 1)) for row in distinct.values()),
        _MAX_INCIDENT_FINGERPRINTS,
    )
    if timeline:
        incident.started_at = min(
            _as_utc(incident.started_at),
            datetime.fromisoformat(timeline[0]["timestamp"]),
        )
        incident.last_seen = max(
            _as_utc(incident.last_seen),
            datetime.fromisoformat(timeline[-1]["timestamp"]),
        )
    incident.level = max(
        [incident.level, *(row.level for row in distinct.values())]
    )
    incident.risk_score = max(incident.risk_score, risk_score)
    entities = dict(incident.entities or {})
    entities["host"] = alert.hostname
    if users := {item.user_name for item in alerts if item.user_name}:
        entities["users"] = sorted(
            set(entities.get("users", [])) | users
        )[-_MAX_INCIDENT_TIMELINE_ENTRIES:]
    if source_ips := {item.source_ip for item in alerts if item.source_ip}:
        entities["source_ips"] = sorted(
            set(entities.get("source_ips", [])) | source_ips
        )[-_MAX_INCIDENT_TIMELINE_ENTRIES:]
    incident.entities = entities
    techniques = set(incident.mitre_techniques or [])
    for entry in incident.event_timeline:
        techniques.update(entry.get("mitre_techniques", []))
    incident.mitre_techniques = sorted(techniques)
    for row in (*nearby_alerts, *alerts):
        row.incident_id = incident.id


def _persist_alert_correlation_state(
    session, saved: list[tuple[DetectionAlert, _Firings]]
) -> None:
    _update_entity_risks(session, saved)
    by_host: dict[tuple[str, bool], list[DetectionAlert]] = {}
    fired_at: dict[int, datetime] = {}
    for alert, firings in saved:
        by_host.setdefault((alert.hostname, bool(alert.synthetic)), []).append(alert)
        fired_at[alert.id] = min(event_time for event_time, _level in firings)
    window = timedelta(seconds=_INCIDENT_WINDOW_SECONDS)
    for alerts in by_host.values():
        alerts.sort(key=lambda alert: (_as_utc(alert.ts), alert.id))
        while alerts:
            end = _as_utc(alerts[0].ts) + window
            together = [alert for alert in alerts if _as_utc(alert.ts) <= end]
            _update_alert_incident(
                session, together, min(fired_at[alert.id] for alert in together)
            )
            # The next lookup must find this incident with its new times.
            session.flush()
            alerts = alerts[len(together):]


def _record_audit(
    session,
    entity_type: str,
    entity_id: str,
    action: str,
    actor: dict[str, Any],
    details: dict[str, Any],
) -> None:
    actor_sub = str(actor["sub"])
    username = str(
        actor.get("preferred_username") or actor.get("name") or actor_sub
    )
    session.add(
        AuditLog(
            entity_type=entity_type,
            entity_id=entity_id,
            action=action,
            actor_sub=actor_sub,
            actor_username=username,
            user=username[:64],
            details=json.dumps(details, ensure_ascii=True),
            payload=details,
        )
    )


def record_audit_event(
    entity_type: str,
    entity_id: str,
    action: str,
    actor: dict[str, Any],
    details: dict[str, Any],
) -> None:
    with SessionLocal() as session:
        _record_audit(session, entity_type, entity_id, action, actor, details)
        session.commit()


@contextmanager
def identity_role_write_lock() -> Iterator[None]:
    if not _identity_role_write_process_lock.acquire(
        timeout=_IDENTITY_ROLE_WRITE_LOCK_TIMEOUT_SECONDS
    ):
        raise IdentityRoleWriteLockTimeout

    try:
        with SessionLocal() as session:
            if session.get(ApplicationState, _IDENTITY_ROLE_WRITE_LOCK_KEY) is None:
                session.add(ApplicationState(
                    state_key=_IDENTITY_ROLE_WRITE_LOCK_KEY,
                    payload={},
                ))
                try:
                    session.commit()
                except IntegrityError:
                    session.rollback()

        with SessionLocal() as session:
            try:
                if session.bind is not None and session.bind.dialect.name == "postgresql":
                    session.execute(
                        sql_text("SELECT set_config('lock_timeout', :timeout, true)"),
                        {
                            "timeout": (
                                f"{int(_IDENTITY_ROLE_WRITE_LOCK_TIMEOUT_SECONDS * 1000)}ms"
                            ),
                        },
                    )
                row = session.scalar(
                    select(ApplicationState)
                    .where(ApplicationState.state_key == _IDENTITY_ROLE_WRITE_LOCK_KEY)
                    .with_for_update()
                )
            except DBAPIError as exc:
                original = getattr(exc, "orig", None)
                sqlstate = (
                    getattr(original, "sqlstate", None)
                    or getattr(original, "pgcode", None)
                )
                if sqlstate == "55P03":
                    raise IdentityRoleWriteLockTimeout from exc
                raise
            if row is None:
                raise RuntimeError("Could not initialize the identity role update lock.")
            try:
                yield
            finally:
                session.rollback()
    finally:
        _identity_role_write_process_lock.release()


def _serialize_audit_entry(entry: AuditLog) -> dict:
    return {
        "id": entry.id,
        "entityType": entry.entity_type,
        "entityId": entry.entity_id,
        "action": entry.action,
        "actorSub": entry.actor_sub,
        "actorUsername": entry.actor_username or entry.user,
        "details": entry.payload or {},
        "createdAt": entry.timestamp.isoformat(),
    }


def _agent_needs_refresh(agent: Agent, hostname: str, now: datetime) -> bool:
    if getattr(agent, "hostname", None) != hostname:
        return True
    last_seen = getattr(agent, "last_seen", None)
    if not isinstance(last_seen, datetime):
        return True
    if last_seen.tzinfo is None:
        last_seen = last_seen.replace(tzinfo=timezone.utc)
    return now - last_seen >= timedelta(seconds=30)


def _alert_aggregation_identity(alert: dict[str, Any]) -> tuple[str, datetime]:
    ts = alert["ts"]
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    bucket_seconds = 300
    bucket = datetime.fromtimestamp(
        int(ts.timestamp()) // bucket_seconds * bucket_seconds,
        tz=timezone.utc,
    )
    identity = {
        "agent_id": str(alert["agent_id"]).casefold(),
        "hostname": str(alert["hostname"]).casefold(),
        "rule_id": int(alert["rule_id"]),
        "source_ip": str(alert.get("source_ip") or "").casefold(),
        "synthetic": bool(alert.get("synthetic", False)),
        "user_name": str(alert.get("user_name") or "").casefold(),
    }
    key = hashlib.sha256(
        json.dumps(identity, sort_keys=True, ensure_ascii=True).encode("utf-8")
    ).hexdigest()
    return key, bucket


def _upsert_detection_alert(
    session,
    firings: list[dict[str, Any]],
) -> tuple[DetectionAlert, bool]:
    """Save firings of one alert, which share an aggregation identity, in one write."""
    # The latest firing supplies the details, as if they were saved one by one.
    data = dict(max(reversed(firings), key=lambda firing: firing["ts"]))
    data["first_seen"] = min(firing["ts"] for firing in firings)
    # One log line can stand for several occurrences.
    occurrences = sum(firing.get("occurrences", 1) for firing in firings)
    data.pop("occurrences", None)
    data["occurrence_count"] = occurrences
    data["matched_events"] = (
        data.get("matched_events")[-1:]
        if isinstance(data.get("matched_events"), list)
        else None
    )
    aggregation_key, aggregation_bucket = _alert_aggregation_identity(data)
    data["aggregation_key"] = aggregation_key
    data["aggregation_bucket"] = aggregation_bucket

    dialect = session.bind.dialect.name if session.bind is not None else ""
    insert_alert = (
        postgresql_insert(DetectionAlert)
        if dialect == "postgresql"
        else sqlite_insert(DetectionAlert)
    )
    statement = insert_alert.values(**data)
    excluded = statement.excluded
    is_latest = excluded.ts >= DetectionAlert.ts
    greatest = func.greatest if dialect == "postgresql" else func.max
    least = func.least if dialect == "postgresql" else func.min
    update_values = {
        "ts": greatest(DetectionAlert.ts, excluded.ts),
        "first_seen": least(DetectionAlert.first_seen, excluded.first_seen),
        "occurrence_count": DetectionAlert.occurrence_count + excluded.occurrence_count,
        "change_xid": alert_change_marker(),
        "level": case(
            (is_latest, excluded.level),
            else_=DetectionAlert.level,
        ),
        "description": case(
            (is_latest, excluded.description),
            else_=DetectionAlert.description,
        ),
        "source_ip": case(
            (is_latest, excluded.source_ip),
            else_=DetectionAlert.source_ip,
        ),
        "log": case((is_latest, excluded.log), else_=DetectionAlert.log),
        "event_id": case(
            (is_latest, excluded.event_id),
            else_=DetectionAlert.event_id,
        ),
        "matched_fields": case(
            (is_latest, excluded.matched_fields),
            else_=DetectionAlert.matched_fields,
        ),
        "matched_events": case(
            (is_latest, excluded.matched_events),
            else_=DetectionAlert.matched_events,
        ),
        "threat_intel_matches": case(
            (is_latest, excluded.threat_intel_matches),
            else_=DetectionAlert.threat_intel_matches,
        ),
        "mitre_technique": case(
            (is_latest, excluded.mitre_technique),
            else_=DetectionAlert.mitre_technique,
        ),
        "confidence": case(
            (is_latest, excluded.confidence),
            else_=DetectionAlert.confidence,
        ),
    }
    result = session.execute(
        statement.on_conflict_do_update(
            index_elements=[
                DetectionAlert.aggregation_key,
                DetectionAlert.aggregation_bucket,
            ],
            set_=update_values,
        ).returning(DetectionAlert.id, DetectionAlert.occurrence_count)
    ).one()
    alert = session.get(DetectionAlert, result.id)
    if alert is None:
        raise RuntimeError("Persisted detection alert could not be reloaded.")
    session.refresh(alert)
    return alert, result.occurrence_count == occurrences


def touch_agent(agent_id: str, hostname: str) -> None:
    now = datetime.now(timezone.utc)

    with SessionLocal() as session:
        agent = session.get(Agent, agent_id)
        if agent is None:
            agent = Agent(agent_id=agent_id, hostname=hostname, last_seen=now, last_event_at=now)
            session.add(agent)
            try:
                session.commit()
                return
            except IntegrityError:
                session.rollback()
                agent = session.get(Agent, agent_id)
                if agent is None:
                    raise

                if _agent_needs_refresh(agent, hostname, now):
                    agent.hostname = hostname
                    agent.last_seen = now
        else:
            refresh = _agent_needs_refresh(agent, hostname, now)
            if refresh:
                agent.hostname = hostname
                agent.last_seen = now
                agent.last_event_at = now
            else:
                if not hasattr(agent, "last_event_at"):
                    return
                last_event = getattr(agent, "last_event_at", None)
                if isinstance(last_event, datetime):
                    if last_event.tzinfo is None:
                        last_event = last_event.replace(tzinfo=timezone.utc)
                    if now - last_event < timedelta(seconds=30):
                        return
            agent.last_event_at = now

        session.commit()


def authenticate_agent_token(token: str, remote_ip: str | None = None) -> dict[str, Any] | None:
    """Return active enrolled agent identity for a plaintext presented token."""
    if not token:
        return None
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with SessionLocal() as session:
        agent = session.scalar(select(Agent).where(Agent.token_hash == digest))
        if agent is None or agent.disabled or agent.status != "active":
            return None
        agent.last_ip = remote_ip
        session.commit()
        return {"agent_id": agent.agent_id, "hostname": agent.hostname, "per_agent": True}


def heartbeat_agent(
    agent_id: str,
    remote_ip: str | None,
    os_name: str | None,
    version: str | None,
    collector_host: str | None = None,
) -> bool:
    now = datetime.now(timezone.utc)
    with SessionLocal() as session:
        agent = session.get(Agent, agent_id)
        if agent is None or agent.disabled or agent.status != "active":
            return False
        agent.last_seen = now
        agent.last_heartbeat_at = now
        agent.last_ip = remote_ip
        if os_name:
            agent.os = os_name[:128]
        if version:
            agent.version = version[:64]
        if collector_host:
            agent.collector_host = collector_host[:256]
        session.commit()
        return True


def create_agent(agent_id: str, hostname: str, owner_user_id: str | None, token: str, os_name: str | None = None, version: str | None = None) -> None:
    with SessionLocal() as session:
        session.add(Agent(agent_id=agent_id, hostname=hostname, owner_user_id=owner_user_id,
                          token_hash=hashlib.sha256(token.encode("utf-8")).hexdigest(),
                          os=os_name, version=version, status="active", disabled=False))
        session.commit()


def rotate_agent_token(agent_id: str, token: str) -> bool:
    with SessionLocal() as session:
        agent = session.get(Agent, agent_id)
        if agent is None:
            return False
        agent.token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        agent.disabled = False
        agent.status = "active"
        session.commit()
        return True


def set_agent_owner(agent_id: str, owner_user_id: str) -> dict[str, str | None] | None:
    """Change who owns an agent. Returns the previous owner, or None if there is no such agent."""
    with SessionLocal() as session:
        agent = session.get(Agent, agent_id)
        if agent is None:
            return None
        previous = agent.owner_user_id
        agent.owner_user_id = owner_user_id
        session.commit()
        return {"previous_owner_user_id": previous}


def disable_agent(agent_id: str) -> bool:
    with SessionLocal() as session:
        agent = session.get(Agent, agent_id)
        if agent is None:
            return False
        agent.disabled = True
        agent.status = "disabled"
        agent.token_hash = None
        session.commit()
        return True


def save_alert(
    agent_id: str,
    hostname: str,
    ts: float,
    rule_id: int,
    level: int,
    desc: str,
    ip: Optional[str],
    log: str,
    event_id: str = "",
    synthetic: bool = False,
    user_name: Optional[str] = None,
    threat_intel_matches: Optional[list[dict]] = None,
    mitre_technique: Optional[str] = None,
    matched_fields: Optional[dict[str, Any]] = None,
    matched_events: Optional[list[dict[str, Any]]] = None,
    confidence: Optional[str] = None,
    occurrences: int = 1,
) -> None:
    if event_id and f"EventID={event_id}" not in log:
        log = f"{log}; EventID={event_id}"
    if event_id or synthetic:
        log = f"{log}; Synthetic={synthetic}"
    with SessionLocal() as session:
        alert, created = _upsert_detection_alert(session, [{
            "agent_id": agent_id,
            "hostname": hostname,
            "ts": datetime.fromtimestamp(ts, tz=timezone.utc),
            "rule_id": rule_id,
            "level": level,
            "description": desc,
            "source_ip": ip,
            "log": log[:1000],
            "event_id": event_id or None,
            "synthetic": synthetic,
            "user_name": user_name,
            "threat_intel_matches": threat_intel_matches,
            "mitre_technique": mitre_technique,
            "matched_fields": matched_fields,
            "matched_events": matched_events,
            "confidence": confidence,
            "occurrences": occurrences,
        }])
        _persist_alert_correlation_state(session, [(alert, [(_as_utc(alert.ts), alert.level)])])
        if created:
            _enqueue_alert_created_workflows(session, [alert])
        session.commit()


def _enqueue_alert_created_workflows(session, alerts: list[DetectionAlert]) -> None:
    """Atomically queue enabled alert-triggered workflows with their alert."""
    if not ALERT_CREATED_WORKFLOWS_ENABLED:
        return
    workflows = [
        workflow
        for workflow in session.scalars(
            select(SoarWorkflow).where(SoarWorkflow.enabled.is_(True))
        ).all()
        if ((workflow.definition or {}).get("trigger") or {}).get(
            "type", "manual"
        ) == "alert_created"
    ]
    if not workflows or not alerts:
        return

    request_ids = [
        f"alert:{alert.id}:workflow:{workflow.id}"
        for alert in alerts
        for workflow in workflows
    ]
    existing_request_ids = set(
        session.scalars(
            select(SoarExecution.request_id).where(
                SoarExecution.request_id.in_(request_ids)
            )
        ).all()
    )
    versions = session.scalars(
        select(SoarWorkflowVersion).where(
            SoarWorkflowVersion.workflow_id.in_(
                {workflow.id for workflow in workflows}
            )
        )
    ).all()
    workflow_versions = {
        (version.workflow_id, version.definition_version): version.id
        for version in versions
    }

    for alert in alerts:
        for workflow in workflows:
            request_id = f"alert:{alert.id}:workflow:{workflow.id}"
            if request_id in existing_request_ids:
                continue
            intel_matches = alert.threat_intel_matches or []
            intel_confidence = max(
                (int(match.get("confidence", 0)) for match in intel_matches),
                default=None,
            )
            alert_payload = {"id": alert.id, "agent_id": alert.agent_id, "hostname": alert.hostname,
                "source_ip": alert.source_ip, "level": alert.level, "description": alert.description,
                "synthetic": bool(alert.synthetic),
                "threat_intel_matches": intel_matches,
                "threat_intel_confidence": intel_confidence,
                "mitre_technique": alert.mitre_technique,
                "matched_fields": alert.matched_fields or {},
                "matched_events": alert.matched_events or [],
                "confidence": alert.confidence}
            context = {
                "trigger_type": "alert_created",
                "trigger": {"type": "alert_created", "alert_id": alert.id, "alert": alert_payload,
                    "ip": alert.source_ip, "hostname": alert.hostname, "synthetic": bool(alert.synthetic)},
                "alert_id": alert.id,
                "alert": alert_payload,
                "ip": alert.source_ip, "hostname": alert.hostname,
                "synthetic": bool(alert.synthetic),
                "_actor": {"sub": "system:alert-trigger", "username": "Alert trigger"},
                "_request_id": request_id,
            }
            execution = SoarExecution(workflow_id=workflow.id, status="queued", request_id=request_id,
                workflow_version_id=workflow_versions.get(
                    (workflow.id, workflow.definition_version)
                ), correlation_id=request_id,
                trigger_type="alert_created", trigger_ref=str(alert.id), trigger_payload=context,
                actor_sub="system:alert-trigger", actor_username="Alert trigger",
                mode=workflow.mode, input=context, synthetic=bool(alert.synthetic),
                dry_run=bool(alert.synthetic or workflow.dry_run_default))
            session.add(execution)
            session.flush()
            session.add(SoarOutbox(topic="workflow.execute",
                idempotency_key=f"workflow.execute:{request_id}", aggregate_type="execution",
                aggregate_id=str(execution.id), payload={"request_id": request_id,
                    "workflow_id": workflow.id, "execution_id": execution.id, "context": context},
                status="pending"))
            session.add(SoarExecutionEvent(execution_id=execution.id, event_type="execution_queued",
                data={"request_id": request_id, "trigger_type": "alert_created", "alert_id": alert.id}))


def save_ingested_events(records: list[dict]) -> None:
    """Persist normalized inputs and their OCSF mappings in one transaction."""
    if not records:
        return
    with SessionLocal() as session:
        session.execute(insert(IngestedEvent), records)
        session.commit()


def _insert_events_isolating_rejects(session, records: list[dict]) -> set[int]:
    """Insert ``records``, returning the positions of those the database rejects."""
    if not records:
        return set()
    try:
        with session.begin_nested():
            session.execute(insert(IngestedEvent), records)
        return set()
    except DataError:
        rejected = set()
        for index, record in enumerate(records):
            try:
                with session.begin_nested():
                    session.add(IngestedEvent(**record))
                    session.flush()
            except DataError:
                rejected.add(index)
        return rejected


def find_processed_event_keys(keys: Sequence[bytes | None]) -> set[bytes]:
    """Return the event keys that an earlier delivery already saved."""
    wanted = {key for key in keys if key is not None}
    if not wanted:
        return set()
    with SessionLocal() as session:
        return set(session.scalars(
            select(ProcessedEventKey.event_key).where(ProcessedEventKey.event_key.in_(wanted))
        ).all())


def _claim_event_keys(session, keys: Sequence[bytes | None]) -> set[int]:
    """Record event keys in this transaction and return the positions of repeats.

    A concurrent delivery of the same event waits here for the first to commit,
    and then sees its key. Sorting keeps two such batches from deadlocking.
    """
    wanted = sorted({key for key in keys if key is not None})
    if not wanted:
        return set()
    insert_key = (
        postgresql_insert(ProcessedEventKey)
        if session.get_bind().dialect.name == "postgresql"
        else sqlite_insert(ProcessedEventKey)
    )
    claimed = set(session.scalars(
        insert_key.values([{"event_key": key} for key in wanted])
        .on_conflict_do_nothing()
        .returning(ProcessedEventKey.event_key)
    ).all())
    return repeated_indexes(list(keys), set(wanted) - claimed)


def _save_batch_alerts(session, alerts: list[tuple[str, str, dict]]) -> None:
    """Save (agent ID, hostname, alert) rows, writing repeats of one alert together."""
    groups: dict[tuple[str, datetime], list[dict[str, Any]]] = {}
    for agent_id, hostname, alert_data in alerts:
        firing = {
            "agent_id": agent_id,
            "hostname": hostname,
            "ts": datetime.fromtimestamp(
                float(alert_data["ts"]),
                tz=timezone.utc,
            ),
            "rule_id": int(alert_data["rule_id"]),
            "level": int(alert_data["level"]),
            "description": str(alert_data["description"]),
            "source_ip": alert_data.get("source_ip"),
            "user_name": alert_data.get("user_name"),
            "event_id": alert_data.get("event_id"),
            "synthetic": bool(alert_data.get("synthetic", False)),
            "log": str(alert_data.get("log") or "")[:1000],
            "threat_intel_matches": alert_data.get("threat_intel_matches"),
            "mitre_technique": alert_data.get("mitre_technique"),
            "matched_fields": alert_data.get("matched_fields"),
            "matched_events": alert_data.get("matched_events"),
            "confidence": alert_data.get("confidence"),
            "occurrences": int(alert_data.get("occurrences") or 1),
        }
        groups.setdefault(_alert_aggregation_identity(firing), []).append(firing)

    saved: list[tuple[DetectionAlert, _Firings]] = []
    new_alert_rows = []
    for firings in groups.values():
        alert, created = _upsert_detection_alert(session, firings)
        saved.append((alert, [(firing["ts"], firing["level"]) for firing in firings]))
        if created:
            new_alert_rows.append(alert)
    if saved:
        _persist_alert_correlation_state(session, saved)
    _enqueue_alert_created_workflows(session, new_alert_rows)


def persist_direct_events(
    agent_id: str,
    hostname: str,
    records: list[dict],
    alerts: list[dict],
    event_keys: list[bytes | None],
    keep_valid: bool,
) -> list[int]:
    """Save a directly processed request's events and alerts in one transaction.

    With ``keep_valid``, records the database rejects are left out and their
    positions returned. Any other failure saves nothing, so the sender can safely
    retry the whole request.
    """
    with SessionLocal() as session:
        repeated = _claim_event_keys(session, event_keys)
        kept = [index for index in range(len(records)) if index not in repeated]
        new_records = [records[index] for index in kept]
        rejected: set[int] = set()
        if keep_valid:
            rejected = {
                kept[position]
                for position in _insert_events_isolating_rejects(session, new_records)
            }
        elif new_records:
            session.execute(insert(IngestedEvent), new_records)
        dropped = repeated | rejected
        _save_batch_alerts(session, [
            (agent_id, hostname, alert)
            for alert in alerts
            if alert.get("event_index") not in dropped
        ])
        session.commit()
    return sorted(rejected)


@dataclass(frozen=True)
class QueuedEvents:
    """One queue message, ready to save. ``event_keys`` holds each event's stable key."""

    message_id: str
    agent_id: str
    hostname: str
    records: list[dict]
    alerts: list[dict]
    event_keys: Sequence[bytes | None] = ()


def _save_queue_messages(session, messages: Sequence[QueuedEvents]) -> list[bool]:
    """Add messages to the open transaction. False marks one that was already saved."""
    done = set(session.scalars(
        select(ProcessedQueueMessage.message_id).where(
            ProcessedQueueMessage.message_id.in_({message.message_id for message in messages})
        )
    ).all())
    saved = []
    for message in messages:
        saved.append(message.message_id not in done)
        done.add(message.message_id)
    new = [message for message, is_new in zip(messages, saved) if is_new]
    if not new:
        return saved
    session.add_all(ProcessedQueueMessage(message_id=message.message_id) for message in new)
    session.flush()

    now = datetime.now(timezone.utc)
    for agent_id, hostname in sorted({m.agent_id: m.hostname for m in new}.items()):
        agent = session.get(Agent, agent_id)
        if agent is None:
            session.add(Agent(agent_id=agent_id, hostname=hostname, last_seen=now))
        elif _agent_needs_refresh(agent, hostname, now):
            agent.hostname = hostname
            agent.last_seen = now
    session.flush()

    # Claim all keys at once: an event may repeat within these messages, and
    # another worker claiming the same keys must take them in the same order.
    repeated = _claim_event_keys(session, [key for message in new for key in message.event_keys])
    records, alerts, start = [], [], 0
    for message in new:
        dropped = {
            index for index in range(len(message.event_keys)) if start + index in repeated
        }
        records += [r for index, r in enumerate(message.records) if index not in dropped]
        alerts += [
            (message.agent_id, message.hostname, alert)
            for alert in message.alerts
            if alert.get("event_index") not in dropped
        ]
        start += len(message.event_keys)
    if records:
        session.execute(insert(IngestedEvent), records)
    _save_batch_alerts(session, alerts)
    return saved


def persist_queue_messages(messages: Sequence[QueuedEvents]) -> list[bool]:
    """Save several messages in one transaction: either all are saved or none are."""
    with SessionLocal() as session:
        saved = _save_queue_messages(session, messages)
        session.commit()
        return saved


def persist_queue_message(
    message_id: str,
    agent_id: str,
    hostname: str,
    records: list[dict],
    alerts: list[dict],
    event_keys: Sequence[bytes | None] = (),
) -> bool:
    """Atomically persist one queue message's effects and its dedupe marker.

    Returns False when another attempt already committed this message. The
    unique marker and all event/alert rows share one database transaction, so
    a worker crash cannot commit the effects without also recording completion.
    ``event_keys`` holds each event's stable key; events another message already
    saved are dropped with their alerts.
    """
    try:
        return persist_queue_messages(
            [QueuedEvents(message_id, agent_id, hostname, records, alerts, event_keys)]
        )[0]
    except IntegrityError:
        # A concurrent worker may have committed this message after our first
        # lookup. Treat only that unique-key collision as a duplicate; re-raise
        # all unrelated integrity errors so the queue retries the message.
        with SessionLocal() as session:
            if session.get(ProcessedQueueMessage, message_id) is not None:
                return False
        raise

def ping_database() -> bool:
    """Return True when PostgreSQL responds to a trivial query."""
    try:
        with SessionLocal() as session:
            session.execute(select(1))
        return True
    except Exception:  # noqa: BLE001
        return False


def ensure_ingested_event_partitions(days_ahead: int = 3) -> int:
    """Create missing daily PostgreSQL event partitions through ``days_ahead``."""
    if not 0 <= days_ahead <= 31:
        raise ValueError("days_ahead must be between 0 and 31")
    if engine.dialect.name != "postgresql":
        return 0
    with engine.begin() as connection:
        created = connection.execute(
            sql_text("SELECT ensure_ingested_event_partitions(:days_ahead)"),
            {"days_ahead": days_ahead},
        ).scalar_one()
    return int(created or 0)


def missing_ingested_event_partitions(days_ahead: int = 3) -> list[str]:
    """Return the UTC days, today through ``days_ahead``, that have no partition."""
    if not 0 <= days_ahead <= 31:
        raise ValueError("days_ahead must be between 0 and 31")
    if engine.dialect.name != "postgresql":
        return []
    with engine.connect() as connection:
        return list(connection.execute(
            sql_text(
                """SELECT to_char(days.day, 'YYYY-MM-DD')
                FROM (
                    SELECT timezone('UTC', statement_timestamp())::date + day_offset AS day
                    FROM generate_series(0, :days_ahead) AS offsets(day_offset)
                ) AS days
                WHERE NOT EXISTS (
                    SELECT 1
                    FROM pg_inherits
                    JOIN pg_class AS child ON child.oid = pg_inherits.inhrelid
                    WHERE pg_inherits.inhparent = 'public.ingested_events'::regclass
                      AND child.relname = 'ingested_events_' || to_char(days.day, 'YYYYMMDD')
                )
                ORDER BY days.day"""
            ),
            {"days_ahead": days_ahead},
        ).scalars())


@contextmanager
def background_job_lock(job_key: int) -> Iterator[bool]:
    """Yield True in only one process at a time for ``job_key``.

    The lock belongs to an open transaction because PgBouncer runs in transaction
    mode, where session locks can leak to another client. PostgreSQL releases it
    if the process dies. SQLite only serves one process, so it needs no lock.
    """
    with SessionLocal() as session:
        if session.get_bind().dialect.name != "postgresql":
            yield True
            return
        acquired = bool(session.scalar(
            sql_text("SELECT pg_try_advisory_xact_lock(6813, :job_key)"),
            {"job_key": job_key},
        ))
        yield acquired


def _non_alert_event_criteria(now: datetime, retention_days: int) -> tuple:
    """Match ordinary logs past retention, sparing agents with a recent alert."""
    from sqlalchemy import tuple_ as sa_tuple

    cutoff = now - timedelta(days=retention_days)
    recent_alert_hosts = (
        select(DetectionAlert.agent_id, DetectionAlert.hostname)
        .where(DetectionAlert.ts >= cutoff - timedelta(hours=1))
        .distinct()
    )
    return (
        IngestedEvent.received_at < cutoff,
        ~sa_tuple(IngestedEvent.agent_id, IngestedEvent.hostname).in_(
            recent_alert_hosts
        ),
    )


def cleanup_ingested_events(
    retention_days: int = EVENT_RETENTION_DAYS,
    non_alert_retention_days: int | None = None,
) -> int:
    """Remove expired event partitions and prune short-retention event rows.

    Raw logs are removed after `non_alert_retention_days` (default 7) to limit
    storage growth. Logs from agent/host pairs that had a recent detection alert
    are kept until `retention_days` so attack context remains available.
    On PostgreSQL, old daily partitions are detached and dropped; the returned
    partition row count is estimated from PostgreSQL statistics. SQLite uses
    bounded row deletes for test and development databases.
    """
    if retention_days < 1:
        raise ValueError("retention_days must be at least 1")
    if non_alert_retention_days is None:
        from ..core.config import NON_ALERT_EVENT_RETENTION_DAYS

        non_alert_retention_days = NON_ALERT_EVENT_RETENTION_DAYS
    if non_alert_retention_days < 1:
        raise ValueError("non_alert_retention_days must be at least 1")

    now = datetime.now(timezone.utc)
    hard_cutoff = now - timedelta(days=retention_days)

    def delete_batch(session, *criteria, limit: int = 5000) -> int:
        ids = session.scalars(
            select(IngestedEvent.id)
            .where(*criteria)
            .order_by(IngestedEvent.received_at)
            .limit(limit)
        ).all()
        if not ids:
            return 0
        return session.execute(
            delete(IngestedEvent).where(IngestedEvent.id.in_(ids))
        ).rowcount or 0

    with SessionLocal() as session:
        if session.bind.dialect.name == "postgresql":
            hard_deleted = session.scalar(
                sql_text(
                    "SELECT drop_expired_ingested_event_partitions(:cutoff)"
                ),
                {"cutoff": hard_cutoff},
            ) or 0
            hard_day_start = hard_cutoff.replace(
                hour=0, minute=0, second=0, microsecond=0
            )
            hard_deleted += delete_batch(
                session,
                IngestedEvent.received_at < hard_cutoff,
                IngestedEvent.received_at >= hard_day_start,
            )
        else:
            hard_deleted = delete_batch(
                session, IngestedEvent.received_at < hard_cutoff
            )

        benign_deleted = delete_batch(
            session, *_non_alert_event_criteria(now, non_alert_retention_days)
        )
        session.commit()
        return hard_deleted + benign_deleted


def cleanup_processed_queue_messages(
    retention_days: int = 7,
    batch_size: int = 1000,
) -> int:
    """Prune one bounded batch of idempotency markers past the redelivery window."""
    if retention_days < 1:
        raise ValueError("retention_days must be at least 1")
    if batch_size < 1:
        raise ValueError("batch_size must be at least 1")

    cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
    with SessionLocal() as session:
        message_ids = session.scalars(
            select(ProcessedQueueMessage.message_id)
            .where(ProcessedQueueMessage.processed_at < cutoff)
            .order_by(ProcessedQueueMessage.processed_at)
            .limit(batch_size)
        ).all()
        if not message_ids:
            return 0
        deleted = session.execute(
            delete(ProcessedQueueMessage).where(
                ProcessedQueueMessage.message_id.in_(message_ids)
            )
        ).rowcount or 0
        session.commit()
        return deleted


def cleanup_processed_event_keys(
    retention_days: int = 7,
    batch_size: int = 50_000,
) -> int:
    """Prune one bounded batch of event keys past the redelivery window."""
    if retention_days < 1:
        raise ValueError("retention_days must be at least 1")
    if batch_size < 1:
        raise ValueError("batch_size must be at least 1")

    cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
    expired = (
        select(ProcessedEventKey.event_key)
        .where(ProcessedEventKey.processed_at < cutoff)
        .order_by(ProcessedEventKey.processed_at)
        .limit(batch_size)
    )
    with SessionLocal() as session:
        deleted = session.execute(
            delete(ProcessedEventKey)
            .where(ProcessedEventKey.event_key.in_(expired.scalar_subquery()))
            .execution_options(synchronize_session=False)
        ).rowcount or 0
        session.commit()
        return deleted


def cleanup_entity_risk_states(
    retention_days: int = _ENTITY_RISK_RETENTION_DAYS,
    max_states: int = _MAX_ENTITY_RISK_STATES,
) -> int:
    """Expire stale risk state and enforce a bounded persistent entity catalog."""
    if retention_days < 1:
        raise ValueError("retention_days must be at least 1")
    if max_states < 1:
        raise ValueError("max_states must be at least 1")
    cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
    with SessionLocal() as session:
        removed = session.execute(
            delete(EntityRiskState).where(EntityRiskState.updated_at < cutoff)
        ).rowcount or 0
        count = session.scalar(select(func.count()).select_from(EntityRiskState)) or 0
        excess = count - max_states
        if excess > 0:
            stale_ids = session.scalars(
                select(EntityRiskState.id)
                .order_by(EntityRiskState.updated_at.asc(), EntityRiskState.id.asc())
                .limit(excess)
            ).all()
            if stale_ids:
                removed += session.execute(
                    delete(EntityRiskState).where(EntityRiskState.id.in_(stale_ids))
                ).rowcount or 0
        session.commit()
        return removed


def get_ingested_events(
    limit: int = 100,
    agent_id: Optional[str] = None,
    source_type: Optional[str] = None,
    source_types: Optional[Sequence[str]] = None,
    after_id: Optional[int] = None,
) -> list[dict]:
    """Return newest retained normalized events for the authenticated API."""
    stmt = select(IngestedEvent)
    if agent_id:
        stmt = stmt.where(IngestedEvent.agent_id == agent_id)
    if source_types is not None:
        if not source_types:
            return []
        stmt = stmt.where(IngestedEvent.source_type.in_(source_types))
    elif source_type:
        stmt = stmt.where(IngestedEvent.source_type == source_type)
    if after_id is not None:
        stmt = stmt.where(IngestedEvent.id > after_id).order_by(IngestedEvent.id.asc())
    else:
        stmt = stmt.order_by(IngestedEvent.id.desc())
    stmt = stmt.limit(max(1, min(limit, 500)))

    with SessionLocal() as session:
        rows = session.scalars(stmt).all()
        return [
            _serialize_ingested_event(row)
            for row in rows
        ]


def get_recent_correlation_coverage_events(
    *,
    start_time: datetime,
    limit: int = CORRELATION_COVERAGE_EVENT_LIMIT,
) -> list[dict]:
    """Return bounded recent events used for endpoint correlation coverage."""
    stmt = (
        select(
            IngestedEvent.id,
            IngestedEvent.agent_id,
            IngestedEvent.hostname,
            IngestedEvent.event_time,
            IngestedEvent.source_type,
            IngestedEvent.normalized_event,
        )
        .where(
            IngestedEvent.event_time >= start_time,
            IngestedEvent.synthetic.is_(False),
            or_(
                and_(
                    IngestedEvent.source_type == "log",
                    IngestedEvent.event_id == "3",
                ),
                and_(
                    IngestedEvent.source_type == "process",
                    IngestedEvent.event_id == "1",
                ),
            ),
        )
        .order_by(IngestedEvent.event_time.desc(), IngestedEvent.id.desc())
        .limit(max(1, min(limit, CORRELATION_COVERAGE_EVENT_LIMIT)))
    )
    with SessionLocal() as session:
        rows = session.execute(stmt).all()
    return [
        {
            "id": row.id,
            "agent_id": row.agent_id,
            "hostname": row.hostname,
            "event_time": row.event_time,
            "source_type": row.source_type,
            "normalized_event": row.normalized_event,
        }
        for row in rows
    ]


def _serialize_ingested_event(row: IngestedEvent) -> dict:
    return {
        "id": row.id,
        "agent_id": row.agent_id,
        "hostname": row.hostname,
        "event_time": row.event_time,
        "source_type": row.source_type,
        "normalized_event": _normalized_event_with_raw(
            row.normalized_event, row.raw_event
        ),
        "ocsf_event": row.ocsf_event,
        "received_at": row.received_at,
    }


def _normalized_event_with_raw(
    normalized_event: dict[str, Any] | None,
    raw_event: dict[str, Any] | None,
) -> dict[str, Any]:
    normalized = dict(normalized_event or {})
    if raw_event is not None:
        normalized["raw_event"] = raw_event
    return normalized


def get_ingested_events_in_window(
    *,
    agent_id: str,
    hostname: str,
    start_time: datetime,
    end_time: datetime,
    limit: int = 1000,
) -> list[dict]:
    """Return bounded normalized telemetry for one endpoint and time window."""
    stmt = (
        select(IngestedEvent)
        .where(
            IngestedEvent.agent_id == agent_id,
            IngestedEvent.hostname == hostname,
            IngestedEvent.event_time >= start_time,
            IngestedEvent.event_time <= end_time,
            IngestedEvent.synthetic.is_(False),
        )
        .order_by(IngestedEvent.event_time.asc(), IngestedEvent.id.asc())
        .limit(max(1, min(limit, 2000)))
    )
    with SessionLocal() as session:
        return [
            _serialize_ingested_event(row)
            for row in session.scalars(stmt).all()
        ]


def get_process_creation_events_by_guid(
    *,
    agent_id: str,
    hostname: str,
    process_guids: Sequence[str],
    start_time: datetime,
    end_time: datetime,
) -> list[dict]:
    """Find retained process-create events joined by Sysmon ProcessGuid."""
    normalized_guids = [str(guid).strip("{}").casefold() for guid in process_guids if guid]
    if not normalized_guids:
        return []

    stmt = (
        select(IngestedEvent)
        .where(
            IngestedEvent.agent_id == agent_id,
            IngestedEvent.hostname == hostname,
            IngestedEvent.source_type == "process",
            IngestedEvent.event_time >= start_time,
            IngestedEvent.event_time <= end_time,
            IngestedEvent.synthetic.is_(False),
            IngestedEvent.process_guid_norm.in_(normalized_guids),
        )
        .order_by(IngestedEvent.event_time.desc(), IngestedEvent.id.desc())
        .limit(100)
    )
    with SessionLocal() as session:
        return [
            _serialize_ingested_event(row)
            for row in session.scalars(stmt).all()
        ]


def search_records(
    *,
    query: str,
    start_time: datetime,
    end_time: datetime,
    hostname: Optional[str] = None,
    agent_id: Optional[str] = None,
    source_type: Optional[str] = None,
    event_id: Optional[str] = None,
    record_type: str = "all",
    attack_types: Optional[str] = None,
    filters: Optional[list[dict[str, Any]]] = None,
    logic: str = "and",
    groups: Optional[list[dict[str, Any]]] = None,
    limit: int = 50,
    offset: int = 0,
    timeout_seconds: Optional[int] = None,
) -> dict:
    """Search PostgreSQL's authoritative event and alert records."""
    if start_time.tzinfo is None:
        start_time = start_time.replace(tzinfo=timezone.utc)
    if end_time.tzinfo is None:
        end_time = end_time.replace(tzinfo=timezone.utc)
    if end_time <= start_time or end_time - start_time > timedelta(days=90):
        raise ValueError("search window must be positive and no longer than 90 days")
    if record_type not in {"all", "events", "alerts"}:
        raise ValueError("record_type must be all, events, or alerts")
    normalized_query = query.strip()
    if (
        record_type in {"all", "events"}
        and normalized_query
        and len(normalized_query) < 3
    ):
        raise ValueError("free-text event searches require at least 3 characters")
    if attack_types is not None and attack_types not in _SEARCH_ATTACK_TYPE_TACTICS:
        raise ValueError("unsupported attack type")
    if not 1 <= limit <= 100 or not 0 <= offset <= 10000:
        raise ValueError("search pagination is outside the supported bounds")
    if logic not in {"and", "or"}:
        raise ValueError("logic must be and or or")
    filters = filters or []
    groups = groups or []
    if len(filters) + sum(len(group.get("filters", [])) for group in groups) > 20:
        raise ValueError("a query can contain at most 20 filter rows")

    def literal_contains(value: str) -> str:
        escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        return f"%{escaped}%"

    def event_field(name: str):
        normalized = IngestedEvent.normalized_event
        if name == "source_type":
            return IngestedEvent.source_type
        if name == "hostname":
            return IngestedEvent.hostname
        if name == "agent_id":
            return IngestedEvent.agent_id
        if name == "event_id":
            return normalized["event_id"].as_string()
        if name == "source_ip":
            return func.coalesce(
                normalized["source_ip"].as_string(),
                normalized["src_ip"].as_string(),
                normalized["ip_address"].as_string(),
                normalized["SourceIp"].as_string(),
            )
        if name == "dest_ip":
            return func.coalesce(
                normalized["dest_ip"].as_string(),
                normalized["dst_ip"].as_string(),
                normalized["destination_ip"].as_string(),
                normalized["DestinationIp"].as_string(),
            )
        if name == "user":
            return func.coalesce(
                normalized["user"].as_string(),
                normalized["user_name"].as_string(),
                normalized["User"].as_string(),
            )
        if name == "severity":
            return func.lower(func.coalesce(
                normalized["severity"].as_string(),
                normalized["level"].as_string(),
            ))
        if name == "action":
            return func.coalesce(
                normalized["action"].as_string(),
                normalized["Action"].as_string(),
            )
        if name == "timestamp":
            return IngestedEvent.event_time
        return None

    def alert_field(name: str):
        matched_fields = DetectionAlert.matched_fields
        if name == "hostname":
            return DetectionAlert.hostname
        if name == "agent_id":
            return DetectionAlert.agent_id
        if name == "event_id":
            return DetectionAlert.log
        if name == "source_ip":
            return func.coalesce(
                DetectionAlert.source_ip,
                matched_fields["source_ip"].as_string(),
                matched_fields["src_ip"].as_string(),
                matched_fields["SourceIp"].as_string(),
            )
        if name == "dest_ip":
            return func.coalesce(
                matched_fields["dest_ip"].as_string(),
                matched_fields["dst_ip"].as_string(),
                matched_fields["destination_ip"].as_string(),
                matched_fields["DestinationIp"].as_string(),
            )
        if name == "user":
            return func.coalesce(
                DetectionAlert.user_name,
                matched_fields["user"].as_string(),
                matched_fields["user_name"].as_string(),
            )
        if name == "severity":
            return case(
                (DetectionAlert.level >= 12, "critical"),
                (DetectionAlert.level >= 8, "high"),
                (DetectionAlert.level >= 5, "medium"),
                else_="low",
            )
        if name == "alert_level":
            return DetectionAlert.level
        if name == "action":
            return func.coalesce(
                matched_fields["action"].as_string(),
                matched_fields["Action"].as_string(),
            )
        if name == "timestamp":
            return DetectionAlert.ts
        return None

    def filter_expression(record_kind: str, item: dict[str, Any]):
        field_name = item.get("field")
        definition = SEARCH_FIELD_DEFINITIONS.get(field_name)
        operator = item.get("operator")
        if (
            definition is None
            or operator not in definition["operators"]
            or record_kind not in definition["scopes"]
        ):
            return false()
        expression = event_field(field_name) if record_kind == "events" else alert_field(field_name)
        if record_kind == "events":
            expression = {
                "source_ip": IngestedEvent.src_ip,
                "dest_ip": IngestedEvent.dst_ip,
                "user": IngestedEvent.user_norm,
            }.get(field_name, expression)
        if expression is None:
            return false()
        value = item.get("value")
        values = value if operator == "in" else [value]
        if field_name in {"event_id", "alert_level"}:
            values = [str(entry) if field_name == "event_id" else entry for entry in values]
        if field_name == "event_id" and operator != "in":
            value = str(value)
        if field_name == "event_id" and record_kind == "alerts":
            patterns = [
                literal_contains(f"EventID={entry}") for entry in values
            ]
            matches = [
                DetectionAlert.log.ilike(pattern, escape="\\")
                for pattern in patterns
            ]
            if operator == "in":
                return or_(*matches)
            comparison = matches[0]
            return ~comparison if operator == "not_equals" else comparison
        if operator == "in":
            if definition["type"] in {"string", "ip"}:
                return func.lower(expression).in_([str(entry).lower() for entry in values])
            return expression.in_(values)
        if operator in {"equals", "not_equals"}:
            if definition["type"] in {"string", "ip"}:
                compared = func.lower(expression) == str(value).lower()
            else:
                compared = expression == value
            return ~compared if operator == "not_equals" else compared
        if operator == "contains":
            return expression.ilike(literal_contains(value), escape="\\")
        if operator == "starts_with":
            prefix = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            return expression.ilike(f"{prefix}%", escape="\\")
        if operator in {"greater_than", "greater_or_equal", "less_than", "less_or_equal"}:
            if operator == "greater_than":
                return expression > value
            if operator == "greater_or_equal":
                return expression >= value
            if operator == "less_than":
                return expression < value
            return expression <= value
        return false()

    def structured_clause(record_kind: str):
        conditions = [filter_expression(record_kind, item) for item in filters]
        for group in groups:
            group_filters = group.get("filters", [])
            group_logic = group.get("logic", "and")
            if not group_filters or group_logic not in {"and", "or"}:
                raise ValueError("each filter group needs filters and valid logic")
            group_conditions = [
                filter_expression(record_kind, item) for item in group_filters
            ]
            conditions.append(
                and_(*group_conditions) if group_logic == "and" else or_(*group_conditions)
            )
        if not conditions:
            return None
        return and_(*conditions) if logic == "and" else or_(*conditions)

    technique_ids = set()
    if attack_types:
        attack_tactics = _SEARCH_ATTACK_TYPE_TACTICS[attack_types]
        technique_ids = {
            technique_id
            for technique_id, technique in _attack_v14_techniques().items()
            if attack_tactics.intersection(technique["tactics"])
        }

    events = None
    if record_type in {"all", "events"}:
        event_filters = [
            IngestedEvent.event_time >= start_time,
            IngestedEvent.event_time < end_time,
        ]
        if normalized_query:
            search_pattern = literal_contains(normalized_query)
            event_filters.append(
                cast(IngestedEvent.normalized_event, Text).ilike(
                    search_pattern, escape="\\"
                )
            )
        if hostname:
            event_filters.append(
                IngestedEvent.hostname.ilike(literal_contains(hostname.strip()), escape="\\")
            )
        if agent_id:
            event_filters.append(IngestedEvent.agent_id == agent_id.strip())
        if source_type:
            event_filters.append(IngestedEvent.source_type == source_type)
        if event_id:
            event_filters.append(
                IngestedEvent.normalized_event["event_id"].as_string() == event_id
            )
        event_structured = structured_clause("events")
        if event_structured is not None:
            event_filters.append(event_structured)
        if attack_types is not None:
            event_filters.append(false())

        events = select(
            literal("event", type_=String).label("record_type"),
            IngestedEvent.id.label("id"),
            IngestedEvent.event_time.label("timestamp"),
            IngestedEvent.hostname.label("hostname"),
            IngestedEvent.agent_id.label("agent_id"),
            IngestedEvent.source_type.label("source_type"),
            IngestedEvent.normalized_event["event_id"].as_string().label("event_id"),
            IngestedEvent.normalized_event["log"].as_string().label("message"),
            event_field("source_ip").label("source_ip"),
            event_field("dest_ip").label("dest_ip"),
            event_field("user").label("user"),
            event_field("severity").label("severity"),
            literal(None, type_=Integer).label("alert_level"),
            event_field("action").label("action"),
            literal(None, type_=String).label("mitre_technique"),
            IngestedEvent.normalized_event.label("normalized_event"),
            IngestedEvent.raw_event.label("raw_event"),
            IngestedEvent.ocsf_event.label("ocsf_event"),
        ).where(*event_filters)

    alerts = None
    if record_type in {"all", "alerts"}:
        alert_filters = [
            DetectionAlert.ts >= start_time,
            DetectionAlert.ts < end_time,
        ]
        if normalized_query:
            search_pattern = literal_contains(normalized_query)
            alert_filters.append(
                or_(
                    DetectionAlert.description.ilike(search_pattern, escape="\\"),
                    DetectionAlert.log.ilike(search_pattern, escape="\\"),
                    DetectionAlert.source_ip.ilike(search_pattern, escape="\\"),
                )
            )
        if hostname:
            alert_filters.append(
                DetectionAlert.hostname.ilike(
                    literal_contains(hostname.strip()), escape="\\"
                )
            )
        if agent_id:
            alert_filters.append(DetectionAlert.agent_id == agent_id.strip())
        if source_type:
            alert_filters.append(false())
        if event_id:
            alert_filters.append(
                DetectionAlert.log.ilike(
                    literal_contains(f"EventID={event_id}"), escape="\\"
                )
            )
        if attack_types is not None:
            alert_filters.append(DetectionAlert.mitre_technique.in_(technique_ids))
        alert_structured = structured_clause("alerts")
        if alert_structured is not None:
            alert_filters.append(alert_structured)

        alerts = select(
            literal("alert", type_=String).label("record_type"),
            DetectionAlert.id.label("id"),
            DetectionAlert.ts.label("timestamp"),
            DetectionAlert.hostname.label("hostname"),
            DetectionAlert.agent_id.label("agent_id"),
            literal(None, type_=String).label("source_type"),
            literal(None, type_=String).label("event_id"),
            (func.coalesce(DetectionAlert.description, "") + " "
             + func.coalesce(DetectionAlert.log, "")).label("message"),
            alert_field("source_ip").label("source_ip"),
            alert_field("dest_ip").label("dest_ip"),
            alert_field("user").label("user"),
            alert_field("severity").label("severity"),
            DetectionAlert.level.label("alert_level"),
            alert_field("action").label("action"),
            DetectionAlert.mitre_technique.label("mitre_technique"),
            literal(None, type_=IngestedEvent.normalized_event.type).label("normalized_event"),
            literal(None, type_=IngestedEvent.raw_event.type).label("raw_event"),
            literal(None, type_=IngestedEvent.ocsf_event.type).label("ocsf_event"),
        ).where(*alert_filters)

    statements = [statement for statement in (events, alerts) if statement is not None]
    if not statements:
        return {
            "total": 0,
            "limit": limit,
            "offset": offset,
            "next_offset": None,
            "results": [],
        }
    records = union_all(*statements).subquery()
    with SessionLocal() as session:
        if timeout_seconds is not None and session.bind.dialect.name == "postgresql":
            bounded_timeout = max(1, min(int(timeout_seconds), 30))
            session.execute(
                select(func.set_config(
                    "statement_timeout",
                    f"{bounded_timeout * 1000}ms",
                    True,
                ))
            )
        total = session.scalar(select(func.count()).select_from(records)) or 0
        rows = session.execute(
            select(records)
            .order_by(
                records.c.timestamp.desc(),
                records.c.id.desc(),
                records.c.record_type.asc(),
            )
            .offset(offset)
            .limit(limit)
        ).mappings()
        results = [dict(row) for row in rows]

    techniques = _attack_v14_techniques()
    for result in results:
        if result["record_type"] == "event":
            result["normalized_event"] = _normalized_event_with_raw(
                result["normalized_event"], result.pop("raw_event", None)
            )
        else:
            result.pop("raw_event", None)
        technique = techniques.get(result.pop("mitre_technique", None), {})
        result["mitre_tactics"] = technique.get("tactics", [])

    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "next_offset": offset + limit if offset + limit < total else None,
        "results": results,
    }


def _entity_user_variants(value: str) -> set[str]:
    normalized = value.strip().casefold()
    if "\\" in normalized:
        domain, username = normalized.rsplit("\\", 1)
        return {normalized, username, f"{username}@{domain}"}
    if "@" in normalized:
        username, domain = normalized.split("@", 1)
        return {normalized, username, f"{domain}\\{username}"}
    return {normalized}


def _entity_user_condition(value: str, user_expressions: list[Any]):
    normalized = value.strip().casefold()
    variants = _entity_user_variants(normalized)
    conditions = [
        func.lower(expression).in_(variants)
        for expression in user_expressions
    ]
    if "\\" not in normalized and "@" not in normalized:
        escaped = (
            normalized.replace("\\", "\\\\")
            .replace("%", "\\%")
            .replace("_", "\\_")
        )
        domain_suffix = f"%\\\\{escaped}"
        upn_prefix = f"{escaped}@%"
        conditions.extend(
            func.lower(expression).like(pattern, escape="\\")
            for expression in user_expressions
            for pattern in (domain_suffix, upn_prefix)
        )
    return or_(*conditions)


def _entity_event_expressions() -> dict[str, Any]:
    normalized = IngestedEvent.normalized_event
    fields = normalized.op("->")(literal_column("'fields'"))
    user_values = [
        type_coerce(normalized.op("->>")(literal_column(f"'{key}'")), String())
        for key in ("user", "user_name", "username", "User", "UserName")
    ]
    user_values.extend(
        type_coerce(fields.op("->>")(literal_column(f"'{key}'")), String())
        for key in (
            "user", "user_name", "username", "User", "UserName",
            "TargetUserName", "SubjectUserName", "AccountName", "Account Name",
            "MemberName",
        )
    )
    return {
        "source_ip": IngestedEvent.src_ip,
        "dest_ip": IngestedEvent.dst_ip,
        "host_ip": IngestedEvent.host_ip_norm,
        "user": func.coalesce(*user_values),
        "user_norm": IngestedEvent.user_norm,
        "users": user_values,
    }


def _entity_event_condition(entity_type: str, value: str):
    normalized = IngestedEvent.normalized_event
    expressions = _entity_event_expressions()
    if entity_type == "host":
        hostname = func.lower(IngestedEvent.hostname)
        normalized_host = value.strip().casefold().rstrip(".")
        short_host = normalized_host.split(".", 1)[0]
        if "." in normalized_host:
            return or_(
                hostname == normalized_host,
                hostname == short_host,
            )
        escaped_short_host = (
            short_host.replace("\\", "\\\\")
            .replace("%", "\\%")
            .replace("_", "\\_")
        )
        return or_(
            hostname == normalized_host,
            hostname.like(f"{escaped_short_host}.%", escape="\\"),
        )
    if entity_type == "ip":
        return or_(*(
            func.lower(expression) == value.casefold()
            for expression in (
                expressions["source_ip"],
                expressions["dest_ip"],
                expressions["host_ip"],
            )
        ))
    if entity_type == "user":
        return _entity_user_condition(value, [expressions["user_norm"]])
    raise ValueError("entity_type must be host, ip, or user")


def _parse_timeline_datetime(value: Any) -> Optional[datetime]:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def search_entity_events(
    entity_type: str,
    value: str,
    *,
    start_time: datetime,
    end_time: datetime,
    source_types: Optional[list[str]] = None,
    user_account: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
    sort: str = "desc",
    timeout_seconds: int = 10,
) -> dict[str, Any]:
    if entity_type not in {"host", "ip", "user"}:
        raise ValueError("entity_type must be host, ip, or user")
    if start_time.tzinfo is None:
        start_time = start_time.replace(tzinfo=timezone.utc)
    if end_time.tzinfo is None:
        end_time = end_time.replace(tzinfo=timezone.utc)
    if start_time >= end_time or end_time - start_time > timedelta(days=90):
        raise ValueError("time window must be positive and no longer than 90 days")
    if not 1 <= limit <= 100 or not 0 <= offset <= 10000:
        raise ValueError("pagination is outside the supported bounds")
    if sort not in {"asc", "desc"}:
        raise ValueError("sort must be asc or desc")
    if source_types and (len(source_types) > 20 or any(len(item) > 32 for item in source_types)):
        raise ValueError("source_type filters are outside the supported bounds")
    if user_account is not None:
        user_account = user_account.strip()
        if entity_type != "user":
            raise ValueError("user_account can only be used with user entities")
        if not user_account or len(user_account) > 256:
            raise ValueError("user_account must contain 1 to 256 characters")

    entity_match = _entity_event_condition(entity_type, value)
    time_conditions = (
        IngestedEvent.event_time >= start_time,
        IngestedEvent.event_time < end_time,
    )
    base_conditions = (entity_match, *time_conditions)
    filtered_conditions = list(base_conditions)
    if source_types:
        filtered_conditions.append(IngestedEvent.source_type.in_(source_types))
    expressions = _entity_event_expressions()
    if user_account:
        filtered_conditions.append(
            func.lower(expressions["user_norm"]) == user_account.casefold()
        )
    normalized = IngestedEvent.normalized_event
    fields = normalized["fields"]
    summary = func.coalesce(
        normalized["message"].as_string(),
        normalized["log"].as_string(),
        fields["Message"].as_string(),
        fields["message"].as_string(),
        fields["Image"].as_string(),
        fields["CommandLine"].as_string(),
    )
    action = func.coalesce(
        normalized["action"].as_string(),
        normalized["Action"].as_string(),
        fields["action"].as_string(),
        fields["Action"].as_string(),
    )
    severity = func.coalesce(
        normalized["severity"].as_string(),
        normalized["level"].as_string(),
        fields["severity"].as_string(),
        fields["Severity"].as_string(),
    )
    account_expressions = expressions["users"] if entity_type == "user" else []
    query = select(
        IngestedEvent.id,
        IngestedEvent.event_time,
        IngestedEvent.hostname,
        IngestedEvent.agent_id,
        IngestedEvent.source_type,
        IngestedEvent.event_id,
        expressions["source_ip"].label("source_ip"),
        expressions["dest_ip"].label("dest_ip"),
        action.label("action"),
        severity.label("severity"),
        summary.label("summary"),
    ).where(*filtered_conditions)

    with SessionLocal() as session:
        if session.bind.dialect.name == "postgresql":
            session.execute(select(func.set_config(
                "statement_timeout",
                f"{max(1, min(int(timeout_seconds), 30)) * 1000}ms",
                True,
            )))
        total = session.scalar(
            select(func.count()).select_from(IngestedEvent).where(*filtered_conditions)
        ) or 0
        source_type_rows = session.scalars(
            select(IngestedEvent.source_type)
            .where(*base_conditions)
            .distinct()
            .order_by(IngestedEvent.source_type.asc())
        ).all()
        ordering = (
            (IngestedEvent.event_time.asc(), IngestedEvent.id.asc())
            if sort == "asc"
            else (IngestedEvent.event_time.desc(), IngestedEvent.id.desc())
        )
        rows = session.execute(
            query.order_by(*ordering).offset(offset).limit(limit)
        ).mappings().all()
        events = []
        for row in rows:
            item = {
                "id": row["id"],
                "event_time": row["event_time"].isoformat(),
                "hostname": row["hostname"],
                "agent_id": row["agent_id"],
                "source_type": row["source_type"],
                "event_id": row["event_id"],
                "source_ip": row["source_ip"],
                "dest_ip": row["dest_ip"],
                "action": row["action"],
                "severity": row["severity"],
                "summary": row["summary"],
                "alert_id": None,
                "case_id": None,
            }
            events.append(item)
        account_forms: set[str] = set()
        account_forms_truncated = False
        if account_expressions:
            account_form_union = union_all(
                *(
                    select(expression.label("account_form")).where(*filtered_conditions)
                    for expression in account_expressions
                )
            ).subquery()
            account_form_column = account_form_union.c.account_form
            account_form_rows = session.scalars(
                select(account_form_column)
                .where(or_(
                    account_form_column.like(r"%\\%", escape="\\"),
                    account_form_column.like("%@%"),
                ))
                .distinct()
                .order_by(func.lower(account_form_column), account_form_column)
                .limit(101)
            ).all()
            account_forms_truncated = len(account_form_rows) > 100
            account_forms = {
                account.strip()
                for account in account_form_rows[:100]
                if isinstance(account, str) and account.strip()
            }
        if events:
            ids = {str(item["event_id"]) for item in events if item["event_id"] is not None}
            hostnames = {
                item["hostname"].casefold()
                for item in events
                if item["hostname"]
            }
            if ids and hostnames:
                alert_rows = session.scalars(
                    select(DetectionAlert).where(
                        DetectionAlert.event_id.in_(ids),
                        func.lower(DetectionAlert.hostname).in_(hostnames),
                    )
                ).all()
                events_by_source = {}
                for item in events:
                    event_time = _parse_timeline_datetime(item["event_time"])
                    if (
                        event_time is None
                        or item["event_id"] is None
                        or not item["hostname"]
                        or not item["source_type"]
                    ):
                        continue
                    key = (
                        item["hostname"].casefold(),
                        str(item["event_id"]),
                        item["source_type"].casefold(),
                    )
                    events_by_source.setdefault(key, []).append((item, event_time))

                matched_alert_ids: dict[int, set[int]] = {}
                for alert in alert_rows:
                    if not isinstance(alert.matched_events, list):
                        continue
                    alert_event_ids: set[int] = set()
                    for matched_event in alert.matched_events:
                        if not isinstance(matched_event, dict):
                            continue
                        matched_hostname = str(matched_event.get("hostname") or "").casefold()
                        matched_id = str(matched_event.get("event_id") or "")
                        matched_source = str(
                            matched_event.get("source_type")
                            or matched_event.get("source")
                            or ""
                        ).casefold()
                        matched_time = _parse_timeline_datetime(
                            matched_event.get("event_time")
                        )
                        if not matched_hostname or not matched_id or not matched_source or not matched_time:
                            continue
                        candidates = events_by_source.get(
                            (matched_hostname, matched_id, matched_source),
                            [],
                        )
                        exact_candidates = [
                            candidate
                            for candidate, event_time in candidates
                            if abs((matched_time - event_time).total_seconds()) <= 1
                        ]
                        if len(exact_candidates) == 1:
                            alert_event_ids.add(exact_candidates[0]["id"])
                    for event_id in alert_event_ids:
                        matched_alert_ids.setdefault(event_id, set()).add(alert.id)

                for item in events:
                    alert_ids = matched_alert_ids.get(item["id"], set())
                    if len(alert_ids) == 1:
                        alert_id = next(iter(alert_ids))
                        alert = next(
                            (candidate for candidate in alert_rows if candidate.id == alert_id),
                            None,
                        )
                        if alert:
                            item["alert_id"] = alert.id
                            item["case_id"] = alert.case_id

    return {
        "items": events,
        "total": total,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "next_offset": offset + limit if offset + limit < total else None,
        },
        "source_types": list(source_type_rows),
        "matched_accounts": sorted(account_forms, key=str.casefold),
        "matched_accounts_truncated": account_forms_truncated,
        "start": start_time.isoformat(),
        "end": end_time.isoformat(),
    }


def get_entity_event_raw(
    entity_type: str,
    value: str,
    event_id: int,
    *,
    max_bytes: int = 131072,
) -> Optional[dict[str, Any]]:
    condition = _entity_event_condition(entity_type, value)
    with SessionLocal() as session:
        row = session.execute(
            select(
                IngestedEvent.id,
                IngestedEvent.normalized_event,
                IngestedEvent.raw_event,
                IngestedEvent.ocsf_event,
            ).where(IngestedEvent.id == event_id, condition)
        ).mappings().first()
    if row is None:
        return None
    evidence = {
        "normalized_event": _normalized_event_with_raw(
            row["normalized_event"], row["raw_event"]
        ),
        "ocsf_event": row["ocsf_event"],
    }
    return {"event_id": row["id"], **redact_evidence_payload(evidence, max_bytes=max_bytes)}


def search_field_values(
    field_name: str,
    prefix: str = "",
    limit: int = 20,
) -> list[str]:
    definition = SEARCH_FIELD_DEFINITIONS.get(field_name)
    if definition is None or not definition.get("suggestions"):
        raise ValueError("suggestions are not available for this field")
    if not 1 <= limit <= 50 or len(prefix) > 128:
        raise ValueError("suggestion query is outside the supported bounds")
    pattern = prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    expressions = []
    if "events" in definition["scopes"]:
        expression = {
            "hostname": IngestedEvent.hostname,
            "agent_id": IngestedEvent.agent_id,
            "source_type": IngestedEvent.source_type,
        }[field_name]
        expressions.append(
            select(expression.label("value"))
            .distinct()
            .where(expression.is_not(None), expression.ilike(pattern, escape="\\"))
            .order_by(expression)
            .limit(limit)
        )
    if "alerts" in definition["scopes"]:
        expression = {
            "hostname": DetectionAlert.hostname,
            "agent_id": DetectionAlert.agent_id,
        }[field_name]
        expressions.append(
            select(expression.label("value"))
            .distinct()
            .where(expression.is_not(None), expression.ilike(pattern, escape="\\"))
            .order_by(expression)
            .limit(limit)
        )
    values: set[str] = set()
    with SessionLocal() as session:
        if session.bind.dialect.name == "postgresql":
            session.execute(select(func.set_config("statement_timeout", "2000ms", True)))
        for expression in expressions:
            values.update(
                value for value in session.scalars(expression).all()
                if isinstance(value, str) and value
            )
    return sorted(values, key=str.casefold)[:limit]


def get_alerts(
    min_level: int = 0,
    agent_id: Optional[str] = None,
    limit: int = 100,
    synthetic: bool = False,
    *,
    exclude_agent_id: Optional[str] = None,
    max_level: Optional[int] = None,
    hostname: Optional[str] = None,
    source_ip: Optional[str] = None,
    rule_id: Optional[int] = None,
    status: Optional[str] = None,
    since: Optional[datetime] = None,
    until: Optional[datetime] = None,
    include_synthetic: bool = False,
    before_id: Optional[int] = None,
    before_ts: Optional[datetime] = None,
    include_event_details: bool = True,
) -> list[dict]:
    stmt = select(DetectionAlert).where(DetectionAlert.level >= min_level)
    if not include_synthetic:
        stmt = stmt.where(DetectionAlert.synthetic.is_(synthetic))

    if agent_id:
        stmt = stmt.where(DetectionAlert.agent_id == agent_id)
    if exclude_agent_id:
        stmt = stmt.where(DetectionAlert.agent_id != exclude_agent_id)
    if max_level is not None:
        stmt = stmt.where(DetectionAlert.level <= max_level)
    if hostname:
        stmt = stmt.where(DetectionAlert.hostname.ilike(f"%{hostname}%"))
    if source_ip:
        stmt = stmt.where(DetectionAlert.source_ip == source_ip)
    if rule_id is not None:
        stmt = stmt.where(DetectionAlert.rule_id == rule_id)
    if status:
        stmt = stmt.where(DetectionAlert.status == status)
    if since is not None:
        stmt = stmt.where(DetectionAlert.ts >= since)
    if until is not None:
        stmt = stmt.where(DetectionAlert.ts <= until)
    if before_ts is not None and before_id is not None:
        if engine.dialect.name == "sqlite":
            alert_time = func.julianday(DetectionAlert.ts)
            cursor_time = func.julianday(before_ts.isoformat())
        else:
            alert_time = DetectionAlert.ts
            cursor_time = before_ts
        stmt = stmt.where(or_(
            alert_time < cursor_time,
            and_(
                alert_time == cursor_time,
                DetectionAlert.id < before_id,
            ),
        ))
    elif before_id is not None:
        stmt = stmt.where(DetectionAlert.id < before_id)

    stmt = stmt.order_by(
        DetectionAlert.ts.desc(),
        DetectionAlert.id.desc(),
    ).limit(max(1, min(limit, 1000)))

    with SessionLocal() as session:
        alerts = session.scalars(stmt).all()
        return [
            _serialize_alert(alert, include_event_details=include_event_details)
            for alert in alerts
        ]


def _uses_snapshots(session) -> bool:
    return session.get_bind().dialect.name == "postgresql"


def alert_change_cursor() -> str:
    """Return the point from which :func:`get_alert_changes` reports changes."""
    with SessionLocal() as session:
        if _uses_snapshots(session):
            return session.scalar(sql_text("SELECT pg_current_snapshot()::text"))
        return str(session.scalar(select(func.max(DetectionAlert.change_xid))) or 0)


def get_alert_changes(cursor: str) -> tuple[str, list[tuple[Optional[str], bool, dict]]]:
    """Return alerts saved or changed since ``cursor``, and the cursor to use next.

    Each change is the current owner of the alert's agent, whether the alert is
    new, and the alert. The caller must have no agent scope, and must check the
    owner before showing an alert to anyone.

    On PostgreSQL the cursor is a snapshot. Alert IDs and timestamps are assigned
    before a transaction commits, so a cursor built on either skips alerts whose
    transaction commits late. A snapshot also names the transactions still running.
    """
    with SessionLocal() as session:
        if _uses_snapshots(session):
            # The next cursor must be the snapshot that these alerts are read from.
            session.connection(execution_options={"isolation_level": "REPEATABLE READ"})
            next_cursor = session.scalar(
                sql_text("SELECT pg_current_snapshot()::text")
            )
            unseen = "NOT pg_visible_in_snapshot(alerts.{}::text::xid8, CAST(:cursor AS pg_snapshot))"
            is_new = sql_text(unseen.format("created_xid"))
            # The range lets PostgreSQL use the index. Its upper end leaves out marks
            # that a dump carried over from a server with higher transaction IDs.
            changed = and_(
                DetectionAlert.change_xid >= int(cursor.split(":")[0]),
                DetectionAlert.change_xid < int(next_cursor.split(":")[1]),
                sql_text(unseen.format("change_xid")),
            )
            parameters = {"cursor": cursor}
        else:
            next_cursor = str(
                session.scalar(select(func.max(DetectionAlert.change_xid))) or cursor
            )
            is_new = DetectionAlert.created_xid > int(cursor)
            changed = and_(
                DetectionAlert.change_xid > int(cursor),
                DetectionAlert.change_xid <= int(next_cursor),
            )
            parameters = {}
        rows = session.execute(
            select(DetectionAlert, Agent.owner_user_id, type_coerce(is_new, Boolean))
            .join(Agent, Agent.agent_id == DetectionAlert.agent_id)
            .where(DetectionAlert.synthetic.is_(False), changed)
            .order_by(DetectionAlert.id),
            parameters,
        ).all()
        return next_cursor, [
            (owner, bool(new), _serialize_alert(alert)) for alert, owner, new in rows
        ]


def get_detection_incidents(
    *,
    limit: int = 100,
    offset: int = 0,
    include_synthetic: bool = False,
) -> list[dict]:
    stmt = select(DetectionIncident)
    if not include_synthetic:
        stmt = stmt.where(DetectionIncident.synthetic.is_(False))
    stmt = stmt.order_by(
        DetectionIncident.last_seen.desc(), DetectionIncident.id.desc()
    ).offset(max(0, offset)).limit(max(1, min(limit, 200)))
    with SessionLocal() as session:
        return [_serialize_incident(row) for row in session.scalars(stmt).all()]


def get_detection_incident(
    incident_id: int,
    *,
    include_synthetic: bool = False,
) -> dict | None:
    stmt = select(DetectionIncident).where(DetectionIncident.id == incident_id)
    if not include_synthetic:
        stmt = stmt.where(DetectionIncident.synthetic.is_(False))
    with SessionLocal() as session:
        incident = session.scalar(stmt)
        return _serialize_incident(incident) if incident is not None else None


def get_entity_risk_scores(
    *,
    limit: int = 100,
    include_synthetic: bool = False,
) -> list[dict]:
    now = datetime.now(timezone.utc)
    with SessionLocal() as session:
        stmt = select(EntityRiskState)
        if not include_synthetic:
            stmt = stmt.where(EntityRiskState.synthetic.is_(False))
        rows = session.scalars(stmt).all()
        if _agent_scope.get() is not None:
            # Risk rows carry no agent, so keep the entities named in this
            # caller's own alerts.
            cutoff = now - timedelta(days=_ENTITY_RISK_RETENTION_DAYS)
            visible = {
                entity
                for alert in session.execute(
                    select(
                        DetectionAlert.hostname,
                        DetectionAlert.user_name,
                        DetectionAlert.source_ip,
                    ).where(DetectionAlert.ts >= cutoff).distinct()
                )
                for entity in _entity_risk_values(alert)
            }
            rows = [row for row in rows if (row.entity_type, row.entity_value) in visible]
    scored = []
    for row in rows:
        last_seen = _as_utc(row.last_seen)
        age_seconds = max(0.0, (now - last_seen).total_seconds())
        score = row.risk_score * (2 ** (-age_seconds / _ENTITY_RISK_HALF_LIFE_SECONDS))
        if score < 0.1:
            continue
        scored.append(
            {
                "entity_type": row.entity_type,
                "entity_value": row.entity_value,
                "risk_score": round(score, 2),
                "last_seen": last_seen.isoformat(),
                "synthetic": bool(row.synthetic),
            }
        )
    scored.sort(key=lambda item: (-item["risk_score"], item["entity_type"], item["entity_value"]))
    return scored[: max(1, min(limit, 500))]


def create_case_from_incident(
    incident_id: int,
    actor: dict[str, Any],
) -> dict | None:
    with SessionLocal() as session:
        incident = session.scalar(
            select(DetectionIncident)
            .where(
                DetectionIncident.id == incident_id,
                DetectionIncident.synthetic.is_(False),
            )
            .with_for_update()
        )
        if incident is None:
            return None
        if incident.case_id is not None:
            case = session.scalar(
                select(Case)
                .options(
                    selectinload(Case.notes),
                    selectinload(Case.alerts),
                    selectinload(Case.evidence),
                )
                .where(Case.id == incident.case_id)
            )
            return _serialize_case(case) if case is not None else None

        alerts = session.scalars(
            select(DetectionAlert)
            .where(
                DetectionAlert.incident_id == incident.id,
                DetectionAlert.id.in_(
                    [
                        entry["alert_id"]
                        for entry in incident.event_timeline or []
                        if isinstance(entry.get("alert_id"), int)
                    ]
                ),
            )
            .order_by(DetectionAlert.ts, DetectionAlert.id)
        ).all()
        if any(alert.case_id is not None for alert in alerts):
            raise IncidentCaseConflict(
                "one or more incident alerts are already linked to a case"
            )

        username = str(
            actor.get("preferred_username") or actor.get("name") or actor["sub"]
        )
        case = Case(
            title=incident.title[:128],
            status="open",
            level=incident.level,
            owner=username[:64],
            owner_sub=str(actor["sub"]),
        )
        session.add(case)
        session.flush()
        for alert in alerts:
            alert.case_id = case.id
            _record_audit(
                session,
                "alert",
                str(alert.id),
                "case_linked",
                actor,
                {"fromCaseId": None, "toCaseId": f"C-{case.id:03d}"},
            )
        incident.case_id = case.id
        _record_audit(
            session,
            "case",
            f"C-{case.id:03d}",
            "case_created_from_incident",
            actor,
            {
                "incidentId": incident.id,
                "status": case.status,
                "severity": _severity(incident.level),
                "title": case.title,
                "alertCount": len(alerts),
            },
        )
        _record_audit(
            session,
            "incident",
            str(incident.id),
            "case_linked",
            actor,
            {"caseId": f"C-{case.id:03d}"},
        )
        session.commit()
        saved = session.scalar(
            select(Case)
            .options(
                selectinload(Case.notes),
                selectinload(Case.alerts),
                selectinload(Case.evidence),
            )
            .where(Case.id == case.id)
        )
        return _serialize_case(saved) if saved is not None else None


def get_alert(alert_id: str) -> Optional[dict]:
    if not alert_id.isdecimal():
        return None
    with SessionLocal() as session:
        alert = session.get(DetectionAlert, int(alert_id))
        return _serialize_alert(alert) if alert is not None else None


def update_alert_status(
    alert_id: str,
    status: Optional[str],
    actor: dict[str, Any],
) -> Optional[dict]:
    if not alert_id.isdecimal():
        return None

    with SessionLocal() as session:
        alert = session.get(DetectionAlert, int(alert_id))
        if alert is None:
            return None
        if status is not None and status != alert.status:
            previous_status = alert.status
            alert.status = status
            alert.aggregation_key = None
            alert.aggregation_bucket = None
            _record_audit(
                session,
                "alert",
                str(alert.id),
                "status_changed",
                actor,
                {"from": previous_status, "to": status},
            )
            session.commit()
        session.refresh(alert)
        return _serialize_alert(alert)


def get_agents() -> list[dict]:
    now = datetime.now(timezone.utc)

    with SessionLocal() as session:
        agents = session.scalars(select(Agent)).all()
        result = []

        for agent in agents:
            heartbeat = agent.last_heartbeat_at
            if heartbeat is not None and heartbeat.tzinfo is None:
                heartbeat = heartbeat.replace(tzinfo=timezone.utc)
            last_event = agent.last_event_at
            if last_event is not None and last_event.tzinfo is None:
                last_event = last_event.replace(tzinfo=timezone.utc)
            last_seen = agent.last_seen
            if last_seen is not None and last_seen.tzinfo is None:
                last_seen = last_seen.replace(tzinfo=timezone.utc)
            recent_activity = any(
                timestamp is not None and (now - timestamp).total_seconds() <= 90
                for timestamp in (heartbeat, last_event, last_seen)
            )
            never_connected = heartbeat is None and last_event is None and last_seen is None and bool(agent.token_hash)
            online = heartbeat is not None and (now - heartbeat).total_seconds() <= 90
            online = online or recent_activity
            if agent.disabled or agent.status == "disabled":
                runtime_status = "disabled"
            elif online:
                runtime_status = "active"
            elif never_connected:
                runtime_status = "never connected"
            else:
                runtime_status = "disconnected"

            result.append(
                {
                    "agent_id": agent.agent_id,
                    "hostname": agent.hostname,
                    "last_seen": agent.last_seen,
                    "status": runtime_status,
                    "last_ip": agent.last_ip,
                    "os": agent.os,
                    "version": agent.version,
                    "collector_host": agent.collector_host,
                    "last_heartbeat_at": agent.last_heartbeat_at,
                    "last_event_at": agent.last_event_at,
                    "owner_user_id": agent.owner_user_id,
                }
            )

        return result


def get_host_graphs(
    hostname: str,
    start_time: datetime,
    end_time: datetime,
    *,
    bucket_count: int,
    top_n: int = 10,
    port_scan_threshold: int = 20,
    timeout_seconds: int = 10,
) -> dict[str, Any]:
    if start_time.tzinfo is None:
        start_time = start_time.replace(tzinfo=timezone.utc)
    if end_time.tzinfo is None:
        end_time = end_time.replace(tzinfo=timezone.utc)
    if end_time <= start_time or not 1 <= bucket_count <= 48:
        raise ValueError("invalid host graph time range")
    if not 1 <= top_n <= 25:
        raise ValueError("top_n must be between 1 and 25")
    if not 1 <= port_scan_threshold <= 10_000:
        raise ValueError("port_scan_threshold must be between 1 and 10000")

    interval = (end_time - start_time) / bucket_count
    bucket_starts = [start_time + interval * index for index in range(bucket_count)]
    bucket_ends = [*bucket_starts[1:], end_time]
    event_bucket = case(
        *[
            (
                and_(
                    IngestedEvent.event_time >= bucket_start,
                    IngestedEvent.event_time < bucket_end,
                ),
                index,
            )
            for index, (bucket_start, bucket_end) in enumerate(zip(bucket_starts, bucket_ends))
        ],
        else_=-1,
    )
    alert_bucket = case(
        *[
            (
                and_(
                    DetectionAlert.ts >= bucket_start,
                    DetectionAlert.ts < bucket_end,
                ),
                index,
            )
            for index, (bucket_start, bucket_end) in enumerate(zip(bucket_starts, bucket_ends))
        ],
        else_=-1,
    )
    event_filters = (
        _entity_event_condition("host", hostname),
        IngestedEvent.event_time >= start_time,
        IngestedEvent.event_time < end_time,
        IngestedEvent.synthetic.is_(False),
    )
    alert_filters = (
        _host_record_condition(DetectionAlert.hostname, hostname),
        DetectionAlert.ts >= start_time,
        DetectionAlert.ts < end_time,
        DetectionAlert.synthetic.is_(False),
    )

    def json_text(column, *keys: str):
        return [
            type_coerce(
                column.op("->>")(literal_column(f"'{key}'")),
                String(),
            )
            for key in keys
        ]

    def nested_json_text(column, parent: str, *keys: str):
        nested = column.op("->")(literal_column(f"'{parent}'"))
        return [
            type_coerce(
                nested.op("->>")(literal_column(f"'{key}'")),
                String(),
            )
            for key in keys
        ]

    normalized = IngestedEvent.normalized_event
    fields = normalized.op("->")(literal_column("'fields'"))
    ocsf = IngestedEvent.ocsf_event
    process_name = func.coalesce(
        *json_text(normalized, "process_name", "processName"),
        *json_text(fields, "Image", "ImagePath", "NewProcessName", "process_name"),
        *nested_json_text(ocsf, "process", "name"),
    )
    source_ip = func.coalesce(
        *json_text(normalized, "source_ip", "src_ip", "SourceIp", "SourceAddress"),
        *json_text(fields, "source_ip", "src_ip", "SourceIp", "SourceAddress"),
        *nested_json_text(ocsf, "src_endpoint", "ip"),
    )
    destination_port = func.coalesce(
        *json_text(normalized, "destination_port", "dest_port", "dst_port", "DestinationPort"),
        *json_text(fields, "destination_port", "dest_port", "dst_port", "DestinationPort"),
        *nested_json_text(ocsf, "dst_endpoint", "port"),
    )
    severity_text = func.lower(func.coalesce(
        *json_text(normalized, "severity", "severity_name"),
        *json_text(fields, "severity", "severity_name", "Severity"),
        *json_text(ocsf, "severity"),
    ))
    event_level = func.coalesce(
        *json_text(normalized, "level"),
        *json_text(fields, "level"),
    )
    ocsf_severity_id = json_text(ocsf, "severity_id")[0]
    event_severity = case(
        (severity_text.in_(("critical", "crit", "fatal", "emergency", "alert")), "critical"),
        (severity_text.in_(("high", "error", "severe")), "high"),
        (severity_text.in_(("medium", "moderate", "warning", "warn")), "medium"),
        (severity_text.in_(("low", "info", "informational", "notice", "debug")), "low"),
        (ocsf_severity_id.in_(("5", "6")), "critical"),
        (ocsf_severity_id == "4", "high"),
        (ocsf_severity_id == "3", "medium"),
        (ocsf_severity_id.in_(("1", "2")), "low"),
        (event_level.in_(("13", "14", "15")), "critical"),
        (event_level.in_(("10", "11", "12")), "high"),
        (event_level.in_(("6", "7", "8", "9")), "medium"),
        (event_level.in_(("1", "2", "3", "4", "5")), "low"),
        else_=None,
    )
    destination_port_counts = (
        select(destination_port, func.count().label("count"))
        .where(*event_filters, destination_port.is_not(None), destination_port != "")
        .group_by(destination_port)
        .order_by(func.count().desc(), destination_port.asc())
        .limit(top_n)
    )
    with SessionLocal() as session:
        is_postgresql = session.bind.dialect.name == "postgresql"
        if is_postgresql:
            session.execute(select(func.set_config(
                "statement_timeout",
                f"{max(1, min(int(timeout_seconds), 120)) * 1000}ms",
                True,
            )))
        process_label = process_name
        if is_postgresql:
            process_label = func.regexp_replace(
                func.regexp_replace(process_name, r"^.*[\\/]+", ""),
                r"\s+.*$",
                "",
            )
        process_counts = (
            select(process_label, func.count().label("count"))
            .where(*event_filters, process_label.is_not(None), process_label != "")
            .group_by(process_label)
            .order_by(func.count().desc(), process_label.asc())
            .limit(top_n if is_postgresql else min(top_n * 5, 125))
        )
        event_bucket_rows = session.execute(
            select(event_bucket, event_severity, IngestedEvent.source_type, func.count())
            .where(*event_filters)
            .group_by(event_bucket, event_severity, IngestedEvent.source_type)
        ).all()
        alert_bucket_counts = session.execute(
            select(alert_bucket, DetectionAlert.level, func.count())
            .where(*alert_filters)
            .group_by(alert_bucket, DetectionAlert.level)
        ).all()
        alert_timeline_rows = session.execute(
            select(
                DetectionAlert.id,
                DetectionAlert.ts,
                DetectionAlert.level,
                DetectionAlert.rule_id,
                DetectionAlert.description,
                DetectionAlert.case_id,
            )
            .where(*alert_filters)
            .order_by(DetectionAlert.ts.desc(), DetectionAlert.id.desc())
            .limit(250)
        ).all()
        process_rows = session.execute(process_counts).all()
        source_ip_statistics = session.execute(
            select(
                source_ip,
                func.count(),
                func.count(func.distinct(destination_port)),
            )
            .where(
                *event_filters,
                source_ip.is_not(None),
                source_ip != "",
            )
            .group_by(source_ip)
            .order_by(func.count().desc(), source_ip.asc())
            .limit(top_n)
        ).all()
        source_ip_rows = [(ip, count) for ip, count, _ in source_ip_statistics]
        destination_port_rows = session.execute(destination_port_counts).all()
        agent_condition = _host_record_condition(Agent.hostname, hostname)
        agent_present = session.scalar(
            select(Agent.agent_id).where(agent_condition).limit(1)
        ) is not None
        port_scan_rows = [
            (ip, distinct_ports)
            for ip, _event_count, distinct_ports in source_ip_statistics
            if distinct_ports >= port_scan_threshold
        ]

    event_buckets: Counter = Counter()
    event_severity_by_bucket: dict[int, Counter] = {}
    source_totals: Counter = Counter()
    for bucket, severity, source, count in event_bucket_rows:
        bucket_index = int(bucket)
        event_buckets[bucket_index] += int(count)
        if severity:
            event_severity_by_bucket.setdefault(bucket_index, Counter())[str(severity)] += int(count)
        source_totals[source or "unknown"] += int(count)
    total_events = sum(event_buckets.values())

    severity_totals: Counter = Counter()
    alert_severity_by_bucket: dict[int, Counter] = {}
    total_alerts = 0
    for bucket, level, count in alert_bucket_counts:
        total_alerts += int(count)
        severity = (
            "critical" if level >= 13
            else "high" if level >= 10
            else "medium" if level >= 6
            else "low"
        )
        severity_totals[severity] += int(count)
        alert_severity_by_bucket.setdefault(int(bucket), Counter())[severity] += int(count)

    series = []
    for index, bucket_start in enumerate(bucket_starts):
        severities = alert_severity_by_bucket.get(index, Counter())
        event_severities = event_severity_by_bucket.get(index, Counter())
        series.append({
            "time": bucket_start.isoformat(),
            "count": int(event_buckets.get(index, 0)),
            "alerts": sum(severities.values()),
            **{
                severity: int(severities.get(severity, 0))
                for severity in ("critical", "high", "medium", "low")
            },
            "eventSeverities": {
                severity: int(event_severities.get(severity, 0))
                for severity in ("critical", "high", "medium", "low")
            },
        })

    alert_timeline = []
    for alert_id, timestamp, level, rule_id, description, case_id in alert_timeline_rows:
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        severity = (
            "critical" if level >= 13
            else "high" if level >= 10
            else "medium" if level >= 6
            else "low"
        )
        title, masked_title_values = redact_sensitive_text(str(description or "")[:200])
        alert_timeline.append({
            "id": alert_id,
            "time": timestamp.isoformat(),
            "severity": severity,
            "level": int(level),
            "ruleId": rule_id,
            "title": title,
            "titleRedacted": masked_title_values > 0,
            "caseId": case_id,
        })

    def as_top_values(rows):
        return [
            {"value": str(value), "count": int(count)}
            for value, count in rows
            if value is not None and str(value).strip()
        ]

    process_totals: Counter = Counter()
    for value, count in process_rows:
        if value is None:
            continue
        process_token = str(value).strip().split(None, 1)[0]
        process_name_only = ntpath.basename(process_token.replace("/", "\\"))
        if process_name_only:
            process_name_only, _ = redact_sensitive_text(process_name_only)
            process_totals[process_name_only] += int(count)

    return {
        "totalEvents": int(total_events),
        "totalAlerts": int(total_alerts),
        "hasTelemetry": bool(total_events or total_alerts),
        "hostKnown": bool(total_events or total_alerts or agent_present),
        "series": series,
        "bySource": [
            {"source": source or "unknown", "count": int(count)}
            for source, count in sorted(source_totals.items(), key=lambda row: row[0].casefold())
        ],
        "bySeverity": [
            {"severity": severity, "count": int(severity_totals.get(severity, 0))}
            for severity in ("critical", "high", "medium", "low")
        ],
        "topProcesses": [
            {"value": value, "count": count}
            for value, count in process_totals.most_common(top_n)
        ],
        "topSourceIps": as_top_values(source_ip_rows),
        "topDestinationPorts": as_top_values(destination_port_rows),
        "portScanThreshold": int(port_scan_threshold),
        "portScanHints": [
            {"sourceIp": str(ip), "distinctPorts": int(port_count)}
            for ip, port_count in port_scan_rows
        ],
        "alertTimeline": alert_timeline,
        "alertsTruncated": total_alerts > len(alert_timeline),
        "detailSampled": False,
        "detailSampleSize": 0,
    }


def _host_record_condition(hostname_column, hostname: str):
    normalized = hostname.strip().casefold().rstrip(".")
    short_host = normalized.split(".", 1)[0]
    if "." in normalized:
        return or_(
            func.lower(hostname_column) == normalized,
            func.lower(hostname_column) == short_host,
        )
    escaped_short_host = (
        short_host.replace("\\", "\\\\")
        .replace("%", "\\%")
        .replace("_", "\\_")
    )
    return or_(
        func.lower(hostname_column) == normalized,
        func.lower(hostname_column).like(f"{escaped_short_host}.%", escape="\\"),
    )


def get_host_list_event_stats(
    hostnames: Sequence[str],
    start_time: datetime,
    end_time: datetime,
    *,
    bucket_count: int = 12,
    timeout_seconds: int = 10,
) -> list[tuple[str, int, int]]:
    if not hostnames:
        return []
    if not 1 <= bucket_count <= 48 or end_time <= start_time:
        raise ValueError("invalid host list time range")
    interval = (end_time - start_time) / bucket_count
    bucket_starts = [start_time + interval * index for index in range(bucket_count)]
    bucket_ends = [*bucket_starts[1:], end_time]
    bucket = case(
        *[
            (
                and_(
                    IngestedEvent.event_time >= bucket_start,
                    IngestedEvent.event_time < bucket_end,
                ),
                index,
            )
            for index, (bucket_start, bucket_end) in enumerate(zip(bucket_starts, bucket_ends))
        ],
        else_=-1,
    )
    conditions = or_(*[
        _entity_event_condition("host", hostname)
        for hostname in dict.fromkeys(name.strip() for name in hostnames if name.strip())
    ])
    with SessionLocal() as session:
        if session.bind.dialect.name == "postgresql":
            session.execute(select(func.set_config(
                "statement_timeout",
                f"{max(1, min(int(timeout_seconds), 30)) * 1000}ms",
                True,
            )))
        return [
            (str(hostname).casefold(), int(bucket_index), int(count))
            for hostname, bucket_index, count in session.execute(
                select(IngestedEvent.hostname, bucket, func.count())
                .where(
                    conditions,
                    IngestedEvent.event_time >= start_time,
                    IngestedEvent.event_time < end_time,
                    IngestedEvent.synthetic.is_(False),
                )
                .group_by(IngestedEvent.hostname, bucket)
            ).all()
        ]


def get_host_list_alert_stats(
    start_time: datetime,
    end_time: datetime,
    *,
    timeout_seconds: int = 10,
) -> list[tuple[str, int, int]]:
    with SessionLocal() as session:
        if session.bind.dialect.name == "postgresql":
            session.execute(select(func.set_config(
                "statement_timeout",
                f"{max(1, min(int(timeout_seconds), 30)) * 1000}ms",
                True,
            )))
        return [
            (str(hostname).casefold(), int(max_level or 0), int(count))
            for hostname, max_level, count in session.execute(
                select(
                    DetectionAlert.hostname,
                    func.max(DetectionAlert.level),
                    func.count(),
                )
                .where(
                    DetectionAlert.ts >= start_time,
                    DetectionAlert.ts < end_time,
                    DetectionAlert.synthetic.is_(False),
                )
                .group_by(DetectionAlert.hostname)
            ).all()
        ]


CASE_ASSIGNMENT_TEAMS = (
    "Tier 1 Analyst",
    "Tier 2 Analyst",
    "Threat Hunter",
    "Incident Responder",
)


def _case_assignee_directory(
    session,
    actor: dict[str, Any],
    identity_directory: dict[str, Any] | None = None,
) -> dict[str, list[dict]]:
    if identity_directory is not None:
        return {
            "users": identity_directory["users"],
            "teams": identity_directory["teams"],
        }

    users: dict[str, str] = {}
    audit_rows = session.scalars(
        select(AuditLog)
        .where(
            AuditLog.entity_type == "case",
            AuditLog.actor_sub.is_not(None),
            AuditLog.actor_username.is_not(None),
        )
        .order_by(AuditLog.id.desc())
        .limit(5000)
    ).all()
    for entry in audit_rows:
        sub = str(entry.actor_sub or "").strip()
        username = str(entry.actor_username or "").strip()
        if sub and username and not sub.startswith("system:"):
            users.setdefault(sub, username)

    teams = list(CASE_ASSIGNMENT_TEAMS)
    team_set = set(teams)
    for owner_sub, owner in session.execute(
        select(Case.owner_sub, Case.owner).where(Case.owner_sub.is_not(None))
    ):
        if owner_sub and owner:
            users.setdefault(str(owner_sub), str(owner))
    for owner in session.scalars(
        select(Case.owner).where(Case.owner_sub.is_(None), Case.owner.is_not(None))
    ):
        if owner and owner != "Unassigned" and owner not in team_set:
            teams.append(owner)
            team_set.add(owner)

    actor_sub = str(actor["sub"])
    actor_username = str(
        actor.get("preferred_username") or actor.get("name") or actor_sub
    )
    users[actor_sub] = actor_username
    return {
        "users": [
            {"sub": sub, "username": username}
            for sub, username in sorted(users.items(), key=lambda item: item[1].casefold())
        ],
        "teams": teams,
    }


def get_case_assignees(actor: dict[str, Any]) -> dict[str, list[dict]]:
    identity_directory = get_keycloak_assignment_directory()
    with SessionLocal() as session:
        return _case_assignee_directory(session, actor, identity_directory)


def resolve_case_assignment(
    actor: dict[str, Any],
    *,
    assignment_type: Optional[str] = None,
    assignee_sub: Optional[str] = None,
    team: Optional[str] = None,
    owner: Optional[str] = None,
) -> tuple[str, Optional[str]]:
    if assignment_type is None:
        legacy_owner = (owner or "Tier 1 Analyst").strip()
        if legacy_owner == "__me__":
            return (
                str(actor.get("preferred_username") or actor.get("name") or actor["sub"])[:64],
                str(actor["sub"]),
            )
        if legacy_owner == "Unassigned":
            return "Unassigned", None
        if legacy_owner in CASE_ASSIGNMENT_TEAMS:
            return legacy_owner, None
        return legacy_owner[:64], str(actor["sub"])

    if assignment_type == "unassigned":
        return "Unassigned", None
    if assignment_type == "team":
        selected_team = (team or "").strip()
        directory = get_case_assignees(actor)
        if selected_team not in directory["teams"]:
            raise ValueError("Selected team is not available for case assignment.")
        return selected_team, None
    if assignment_type == "user":
        selected_sub = (assignee_sub or "").strip()
        directory = get_case_assignees(actor)
        assignee = next(
            (item for item in directory["users"] if item["sub"] == selected_sub),
            None,
        )
        if assignee is None:
            raise ValueError("Selected analyst is not in the case assignment roster.")
        return assignee["username"][:64], assignee["sub"]
    raise ValueError("Unsupported case assignment type.")


def get_cases() -> list[dict]:
    stmt = select(Case).options(
        selectinload(Case.notes),
        selectinload(Case.alerts),
        selectinload(Case.evidence),
    ).order_by(Case.id.desc())
    with SessionLocal() as session:
        return [_serialize_case(case) for case in session.scalars(stmt).all()]


def case_exists(case_id: str) -> bool:
    number = _case_number(case_id)
    if number is None:
        return False
    with SessionLocal() as session:
        return session.get(Case, number) is not None


def create_case(
    title: str,
    severity: str,
    actor: dict[str, Any],
    *,
    summary: Optional[str] = None,
    owner: Optional[str] = None,
    assignment_type: Optional[str] = None,
    assignee_sub: Optional[str] = None,
    team: Optional[str] = None,
) -> dict:
    owner, owner_sub = resolve_case_assignment(
        actor,
        assignment_type=assignment_type,
        assignee_sub=assignee_sub,
        team=team,
        owner=owner,
    )
    with SessionLocal() as session:
        case = Case(
            title=title,
            status="open",
            level=SEVERITY_LEVELS[severity],
            owner=owner,
            owner_sub=owner_sub,
            log=summary,
        )
        session.add(case)
        session.flush()
        _record_audit(
            session,
            "case",
            f"C-{case.id:03d}",
            "case_created",
            actor,
            {"status": case.status, "severity": severity, "title": title},
        )
        session.commit()
        saved = session.scalar(
            select(Case)
            .options(
                selectinload(Case.notes),
                selectinload(Case.alerts),
                selectinload(Case.evidence),
            )
            .where(Case.id == case.id)
        )
        return _serialize_case(saved)


def create_case_from_alerts(
    alert_ids: list[str],
    title: str,
    severity: str,
    actor: dict[str, Any],
    *,
    summary: Optional[str] = None,
    owner: Optional[str] = None,
    assignment_type: Optional[str] = None,
    assignee_sub: Optional[str] = None,
    team: Optional[str] = None,
) -> Optional[dict]:
    if (
        not alert_ids
        or len(alert_ids) > 50
        or len(set(alert_ids)) != len(alert_ids)
        or any(
            not alert_id.isascii()
            or not alert_id.isdecimal()
            or len(alert_id) > 19
            or alert_id.startswith("0")
            for alert_id in alert_ids
        )
    ):
        raise ValueError("alert_ids must contain 1 to 50 unique positive integer IDs")

    alert_numbers = [int(alert_id) for alert_id in alert_ids]
    with SessionLocal() as session:
        alerts = session.scalars(
            select(DetectionAlert)
            .where(DetectionAlert.id.in_(alert_numbers))
            .order_by(DetectionAlert.id)
            .with_for_update()
        ).all()
        if len(alerts) != len(alert_numbers):
            return None

        linked_alerts = [alert for alert in alerts if alert.case_id is not None]
        if linked_alerts:
            ids = ", ".join(str(alert.id) for alert in linked_alerts)
            raise CaseAlertConflict(f"alerts already linked to a case: {ids}")

        owner, owner_sub = resolve_case_assignment(
            actor,
            assignment_type=assignment_type,
            assignee_sub=assignee_sub,
            team=team,
            owner=owner,
        )
        case = Case(
            title=title,
            status="open",
            level=SEVERITY_LEVELS[severity],
            owner=owner,
            owner_sub=owner_sub,
            log=summary,
        )
        session.add(case)
        session.flush()

        case_id = f"C-{case.id:03d}"
        for alert in alerts:
            alert.case_id = case.id
            _record_audit(
                session,
                "alert",
                str(alert.id),
                "case_linked",
                actor,
                {"fromCaseId": None, "toCaseId": case_id},
            )
        _record_audit(
            session,
            "case",
            case_id,
            "case_created_from_alerts",
            actor,
            {
                "status": case.status,
                "severity": severity,
                "title": title,
                "alertIds": [str(alert.id) for alert in alerts],
                "alertCount": len(alerts),
            },
        )
        session.commit()
        saved = session.scalar(
            select(Case)
            .options(
                selectinload(Case.notes),
                selectinload(Case.alerts),
                selectinload(Case.evidence),
            )
            .where(Case.id == case.id)
        )
        return _serialize_case(saved)


def _save_case_closure_review(
    session,
    case: Case,
    actor: dict[str, Any],
    values: dict[str, Any],
) -> Optional[CaseClosureReview]:
    fields = {
        "outcome": "outcome",
        "root_cause": "root_cause",
        "impact": "impact",
        "resolution": "resolution",
        "lessons_learned": "lessons_learned",
    }
    review = case.closure_review
    changes = {}
    for field in fields:
        if field not in values:
            continue
        value = values[field]
        if isinstance(value, str):
            value = value.strip() or None
        if review is None or getattr(review, field) != value:
            changes[field] = value
    if not changes:
        return review

    username = str(
        actor.get("preferred_username") or actor.get("name") or actor["sub"]
    )
    if review is None:
        review = CaseClosureReview(case_id=case.id)
        case.closure_review = review
        session.add(review)
    for field, value in changes.items():
        setattr(review, field, value)
    review.updated_at = datetime.now(timezone.utc)
    review.updated_by_sub = str(actor["sub"])
    review.updated_by_username = username
    _record_audit(
        session,
        "case",
        f"C-{case.id:03d}",
        "closure_review_updated",
        actor,
        {
            "fields_changed": sorted(changes),
            "outcome": review.outcome,
        },
    )
    return review


def _validate_case_closure_review(review: Optional[CaseClosureReview]) -> None:
    if review is None or not review.outcome or not (review.resolution or "").strip():
        raise ValueError(
            "Record a closure outcome and resolution before closing the case."
        )


def _record_case_closure(
    review: CaseClosureReview,
    actor: dict[str, Any],
) -> None:
    now = datetime.now(timezone.utc)
    username = str(
        actor.get("preferred_username") or actor.get("name") or actor["sub"]
    )
    review.closed_at = now
    review.closed_by_sub = str(actor["sub"])
    review.closed_by_username = username
    review.updated_at = now
    review.updated_by_sub = str(actor["sub"])
    review.updated_by_username = username


def _record_case_detection_feedback(
    session,
    case: Case,
    review: CaseClosureReview,
    actor: dict[str, Any],
) -> None:
    alerts = session.scalars(
        select(DetectionAlert).where(
            DetectionAlert.case_id == case.id,
            DetectionAlert.synthetic.is_(False),
        )
    ).all()
    alert_ids = sorted(alert.id for alert in alerts)
    rule_ids = sorted({alert.rule_id for alert in alerts if alert.rule_id is not None})
    technique_ids = sorted({
        alert.mitre_technique.strip().upper()
        for alert in alerts
        if alert.mitre_technique
        and re.fullmatch(r"[A-Z]\d{4}(?:\.\d{3})?", alert.mitre_technique.strip().upper())
    })
    mapped_alerts = {
        alert.id
        for alert in alerts
        if alert.mitre_technique
        and re.fullmatch(r"[A-Z]\d{4}(?:\.\d{3})?", alert.mitre_technique.strip().upper())
    }
    username = str(
        actor.get("preferred_username") or actor.get("name") or actor["sub"]
    )
    feedback = CaseDetectionFeedback(
        case_id=case.id,
        case_title=case.title,
        closed_at=review.closed_at,
        outcome=review.outcome,
        root_cause=review.root_cause,
        impact=review.impact,
        resolution=review.resolution or "",
        lessons_learned=review.lessons_learned,
        alert_ids=alert_ids,
        rule_ids=rule_ids,
        technique_ids=technique_ids,
        unmapped_alert_ids=sorted(set(alert_ids) - mapped_alerts),
        submitted_by_sub=str(actor["sub"]),
        submitted_by_username=username,
    )
    session.add(feedback)
    session.flush()
    _record_audit(
        session,
        "case_detection_feedback",
        str(feedback.id),
        "case_closure_queued_for_detection_review",
        actor,
        {
            "case_id": case.id,
            "closure_at": review.closed_at.isoformat(),
            "outcome": review.outcome,
            "alert_ids": alert_ids,
            "technique_ids": technique_ids,
        },
    )


def update_case(
    case_id: str,
    actor: dict[str, Any],
    status: Optional[str] = None,
    owner: Optional[str] = None,
    note: Optional[str] = None,
    title: Optional[str] = None,
    severity: Optional[str] = None,
    summary: Optional[str] = None,
    closure_review: Optional[dict[str, Any]] = None,
) -> Optional[dict]:
    number = _case_number(case_id)
    if number is None:
        return None

    with SessionLocal() as session:
        case = session.get(Case, number)
        if case is None:
            return None

        if closure_review is not None:
            _save_case_closure_review(session, case, actor, closure_review)

        if title is not None and title.strip():
            next_title = title.strip()
            if next_title != case.title:
                previous_title = case.title
                case.title = next_title
                _record_audit(
                    session,
                    "case",
                    f"C-{case.id:03d}",
                    "title_changed",
                    actor,
                    {"from": previous_title, "to": next_title},
                )
        if severity is not None:
            next_level = SEVERITY_LEVELS[severity]
            if next_level != case.level:
                previous_severity = _severity(case.level)
                case.level = next_level
                _record_audit(
                    session,
                    "case",
                    f"C-{case.id:03d}",
                    "severity_changed",
                    actor,
                    {"from": previous_severity, "to": severity},
                )
        if summary is not None:
            next_summary = summary.strip() or None
            if next_summary != case.log:
                case.log = next_summary
                _record_audit(
                    session,
                    "case",
                    f"C-{case.id:03d}",
                    "summary_changed",
                    actor,
                    {},
                )
        if status is not None and status != case.status:
            closure = None
            if status == "closed":
                closure = case.closure_review
                _validate_case_closure_review(closure)
                _record_case_closure(closure, actor)
                _record_case_detection_feedback(session, case, closure, actor)
            previous_status = case.status
            case.status = status
            status_details = {"from": previous_status, "to": status}
            if closure is not None:
                status_details["closure_outcome"] = closure.outcome
                status_details["closed_at"] = closure.closed_at.isoformat()
            _record_audit(
                session,
                "case",
                f"C-{case.id:03d}",
                "status_changed",
                actor,
                status_details,
            )
        if owner is not None and owner.strip():
            next_owner = owner.strip()
            if next_owner != case.owner:
                previous_owner = case.owner
                case.owner = next_owner
                _record_audit(
                    session,
                    "case",
                    f"C-{case.id:03d}",
                    "owner_changed",
                    actor,
                    {"from": previous_owner, "to": next_owner},
                )
        if note is not None and note.strip():
            username = str(
                actor.get("preferred_username")
                or actor.get("name")
                or actor["sub"]
            )
            note_record = CaseNote(author=username, content=note.strip())
            case.notes.append(note_record)
            session.flush()
            _record_audit(
                session,
                "case",
                f"C-{case.id:03d}",
                "note_added",
                actor,
                {"note_id": note_record.id},
            )

        session.commit()
        saved = session.scalar(
            select(Case)
            .options(
                selectinload(Case.notes),
                selectinload(Case.alerts),
                selectinload(Case.evidence),
            )
            .where(Case.id == number)
        )
        return _serialize_case(saved)


def assign_case(
    case_id: str,
    actor: dict[str, Any],
    *,
    assignment_type: str,
    assignee_sub: Optional[str] = None,
    team: Optional[str] = None,
) -> Optional[dict]:
    number = _case_number(case_id)
    if number is None:
        return None
    owner, owner_sub = resolve_case_assignment(
        actor,
        assignment_type=assignment_type,
        assignee_sub=assignee_sub,
        team=team,
    )

    with SessionLocal() as session:
        case = session.get(Case, number)
        if case is None:
            return None
        previous_owner_sub = case.owner_sub
        if case.owner != owner or previous_owner_sub != owner_sub:
            previous_owner = case.owner
            case.owner = owner
            case.owner_sub = owner_sub
            _record_audit(
                session,
                "case",
                f"C-{case.id:03d}",
                "assignment_changed",
                actor,
                {
                    "from": previous_owner or "Unassigned",
                    "to": owner,
                    "from_sub": previous_owner_sub,
                    "to_sub": owner_sub,
                },
            )
        session.commit()
        saved = session.scalar(
            select(Case)
            .options(
                selectinload(Case.notes),
                selectinload(Case.alerts),
                selectinload(Case.evidence),
            )
            .where(Case.id == number)
        )
        return _serialize_case(saved)


def _serialize_case_task(task: CaseTask) -> dict:
    due_at = task.due_at
    if due_at is not None and due_at.tzinfo is None:
        due_at = due_at.replace(tzinfo=timezone.utc)
    created_at = task.created_at
    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=timezone.utc)
    updated_at = task.updated_at
    if updated_at.tzinfo is None:
        updated_at = updated_at.replace(tzinfo=timezone.utc)
    return {
        "id": task.id,
        "caseId": f"C-{task.case_id:03d}",
        "title": task.title,
        "description": task.description or "",
        "assignee": task.assignee,
        "assigneeSub": task.assignee_sub,
        "assigneeType": "user" if task.assignee_sub else (
            "unassigned" if task.assignee == "Unassigned" else "team"
        ),
        "status": task.status,
        "dueAt": due_at.isoformat() if due_at else None,
        "createdAt": created_at.isoformat(),
        "updatedAt": updated_at.isoformat(),
        "createdBy": task.created_by_username,
        "detectionFollowUp": _serialize_case_task_detection_follow_up(
            task.detection_follow_up
        ),
    }


def _serialize_case_task_detection_follow_up(
    follow_up: Optional[CaseTaskDetectionFollowUp],
) -> Optional[dict[str, Any]]:
    if follow_up is None:
        return None
    return {
        "techniqueIds": follow_up.technique_ids or [],
        "validationRunId": follow_up.validation_run_id,
        "reviewNote": follow_up.review_note,
        "reviewedBy": follow_up.reviewed_by_username,
        "reviewedAt": (
            _as_utc(follow_up.reviewed_at).isoformat()
            if follow_up.reviewed_at
            else None
        ),
    }


def get_case_tasks(case_id: str) -> Optional[list[dict]]:
    number = _case_number(case_id)
    if number is None:
        return None
    with SessionLocal() as session:
        if session.get(Case, number) is None:
            return None
        tasks = session.scalars(
            select(CaseTask)
            .options(selectinload(CaseTask.detection_follow_up))
            .where(CaseTask.case_id == number)
            .order_by(CaseTask.due_at.is_(None), CaseTask.due_at, CaseTask.id)
        ).all()
        return [_serialize_case_task(task) for task in tasks]


def get_case_sla_policy() -> dict[str, Any]:
    defaults = {
        "caseTargetHours": dict(CASE_SLA_TARGET_HOURS),
        "caseDueSoonHours": CASE_SLA_DUE_SOON_HOURS,
        "taskDueSoonHours": TASK_SLA_DUE_SOON_HOURS,
        "escalationTeam": None,
    }
    configured = get_application_state().get("case_sla_policy")
    if configured is None:
        return defaults
    if not isinstance(configured, dict):
        raise RuntimeError("Persisted case SLA policy is malformed.")
    return {**defaults, **configured}


def update_case_sla_policy(
    *,
    case_target_hours: dict[str, int],
    case_due_soon_hours: int,
    task_due_soon_hours: int,
    escalation_team: Optional[str],
    actor: dict[str, Any],
) -> dict[str, Any]:
    updated = {
        "caseTargetHours": dict(case_target_hours),
        "caseDueSoonHours": case_due_soon_hours,
        "taskDueSoonHours": task_due_soon_hours,
        "escalationTeam": escalation_team,
        "updatedAt": datetime.now(timezone.utc).isoformat(),
        "updatedBy": str(
            actor.get("preferred_username") or actor.get("name") or actor["sub"]
        ),
    }
    audit = {
        "entity_type": "settings",
        "entity_id": "case-sla-policy",
        "action": "sla_policy_updated",
        "actor": actor,
        "details": {},
    }

    def update(state: dict[str, Any]) -> dict[str, Any]:
        previous = state.get("case_sla_policy") or {
            "caseTargetHours": dict(CASE_SLA_TARGET_HOURS),
            "caseDueSoonHours": CASE_SLA_DUE_SOON_HOURS,
            "taskDueSoonHours": TASK_SLA_DUE_SOON_HOURS,
            "escalationTeam": None,
        }
        audit["details"] = {"previous": previous, "updated": updated}
        state["case_sla_policy"] = updated
        return updated

    update_application_state(update, audit=audit)
    return updated


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _sla_recipient(
    *,
    assignee_sub: Optional[str],
    assignee: Optional[str],
    fallback_sub: Optional[str] = None,
) -> tuple[Optional[str], Optional[str]]:
    if assignee_sub:
        return assignee_sub, None
    if assignee and assignee != "Unassigned":
        return None, assignee[:64]
    return fallback_sub, None


def _sla_notification_key(
    entity: str,
    entity_id: int,
    kind: str,
    due_at: datetime,
    recipient_sub: Optional[str],
    recipient_team: Optional[str],
) -> str:
    recipient = f"user:{recipient_sub}" if recipient_sub else f"team:{recipient_team or ''}"
    recipient_hash = hashlib.sha256(recipient.encode("utf-8")).hexdigest()[:16]
    return f"{entity}:{entity_id}:{kind}:{due_at.isoformat()}:{recipient_hash}"


def _append_sla_candidate(
    candidates: list[dict[str, Any]],
    notification: dict[str, Any],
    entity: str,
    entity_id: int,
    policy: dict[str, Any],
) -> None:
    candidates.append(notification)
    team = policy.get("escalationTeam")
    if (
        notification["kind"] != "overdue"
        or not team
        or notification["recipient_team"] == team
    ):
        return
    escalated = dict(notification)
    escalated["notification_key"] = _sla_notification_key(
        entity,
        entity_id,
        "overdue",
        notification["due_at"],
        None,
        team,
    )
    escalated["title"] = f"{notification['title']} escalation"
    escalated["message"] = f"Escalated to {team}: {notification['message']}"
    escalated["recipient_sub"] = None
    escalated["recipient_team"] = team
    candidates.append(escalated)


def run_case_sla_escalations(
    now: Optional[datetime] = None,
) -> list[dict[str, Any]]:
    """Persist each case, task, and detection-action SLA transition once."""
    current_time = _as_utc(now or datetime.now(timezone.utc))
    policy = get_case_sla_policy()
    notifications: list[dict[str, Any]] = []
    with SessionLocal() as session:
        cases = session.scalars(
            select(Case).where(Case.status.notin_(("closed", "recovered", "investigating")))
        ).all()
        tasks = session.execute(
            select(CaseTask, Case)
            .join(Case, Case.id == CaseTask.case_id)
            .where(
                CaseTask.status != "done",
                Case.status.notin_(("closed", "recovered")),
                CaseTask.due_at.is_not(None),
            )
        ).all()
        actions = session.execute(
            select(CaseDetectionFeedbackAction, CaseDetectionFeedback, Case)
            .join(
                CaseDetectionFeedback,
                CaseDetectionFeedback.id == CaseDetectionFeedbackAction.feedback_id,
            )
            .join(Case, Case.id == CaseDetectionFeedback.case_id)
            .where(
                CaseDetectionFeedback.review_status == "reviewed",
                CaseDetectionFeedbackAction.action_status.in_(
                    ("open", "in_progress", "blocked")
                ),
                CaseDetectionFeedbackAction.action_due_at.is_not(None),
            )
        ).all()

        candidates: list[dict[str, Any]] = []
        for case in cases:
            if case.created_at is None:
                continue
            opened_at = _as_utc(case.created_at)
            target_hours = policy["caseTargetHours"][_severity(case.level)]
            due_at = opened_at + timedelta(hours=target_hours)
            remaining = due_at - current_time
            if remaining <= timedelta(0):
                kind = "overdue"
                severity = "crit"
                status_text = "response SLA is overdue"
            elif remaining <= timedelta(hours=policy["caseDueSoonHours"]):
                kind = "due_soon"
                severity = "warn"
                status_text = f"response SLA is due within {policy['caseDueSoonHours']}h"
            else:
                continue
            case_id = f"C-{case.id:03d}"
            recipient_sub, recipient_team = _sla_recipient(
                assignee_sub=case.owner_sub,
                assignee=case.owner,
            )
            _append_sla_candidate(candidates, {
                "notification_key": _sla_notification_key(
                    "case", case.id, kind, due_at, recipient_sub, recipient_team
                ),
                "case_id": case.id,
                "task_id": None,
                "kind": kind,
                "severity": severity,
                "title": f"{case_id} {kind.replace('_', ' ')}",
                "message": f"{case_id} - {case.title}: {status_text} (assigned to {case.owner}).",
                "recipient_sub": recipient_sub,
                "recipient_team": recipient_team,
                "due_at": due_at,
            }, "case", case.id, policy)

        for task, case in tasks:
            due_at = _as_utc(task.due_at)
            remaining = due_at - current_time
            if remaining <= timedelta(0):
                kind = "overdue"
                severity = "crit"
                status_text = "task is overdue"
            elif remaining <= timedelta(hours=policy["taskDueSoonHours"]):
                kind = "due_soon"
                severity = "warn"
                status_text = f"task is due within {policy['taskDueSoonHours']}h"
            else:
                continue
            case_id = f"C-{case.id:03d}"
            recipient_sub, recipient_team = _sla_recipient(
                assignee_sub=task.assignee_sub,
                assignee=task.assignee,
                fallback_sub=task.created_by_sub,
            )
            _append_sla_candidate(candidates, {
                "notification_key": _sla_notification_key(
                    "task", task.id, kind, due_at, recipient_sub, recipient_team
                ),
                "case_id": case.id,
                "task_id": task.id,
                "kind": kind,
                "severity": severity,
                "title": f"{case_id} task {kind.replace('_', ' ')}",
                "message": (
                    f"{case_id} - {task.title}: {status_text} "
                    f"(assigned to {task.assignee})."
                ),
                "recipient_sub": recipient_sub,
                "recipient_team": recipient_team,
                "due_at": due_at,
            }, "task", task.id, policy)

        for action, feedback, case in actions:
            if action.action_due_at is None:
                continue
            due_at = _as_utc(action.action_due_at)
            remaining = due_at - current_time
            if remaining <= timedelta(0):
                kind = "overdue"
                severity = "crit"
                status_text = "improvement action is overdue"
            elif remaining <= timedelta(hours=policy["taskDueSoonHours"]):
                kind = "due_soon"
                severity = "warn"
                status_text = (
                    "improvement action is due within "
                    f"{policy['taskDueSoonHours']}h"
                )
            else:
                continue
            case_id = f"C-{case.id:03d}"
            recipient_sub, recipient_team = _sla_recipient(
                assignee_sub=action.action_owner_sub,
                assignee=action.action_owner_username,
            )
            if recipient_sub is None and recipient_team is None:
                continue
            assigned_to = (
                action.action_owner_username
                or action.action_owner_sub
                or recipient_team
            )
            action_label = action.disposition.replace("_", " ")
            action_description = (
                f"improvement action #{feedback.id} ({action_label})"
            )
            message = (
                f"{case_id} - {feedback.case_title}: {action_description} "
                f"{status_text} (assigned to {assigned_to})."
            )
            _append_sla_candidate(candidates, {
                "notification_key": _sla_notification_key(
                    "case_detection_action",
                    feedback.id,
                    kind,
                    due_at,
                    recipient_sub,
                    recipient_team,
                ),
                "case_id": case.id,
                "task_id": None,
                "kind": kind,
                "severity": severity,
                "title": (
                    f"{case_id} action #{feedback.id} "
                    f"{kind.replace('_', ' ')}"
                ),
                "message": message,
                "recipient_sub": recipient_sub,
                "recipient_team": recipient_team,
                "due_at": due_at,
            }, "case_detection_action", feedback.id, policy)

        insert = (
            postgresql_insert
            if engine.dialect.name == "postgresql"
            else sqlite_insert
            if engine.dialect.name == "sqlite"
            else None
        )
        if insert is None:
            raise RuntimeError(
                f"SLA notification persistence does not support {engine.dialect.name}."
            )
        table = CaseSlaNotification.__table__
        for item in candidates:
            statement = (
                insert(table)
                .values(**item, created_at=current_time)
                .on_conflict_do_nothing(index_elements=[table.c.notification_key])
                .returning(table.c.notification_key)
            )
            inserted_key = session.execute(statement).scalar_one_or_none()
            if inserted_key is None:
                continue
            case_id = f"C-{item['case_id']:03d}"
            details = {
                "notification_key": inserted_key,
                "kind": item["kind"],
                "task_id": item["task_id"],
                "due_at": item["due_at"].isoformat(),
                "recipient_sub": item["recipient_sub"],
                "recipient_team": item["recipient_team"],
                "message": item["message"],
            }
            session.add(AuditLog(
                entity_type="case",
                entity_id=case_id,
                action=f"sla_{item['kind']}",
                actor_sub="system:sla-escalation",
                actor_username="SLA Escalation",
                user="SLA Escalation",
                details=json.dumps(details, ensure_ascii=True),
                payload=details,
                timestamp=current_time,
            ))
            notifications.append({
                "notificationKey": inserted_key,
                "caseId": case_id,
                "taskId": item["task_id"],
                "kind": item["kind"],
                "severity": item["severity"],
                "title": item["title"],
                "message": item["message"],
                "recipientSub": item["recipient_sub"],
                "recipientTeam": item["recipient_team"],
                "dueAt": item["due_at"].isoformat(),
                "createdAt": current_time.isoformat(),
            })
        if notifications:
            session.commit()
        return notifications


def get_case_sla_notifications(
    actor: dict[str, Any],
    limit: int = 50,
) -> list[dict[str, Any]]:
    statement = (
        select(CaseSlaNotification)
        .where(
            or_(
                CaseSlaNotification.recipient_sub == str(actor["sub"]),
                CaseSlaNotification.recipient_team.is_not(None),
            )
        )
        .order_by(CaseSlaNotification.created_at.desc())
        .limit(limit)
    )
    with SessionLocal() as session:
        records = session.scalars(statement).all()
        return [{
            "notificationKey": record.notification_key,
            "caseId": f"C-{record.case_id:03d}",
            "taskId": record.task_id,
            "kind": record.kind,
            "severity": record.severity,
            "title": record.title,
            "message": record.message,
            "recipientSub": record.recipient_sub,
            "recipientTeam": record.recipient_team,
            "dueAt": _as_utc(record.due_at).isoformat(),
            "createdAt": _as_utc(record.created_at).isoformat(),
        } for record in records]


def get_case_task_queue(
    actor: dict[str, Any],
    *,
    queue: str = "mine",
    team: Optional[str] = None,
    status: str = "open",
    query: str = "",
    limit: int = 50,
    offset: int = 0,
) -> dict:
    now = datetime.now(timezone.utc)
    due_soon_end = now + timedelta(hours=get_case_sla_policy()["taskDueSoonHours"])
    active = CaseTask.status != "done"
    conditions = []

    if queue == "mine":
        conditions.append(CaseTask.assignee_sub == str(actor["sub"]))
    elif queue == "team":
        conditions.extend((
            CaseTask.assignee_sub.is_(None),
            CaseTask.assignee != "Unassigned",
        ))
        if team:
            conditions.append(CaseTask.assignee == team)
    elif queue == "due_soon":
        conditions.extend((
            active,
            CaseTask.due_at >= now,
            CaseTask.due_at <= due_soon_end,
        ))
    elif queue == "overdue":
        conditions.extend((active, CaseTask.due_at < now))

    if status == "open":
        conditions.append(active)
    elif status != "all":
        conditions.append(CaseTask.status == status)

    normalized_query = query.strip()
    if normalized_query:
        pattern = f"%{normalized_query}%"
        conditions.append(or_(
            CaseTask.title.ilike(pattern),
            CaseTask.description.ilike(pattern),
            Case.title.ilike(pattern),
            cast(Case.id, String).ilike(pattern),
        ))

    def count_tasks(*filters) -> int:
        return session.scalar(
            select(func.count(CaseTask.id)).where(*filters)
        ) or 0

    mine_filter = CaseTask.assignee_sub == str(actor["sub"])
    team_filter = and_(
        CaseTask.assignee_sub.is_(None),
        CaseTask.assignee != "Unassigned",
    )
    due_soon_filter = and_(
        active,
        CaseTask.due_at >= now,
        CaseTask.due_at <= due_soon_end,
    )
    overdue_filter = and_(active, CaseTask.due_at < now)

    with SessionLocal() as session:
        total = session.scalar(
            select(func.count(CaseTask.id))
            .select_from(CaseTask)
            .join(Case, Case.id == CaseTask.case_id)
            .where(*conditions)
        ) or 0
        summary = {
            "total": count_tasks(),
            "open": count_tasks(active),
            "mine": count_tasks(active, mine_filter),
            "team": count_tasks(active, team_filter),
            "dueSoon": count_tasks(due_soon_filter),
            "overdue": count_tasks(overdue_filter),
        }
        rows = session.execute(
            select(CaseTask, Case)
            .options(selectinload(CaseTask.detection_follow_up))
            .join(Case, Case.id == CaseTask.case_id)
            .where(*conditions)
            .order_by(
                CaseTask.due_at.is_(None),
                CaseTask.due_at,
                CaseTask.created_at.desc(),
                CaseTask.id.desc(),
            )
            .offset(offset)
            .limit(limit)
        ).all()
        items = []
        for task, case in rows:
            serialized = _serialize_case_task(task)
            serialized.update({
                "caseTitle": case.title,
                "caseSeverity": _severity(case.level),
                "caseStatus": case.status,
                "caseOwner": case.owner,
            })
            items.append(serialized)
        return {"items": items, "total": total, "summary": summary}


def create_case_task(
    case_id: str,
    *,
    title: str,
    description: Optional[str],
    due_at: Optional[datetime],
    status: str,
    assignment_type: str,
    assignee_sub: Optional[str],
    team: Optional[str],
    actor: dict[str, Any],
    detection_follow_up: bool = False,
    detection_technique_ids: Optional[list[str]] = None,
) -> Optional[dict]:
    number = _case_number(case_id)
    if number is None:
        return None
    if detection_follow_up and status == "done":
        raise ValueError("A detection follow-up task cannot be completed without validation evidence.")

    assignee, assignee_sub = resolve_case_assignment(
        actor,
        assignment_type=assignment_type,
        assignee_sub=assignee_sub,
        team=team,
    )
    username = str(
        actor.get("preferred_username") or actor.get("name") or actor["sub"]
    )
    with SessionLocal() as session:
        if session.get(Case, number) is None:
            return None
        task = CaseTask(
            case_id=number,
            title=title.strip(),
            description=description.strip() if description and description.strip() else None,
            assignee=assignee,
            assignee_sub=assignee_sub,
            status=status,
            due_at=due_at,
            created_by_sub=str(actor["sub"]),
            created_by_username=username,
        )
        if detection_follow_up:
            task.detection_follow_up = CaseTaskDetectionFollowUp(
                technique_ids=list(dict.fromkeys(detection_technique_ids or []))
            )
        session.add(task)
        session.flush()
        _record_audit(
            session,
            "case",
            f"C-{number:03d}",
            "task_created",
            actor,
            {
                "task_id": task.id,
                "title": task.title,
                "assignee": task.assignee,
                "assignee_sub": task.assignee_sub,
                "status": task.status,
                "due_at": task.due_at.isoformat() if task.due_at else None,
                "detection_follow_up": detection_follow_up,
                "detection_technique_ids": detection_technique_ids or [],
            },
        )
        session.commit()
        return _serialize_case_task(task)


def _validate_case_task_detection_follow_up(
    session,
    follow_up: CaseTaskDetectionFollowUp,
) -> None:
    if follow_up.validation_run_id is None:
        raise ValueError("Link a verified detection evaluation run before completing this task.")
    if not (follow_up.review_note or "").strip() or len(follow_up.review_note.strip()) < 10:
        raise ValueError("Add an analyst review note of at least 10 characters before completing this task.")
    if not follow_up.reviewed_by_sub or follow_up.reviewed_at is None:
        raise ValueError("Save the analyst review note before completing this task.")

    run = session.get(DetectionEvaluationRun, follow_up.validation_run_id)
    if run is None:
        raise ValueError("The linked detection evaluation run no longer exists.")
    verified_techniques = set(run.verified_techniques or [])
    if run.verified_at is None or not run.verified_by_sub or not verified_techniques:
        raise ValueError("The linked detection evaluation run must be verified by an administrator.")

    required_techniques = set(follow_up.technique_ids or [])
    missing_techniques = sorted(required_techniques - verified_techniques)
    if missing_techniques:
        raise ValueError(
            "The linked validation run does not verify all task techniques: "
            + ", ".join(missing_techniques)
        )


def update_case_task(
    case_id: str,
    task_id: int,
    *,
    changes: dict[str, Any],
    actor: dict[str, Any],
) -> Optional[dict]:
    number = _case_number(case_id)
    if number is None:
        return None

    updates = dict(changes)
    assignment_type = updates.pop("assignment_type", None)
    assignee_sub = updates.pop("assignee_sub", None)
    team = updates.pop("team", None)
    has_validation_run_update = "validation_run_id" in updates
    validation_run_id = updates.pop("validation_run_id", None)
    has_review_note_update = "review_note" in updates
    review_note = updates.pop("review_note", None)
    if assignment_type is not None:
        assignee, assignee_sub = resolve_case_assignment(
            actor,
            assignment_type=assignment_type,
            assignee_sub=assignee_sub,
            team=team,
        )
        updates["assignee"] = assignee
        updates["assignee_sub"] = assignee_sub

    if "title" in updates:
        updates["title"] = (updates["title"] or "").strip()
        if not updates["title"]:
            raise ValueError("title cannot be blank")
    if "description" in updates:
        description = updates["description"]
        updates["description"] = description.strip() if description and description.strip() else None

    with SessionLocal() as session:
        if session.get(Case, number) is None:
            return None
        task = session.scalar(
            select(CaseTask).where(
                CaseTask.id == task_id,
                CaseTask.case_id == number,
            )
        )
        if task is None:
            return None

        changes_for_audit = {}
        follow_up = task.detection_follow_up
        if (has_validation_run_update or has_review_note_update) and follow_up is None:
            raise ValueError("Validation evidence can only be added to a detection follow-up task.")

        if has_validation_run_update and validation_run_id is not None:
            if session.get(DetectionEvaluationRun, validation_run_id) is None:
                raise ValueError("The selected detection evaluation run does not exist.")
        if has_validation_run_update and follow_up.validation_run_id != validation_run_id:
            previous_run_id = follow_up.validation_run_id
            follow_up.validation_run_id = validation_run_id
            changes_for_audit["validation_run_id"] = {
                "from": previous_run_id,
                "to": validation_run_id,
            }
            if follow_up.review_note is not None:
                changes_for_audit["review_note"] = {
                    "from": follow_up.review_note,
                    "to": None,
                }
            follow_up.review_note = None
            follow_up.reviewed_by_sub = None
            follow_up.reviewed_by_username = None
            follow_up.reviewed_at = None

        if has_review_note_update:
            normalized_review_note = review_note.strip() if review_note else None
            if normalized_review_note and len(normalized_review_note) < 10:
                raise ValueError("Review notes must be at least 10 characters.")
            if follow_up.review_note != normalized_review_note:
                changes_for_audit["review_note"] = {
                    "from": follow_up.review_note,
                    "to": normalized_review_note,
                }
                follow_up.review_note = normalized_review_note
                if normalized_review_note:
                    follow_up.reviewed_by_sub = str(actor["sub"])
                    follow_up.reviewed_by_username = str(
                        actor.get("preferred_username") or actor.get("name") or actor["sub"]
                    )
                    follow_up.reviewed_at = datetime.now(timezone.utc)
                else:
                    follow_up.reviewed_by_sub = None
                    follow_up.reviewed_by_username = None
                    follow_up.reviewed_at = None

        for field, value in updates.items():
            previous = getattr(task, field)
            comparable_previous = previous
            comparable_value = value
            if field == "due_at":
                if comparable_previous is not None and comparable_previous.tzinfo is None:
                    comparable_previous = comparable_previous.replace(tzinfo=timezone.utc)
                if comparable_value is not None and comparable_value.tzinfo is None:
                    comparable_value = comparable_value.replace(tzinfo=timezone.utc)
                value = comparable_value
            if comparable_previous != comparable_value:
                task_value = value.isoformat() if field == "due_at" and value else value
                previous_value = (
                    comparable_previous.isoformat()
                    if field == "due_at" and comparable_previous
                    else comparable_previous
                )
                changes_for_audit[field] = {
                    "from": previous_value,
                    "to": task_value,
                }
                setattr(task, field, value)

        if task.status == "done" and follow_up is not None:
            _validate_case_task_detection_follow_up(session, follow_up)

        if changes_for_audit:
            _record_audit(
                session,
                "case",
                f"C-{number:03d}",
                "task_updated",
                actor,
                {"task_id": task.id, "changes": changes_for_audit},
            )
        session.commit()
        return _serialize_case_task(task)


def update_case_mitigation_checklist(
    case_id: str,
    actor: dict[str, Any],
    steps: list[dict],
) -> Optional[dict]:
    number = _case_number(case_id)
    if number is None:
        return None

    with SessionLocal() as session:
        case = session.get(Case, number)
        if case is None:
            return None
        if case.status == "recovered":
            raise ValueError("Reopen the case before changing its recovery checklist.")

        case.recovery_checklist = steps
        _record_audit(
            session,
            "case",
            f"C-{case.id:03d}",
            "mitigation_checklist_updated",
            actor,
            {
                "step_count": len(steps),
                "completed_count": sum(step["status"] == "done" for step in steps),
            },
        )
        session.commit()
        saved = session.scalar(
            select(Case)
            .options(
                selectinload(Case.notes),
                selectinload(Case.alerts),
                selectinload(Case.evidence),
            )
            .where(Case.id == case.id)
        )
        return _serialize_case(saved)


def mark_case_fully_recovered(
    case_id: str,
    actor: dict[str, Any],
    closure_review: Optional[dict[str, Any]] = None,
) -> Optional[dict]:
    number = _case_number(case_id)
    if number is None:
        return None

    with SessionLocal() as session:
        case = session.get(Case, number)
        if case is None:
            return None

        steps = case.recovery_checklist or []
        if not steps or any(step.get("status") != "done" for step in steps):
            raise ValueError("Complete every mitigation checklist item before marking this case fully recovered.")

        if closure_review is not None:
            _save_case_closure_review(session, case, actor, closure_review)

        if case.status != "recovered":
            review = case.closure_review
            _validate_case_closure_review(review)
            _record_case_closure(review, actor)
            _record_case_detection_feedback(session, case, review, actor)
            previous_status = case.status
            case.status = "recovered"
            _record_audit(
                session,
                "case",
                f"C-{case.id:03d}",
                "status_changed",
                actor,
                {
                    "from": previous_status,
                    "to": "recovered",
                    "checklist_step_count": len(steps),
                    "closure_outcome": review.outcome,
                    "closed_at": review.closed_at.isoformat(),
                },
            )

        session.commit()
        saved = session.scalar(
            select(Case)
            .options(
                selectinload(Case.notes),
                selectinload(Case.alerts),
                selectinload(Case.evidence),
            )
            .where(Case.id == case.id)
        )
        return _serialize_case(saved)


def link_alert_to_case(
    alert_id: str,
    case_id: Optional[str],
    actor: dict[str, Any],
) -> Optional[dict]:
    if not alert_id.isdecimal():
        return None
    case_number = _case_number(case_id) if case_id is not None else None
    if case_id is not None and case_number is None:
        return None

    with SessionLocal() as session:
        alert = session.get(DetectionAlert, int(alert_id))
        case = session.get(Case, case_number) if case_number is not None else None
        if alert is None or (case_number is not None and case is None):
            return None

        old_case_id = alert.case_id
        if old_case_id == case_number:
            return _serialize_alert(alert)

        old_case = session.get(Case, old_case_id) if old_case_id is not None else None
        alert.case_id = case_number
        alert.aggregation_key = None
        alert.aggregation_bucket = None
        alert_entity_id = str(alert.id)
        action = "case_linked" if case is not None else "case_unlinked"
        details = {
            "fromCaseId": f"C-{old_case_id:03d}" if old_case_id else None,
            "toCaseId": case_id,
        }
        _record_audit(session, "alert", alert_entity_id, action, actor, details)
        if old_case is not None:
            _record_audit(
                session,
                "case",
                f"C-{old_case.id:03d}",
                "alert_unlinked",
                actor,
                {"alertId": alert_entity_id},
            )
        if case is not None:
            _record_audit(
                session,
                "case",
                f"C-{case.id:03d}",
                "alert_linked",
                actor,
                {"alertId": alert_entity_id, "alertTitle": alert.description},
            )
        session.commit()
        session.refresh(alert)
        return _serialize_alert(alert)


def add_case_evidence(
    case_id: str,
    title: str,
    uri: str,
    description: Optional[str],
    actor: dict[str, Any],
) -> Optional[dict]:
    number = _case_number(case_id)
    if number is None:
        return None

    with SessionLocal() as session:
        case = session.get(Case, number)
        if case is None:
            return None
        username = str(
            actor.get("preferred_username") or actor.get("name") or actor["sub"]
        )
        evidence = CaseEvidence(
            case_id=case.id,
            title=title,
            uri=uri,
            description=description,
            created_by_sub=str(actor["sub"]),
            created_by_username=username,
        )
        session.add(evidence)
        session.flush()
        _record_audit(
            session,
            "case",
            f"C-{case.id:03d}",
            "evidence_added",
            actor,
            {"evidenceId": evidence.id, "title": title, "uri": uri},
        )
        session.commit()
        return {
            "id": evidence.id,
            "title": evidence.title,
            "uri": evidence.uri,
            "description": evidence.description,
            "createdBy": evidence.created_by_username,
            "createdAt": evidence.created_at.isoformat(),
        }


def get_audit_history(
    entity_type: Optional[str] = None,
    entity_id: Optional[str] = None,
    limit: int = 200,
) -> list[dict]:
    stmt = select(AuditLog).where(AuditLog.entity_type.is_not(None))
    if entity_type is not None:
        stmt = stmt.where(AuditLog.entity_type == entity_type)
    if entity_id is not None:
        stmt = stmt.where(AuditLog.entity_id == entity_id)
    stmt = stmt.order_by(AuditLog.id.desc()).limit(max(1, min(limit, 500)))
    with SessionLocal() as session:
        return [_serialize_audit_entry(entry) for entry in session.scalars(stmt).all()]


def get_threat_intel_lookup(
    indicator: str, source: str = "AbuseIPDB"
) -> Optional[dict]:
    stmt = (
        select(ThreatIntelLookup)
        .where(
            ThreatIntelLookup.indicator == indicator,
            ThreatIntelLookup.source == source,
        )
        .order_by(ThreatIntelLookup.id.desc())
        .limit(1)
    )
    with SessionLocal() as session:
        record = session.scalar(stmt)
        if record is None:
            return None
        return {
            "indicator": record.indicator,
            "source": record.source,
            "confidence": record.confidence,
            "lookedUpAt": record.looked_up_at.isoformat(),
            "expiresAt": record.expires_at.isoformat(),
            "evidence": record.evidence,
            "actorUsername": record.actor_username,
        }


def is_alert_indicator(indicator: str) -> bool:
    with SessionLocal() as session:
        return (
            session.scalar(
                select(DetectionAlert.id)
                .where(DetectionAlert.source_ip == indicator)
                .limit(1)
            )
            is not None
        )


def is_managed_agent_hostname(hostname: str) -> bool:
    with SessionLocal() as session:
        return (
            session.scalar(
                select(Agent.agent_id)
                .where(Agent.hostname == hostname)
                .limit(1)
            )
            is not None
        )


def save_threat_intel_lookup(
    indicator: str,
    confidence: Optional[int],
    looked_up_at: datetime,
    expires_at: datetime,
    evidence: dict,
    actor: dict[str, Any],
    source: str = "AbuseIPDB",
    persist_indicator: bool = True,
) -> dict:
    username = str(
        actor.get("preferred_username") or actor.get("name") or actor["sub"]
    )
    with SessionLocal() as session:
        record = ThreatIntelLookup(
            indicator=indicator,
            source=source,
            confidence=confidence,
            looked_up_at=looked_up_at,
            expires_at=expires_at,
            evidence=evidence,
            actor_sub=str(actor["sub"]),
            actor_username=username,
        )
        session.add(record)
        if persist_indicator and confidence is not None and confidence > 0:
            _merge_threat_intel_indicator(
                session,
                {
                    "indicator_type": "ip",
                    "indicator_value": indicator,
                    "source": "AbuseIPDB",
                    "confidence": confidence,
                    "first_seen": looked_up_at,
                    "last_seen": looked_up_at,
                    "expires_at": expires_at,
                    "tags": ["abuseipdb"],
                    "context": evidence,
                },
            )
        elif persist_indicator:
            session.execute(
                delete(ThreatIntelIndicator).where(
                    ThreatIntelIndicator.indicator_type == "ip",
                    ThreatIntelIndicator.indicator_value == indicator,
                    ThreatIntelIndicator.source == "AbuseIPDB",
                )
            )
        _record_audit(
            session,
            "indicator",
            indicator,
            "threat_intel_lookup",
            actor,
            {
                "source": source,
                **({"confidence": confidence} if confidence is not None else {}),
                "lookedUpAt": looked_up_at.isoformat(),
                "expiresAt": expires_at.isoformat(),
            },
        )
        session.commit()
        return {
            "indicator": record.indicator,
            "source": record.source,
            "confidence": record.confidence,
            "lookedUpAt": record.looked_up_at.isoformat(),
            "expiresAt": record.expires_at.isoformat(),
            "evidence": record.evidence,
            "actorUsername": record.actor_username,
        }


def record_threat_intel_external_request(
    indicator: str, actor: dict[str, Any], source: str = "AbuseIPDB"
) -> None:
    with SessionLocal() as session:
        _record_audit(
            session,
            "indicator",
            indicator,
            "threat_intel_lookup.requested",
            actor,
            {"source": source, "indicator": indicator},
        )
        session.commit()


def _merge_threat_intel_indicator(session, item: dict[str, Any]) -> None:
    record = session.scalar(
        select(ThreatIntelIndicator).where(
            ThreatIntelIndicator.indicator_type == item["indicator_type"],
            ThreatIntelIndicator.indicator_value == item["indicator_value"],
            ThreatIntelIndicator.source == item["source"],
        )
    )
    if record is None:
        session.add(ThreatIntelIndicator(**item))
        return
    record.confidence = int(item["confidence"])
    existing_first = record.first_seen
    existing_last = record.last_seen
    if existing_first.tzinfo is None:
        existing_first = existing_first.replace(tzinfo=timezone.utc)
    if existing_last.tzinfo is None:
        existing_last = existing_last.replace(tzinfo=timezone.utc)
    record.first_seen = min(existing_first, item["first_seen"])
    record.last_seen = max(existing_last, item["last_seen"])
    record.expires_at = item["expires_at"]
    record.tags = item.get("tags", [])
    record.context = item.get("context")


def upsert_threat_intel_indicators(
    indicators: list[dict[str, Any]],
    actor: Optional[dict[str, Any]] = None,
) -> int:
    if not indicators:
        return 0
    with SessionLocal() as session:
        for item in indicators:
            _merge_threat_intel_indicator(session, item)
        if actor is not None:
            _record_audit(
                session,
                "threat_intel",
                "indicators",
                "threat_intel.indicators.upserted",
                actor,
                {
                    "count": len(indicators),
                    "sources": sorted({str(item["source"]) for item in indicators}),
                },
            )
        session.commit()
    return len(indicators)


def lookup_threat_intel_indicators(
    indicators: list[tuple[str, str]],
    now: datetime,
) -> list[dict[str, Any]]:
    if not indicators:
        return []
    predicates = [
        (
            ThreatIntelIndicator.indicator_type == indicator_type,
            ThreatIntelIndicator.indicator_value == indicator_value,
        )
        for indicator_type, indicator_value in indicators
    ]
    with SessionLocal() as session:
        rows = session.scalars(
            select(ThreatIntelIndicator).where(
                ThreatIntelIndicator.expires_at > now,
                or_(
                    *[
                        (indicator_type_predicate & value_predicate)
                        for indicator_type_predicate, value_predicate in predicates
                    ]
                ),
            )
        ).all()
        return [
            {
                "type": row.indicator_type,
                "value": row.indicator_value,
                "source": row.source,
                "confidence": row.confidence,
                "firstSeen": row.first_seen.isoformat(),
                "lastSeen": row.last_seen.isoformat(),
                "expiresAt": row.expires_at.isoformat(),
                "tags": row.tags or [],
                "context": row.context or {},
            }
            for row in rows
        ]


def list_threat_intel_indicators(
    indicator_type: Optional[str] = None, limit: int = 100
) -> list[dict[str, Any]]:
    stmt = select(ThreatIntelIndicator)
    if indicator_type:
        stmt = stmt.where(ThreatIntelIndicator.indicator_type == indicator_type)
    stmt = stmt.where(ThreatIntelIndicator.expires_at > datetime.now(timezone.utc))
    stmt = stmt.order_by(ThreatIntelIndicator.updated_at.desc()).limit(
        max(1, min(limit, 500))
    )
    with SessionLocal() as session:
        return [
            {
                "id": row.id,
                "type": row.indicator_type,
                "value": row.indicator_value,
                "source": row.source,
                "confidence": row.confidence,
                "firstSeen": row.first_seen.isoformat(),
                "lastSeen": row.last_seen.isoformat(),
                "expiresAt": row.expires_at.isoformat(),
                "tags": row.tags or [],
                "context": row.context or {},
            }
            for row in session.scalars(stmt).all()
        ]


def get_threat_intel_feed_state(feed_id: str) -> Optional[dict[str, Any]]:
    with SessionLocal() as session:
        row = session.get(ThreatIntelFeedState, feed_id)
        if row is None:
            return None
        return {
            "feedId": row.feed_id,
            "lastAttemptAt": row.last_attempt_at.isoformat() if row.last_attempt_at else None,
            "lastSuccessAt": row.last_success_at.isoformat() if row.last_success_at else None,
            "indicatorCount": row.indicator_count,
            "lastError": row.last_error,
        }


def list_threat_intel_feed_states() -> list[dict[str, Any]]:
    with SessionLocal() as session:
        rows = session.scalars(
            select(ThreatIntelFeedState).order_by(ThreatIntelFeedState.feed_id)
        ).all()
        return [
            {
                "feedId": row.feed_id,
                "lastAttemptAt": row.last_attempt_at.isoformat() if row.last_attempt_at else None,
                "lastSuccessAt": row.last_success_at.isoformat() if row.last_success_at else None,
                "indicatorCount": row.indicator_count,
                "lastError": row.last_error,
            }
            for row in rows
        ]


def record_threat_intel_feed_sync(
    feed_id: str,
    actor: dict[str, Any],
    attempted_at: datetime,
    *,
    indicator_count: int = 0,
    error: Optional[str] = None,
) -> None:
    with SessionLocal() as session:
        row = session.get(ThreatIntelFeedState, feed_id)
        if row is None:
            row = ThreatIntelFeedState(feed_id=feed_id)
            session.add(row)
        row.last_attempt_at = attempted_at
        row.last_error = error[:512] if error else None
        if error is None:
            row.last_success_at = attempted_at
            row.indicator_count = indicator_count
        _record_audit(
            session,
            "threat_intel_feed",
            feed_id,
            "threat_intel.feed.sync",
            actor,
            {
                "status": "failed" if error else "success",
                "indicatorCount": indicator_count,
                "error": error[:256] if error else None,
            },
        )
        session.commit()


def cleanup_expired_threat_intel_indicators(
    now: Optional[datetime] = None,
) -> int:
    current_time = now or datetime.now(timezone.utc)
    with SessionLocal() as session:
        result = session.execute(
            delete(ThreatIntelIndicator).where(
                ThreatIntelIndicator.expires_at <= current_time
            )
        )
        session.commit()
        return int(result.rowcount or 0)


def record_response_action(
    actor: dict[str, Any],
    action: str,
    target: str,
    reason: str,
    outcome: str,
    request_id: str,
    provider_status: Optional[int] = None,
) -> None:
    with SessionLocal() as session:
        _record_audit(
            session,
            "response_action",
            request_id,
            action,
            actor,
            {
                "target": target,
                "reason": reason,
                "outcome": outcome,
                "provider": "Shuffle",
                "providerStatus": provider_status,
            },
        )
        session.commit()



def create_soar_workflow(name: str, description: str | None, definition: dict, enabled: bool = True,
                         mode: str = "native", dry_run_default: bool = True,
                         shuffle_workflow_id: str | None = None) -> dict:
    with SessionLocal() as session:
        workflow = SoarWorkflow(name=name, description=description, definition=definition, enabled=enabled,
                                mode=mode, dry_run_default=dry_run_default,
                                shuffle_workflow_id=shuffle_workflow_id)
        session.add(workflow)
        session.flush()
        canonical = json.dumps(definition, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        workflow.definition_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        session.add(SoarWorkflowVersion(workflow_id=workflow.id, definition_version=workflow.definition_version,
            mode=workflow.mode, schema_version=workflow.schema_version, definition=definition,
            definition_hash=workflow.definition_hash, dry_run_default=workflow.dry_run_default))
        session.commit()
        session.refresh(workflow)
        return {
            "id": workflow.id,
            "name": workflow.name,
            "description": workflow.description,
            "definition": workflow.definition,
            "enabled": workflow.enabled,
            "mode": workflow.mode,
            "dry_run_default": workflow.dry_run_default,
            "definition_version": workflow.definition_version,
            "shuffle_workflow_id": workflow.shuffle_workflow_id,
        }


def list_soar_workflows() -> list[dict]:
    with SessionLocal() as session:
        rows = session.scalars(select(SoarWorkflow).order_by(SoarWorkflow.id)).all()
        return [
            {
                "id": row.id,
                "name": row.name,
                "description": row.description,
                "definition": row.definition,
                "enabled": row.enabled,
                "mode": row.mode,
                "dry_run_default": row.dry_run_default,
                "definition_version": row.definition_version,
                "shuffle_workflow_id": row.shuffle_workflow_id,
            }
            for row in rows
        ]


def get_soar_workflow(workflow_id: int) -> dict | None:
    with SessionLocal() as session:
        row = session.get(SoarWorkflow, workflow_id)
        if row is None:
            return None
        return {
            "id": row.id,
            "name": row.name,
            "description": row.description,
            "definition": row.definition,
            "enabled": row.enabled,
            "mode": row.mode,
            "dry_run_default": row.dry_run_default,
            "definition_version": row.definition_version,
            "shuffle_workflow_id": row.shuffle_workflow_id,
        }


def get_soar_workflow_for_execution(workflow_id: int, execution_id: int) -> dict | None:
    """Read the immutable workflow snapshot captured when an execution was queued."""
    with SessionLocal() as session:
        workflow = session.get(SoarWorkflow, workflow_id)
        execution = session.get(SoarExecution, execution_id)
        if workflow is None or execution is None or execution.workflow_id != workflow_id:
            return None
        version = session.get(SoarWorkflowVersion, execution.workflow_version_id) if execution.workflow_version_id else None
        return {
            "id": workflow.id, "name": workflow.name, "description": workflow.description,
            "definition": version.definition if version else workflow.definition,
            "enabled": workflow.enabled,
            "mode": version.mode if version else workflow.mode,
            "dry_run_default": version.dry_run_default if version else workflow.dry_run_default,
            "definition_version": version.definition_version if version else workflow.definition_version,
            "shuffle_workflow_id": workflow.shuffle_workflow_id,
        }


def update_soar_workflow(workflow_id: int, name: str, description: str | None,
                         definition: dict, enabled: bool = True,
                         mode: str = "native", dry_run_default: bool = True,
                         shuffle_workflow_id: str | None = None) -> dict | None:
    """Update a workflow and append a version snapshot without rewriting history."""
    canonical = json.dumps(definition, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    definition_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    with SessionLocal() as session:
        workflow = session.get(SoarWorkflow, workflow_id)
        if workflow is None:
            return None
        workflow.name = name
        workflow.description = description
        workflow.definition = definition
        workflow.enabled = enabled
        workflow.mode = mode
        workflow.dry_run_default = dry_run_default
        workflow.shuffle_workflow_id = shuffle_workflow_id
        workflow.definition_version += 1
        workflow.definition_hash = definition_hash
        session.add(SoarWorkflowVersion(workflow_id=workflow.id,
            definition_version=workflow.definition_version, mode=workflow.mode,
            schema_version=workflow.schema_version, definition=definition,
            definition_hash=definition_hash, dry_run_default=workflow.dry_run_default,
            created_by_sub=workflow.created_by_sub, created_by_username=workflow.created_by_username))
        try:
            session.commit()
        except IntegrityError as exc:
            session.rollback()
            raise ValueError("A workflow with this name already exists") from exc
        session.refresh(workflow)
        return {"id": workflow.id, "name": workflow.name, "description": workflow.description,
            "definition": workflow.definition, "enabled": workflow.enabled, "mode": workflow.mode,
            "dry_run_default": workflow.dry_run_default,
            "definition_version": workflow.definition_version,
            "shuffle_workflow_id": workflow.shuffle_workflow_id}


def delete_soar_workflow(workflow_id: int) -> bool:
    with SessionLocal() as session:
        row = session.get(SoarWorkflow, workflow_id)
        if row is None:
            return False
        session.delete(row)
        session.commit()
        return True


def create_soar_execution(workflow_id: int | None, status: str = "pending", result: dict | None = None) -> dict:
    with SessionLocal() as session:
        execution = SoarExecution(workflow_id=workflow_id, status=status, result=result)
        session.add(execution)
        session.commit()
        session.refresh(execution)
        return {
            "id": execution.id,
            "workflow_id": execution.workflow_id,
            "status": execution.status,
            "started_at": execution.started_at.isoformat() if execution.started_at else None,
            "finished_at": execution.finished_at.isoformat() if execution.finished_at else None,
            "result": execution.result,
        }


def update_soar_execution(execution_id: int, status: str, result: dict | None = None) -> dict | None:
    with SessionLocal() as session:
        execution = session.get(SoarExecution, execution_id)
        if execution is None:
            return None
        execution.status = status
        execution.result = result
        if status in {"completed", "failed", "denied", "rejected", "dry_run", "expired", "cancelled"}:
            execution.finished_at = datetime.now(timezone.utc)
        session.commit()
        session.refresh(execution)
        return {
            "id": execution.id,
            "workflow_id": execution.workflow_id,
            "status": execution.status,
            "started_at": execution.started_at.isoformat() if execution.started_at else None,
            "finished_at": execution.finished_at.isoformat() if execution.finished_at else None,
            "result": execution.result,
        }


def list_soar_executions(limit: int = 50) -> list[dict]:
    with SessionLocal() as session:
        rows = session.scalars(select(SoarExecution).order_by(SoarExecution.id.desc()).limit(limit)).all()
        return [
            {
                "id": row.id,
                "workflow_id": row.workflow_id,
                "status": row.status,
                "started_at": row.started_at.isoformat() if row.started_at else None,
                "finished_at": row.finished_at.isoformat() if row.finished_at else None,
                "result": row.result,
            }
            for row in rows
        ]


def get_soar_execution(execution_id: int) -> dict | None:
    with SessionLocal() as session:
        execution = session.get(SoarExecution, execution_id)
        if execution is None:
            return None
        steps = session.scalars(select(SoarStepRun).where(
            SoarStepRun.execution_id == execution_id).order_by(SoarStepRun.created_at, SoarStepRun.id)).all()
        return {
            "id": execution.id, "workflow_id": execution.workflow_id,
            "workflow_version_id": execution.workflow_version_id,
            "request_id": execution.request_id, "status": execution.status,
            "synthetic": execution.synthetic, "dry_run": execution.dry_run,
            "mode": execution.mode, "started_at": execution.started_at.isoformat() if execution.started_at else None,
            "finished_at": execution.finished_at.isoformat() if execution.finished_at else None,
            "result": execution.result,
            "steps": [{"id": row.step_id, "type": row.step_type, "attempt": row.attempt,
                       "status": row.status, "input": row.input, "output": row.output,
                       "error": row.error, "dry_run": row.dry_run,
                       "started_at": row.started_at.isoformat() if row.started_at else None,
                       "finished_at": row.finished_at.isoformat() if row.finished_at else None}
                      for row in steps],
        }


def webhook_delivery_used(session: Session, delivery_id: str) -> bool:
    """Whether any signed SOAR route already accepted this delivery ID.

    One signature is valid on every signed route, so all sources are checked.
    The lock makes a simultaneous copy wait until this transaction ends.
    """
    if session.get_bind().dialect.name == "postgresql":
        session.execute(sql_text("SELECT pg_advisory_xact_lock(hashtextextended(:delivery_id, 734922))"),
                        {"delivery_id": delivery_id})
    return session.scalar(select(SoarWebhookDelivery.id).where(
        SoarWebhookDelivery.source.in_(("connector", "shuffle", "webhook")),
        SoarWebhookDelivery.delivery_id == delivery_id).limit(1)) is not None


def enqueue_soar_execution(workflow_id: int, context: dict, request_id: str,
                           trigger_type: str = "manual", *, delivery_id: str | None = None,
                           payload_hash: str = "") -> dict:
    """Atomically persist an execution and its durable worker message.

    For a signed webhook, delivery_id is recorded too and a repeat is a duplicate.
    """
    with SessionLocal() as session:
        if delivery_id is not None and webhook_delivery_used(session, delivery_id):
            return {"workflow_id": workflow_id, "request_id": request_id, "duplicate": True}
        existing = session.scalar(select(SoarExecution).where(SoarExecution.request_id == request_id))
        if existing:
            return {"id": existing.id, "workflow_id": existing.workflow_id, "status": existing.status,
                    "request_id": request_id, "duplicate": True}
        workflow = session.get(SoarWorkflow, workflow_id)
        if workflow is None:
            return None
        context = dict(context or {})
        context["_request_id"] = request_id
        alert_input = context.get("alert") if isinstance(context.get("alert"), dict) else {}
        alert_id = context.get("alert_id") or alert_input.get("id")
        if alert_id is not None:
            try:
                alert = session.get(DetectionAlert, int(alert_id))
            except (TypeError, ValueError):
                alert = None
            if alert is None:
                raise ValueError("alert_id must reference an existing detection alert")
            context["alert"] = {"id": alert.id, "source_ip": alert.source_ip,
                "hostname": alert.hostname, "agent_id": alert.agent_id, "level": alert.level,
                "description": alert.description, "synthetic": bool(alert.synthetic)}
            context["synthetic"] = bool(alert.synthetic)
            context["ip"] = alert.source_ip or context.get("ip")
            context["hostname"] = alert.hostname or context.get("hostname")
        else:
            # Client-supplied alert fields cannot change the authoritative
            # synthetic flag or impersonate a persisted detection record.
            context.pop("alert", None)
            context.pop("alert_id", None)
            context["synthetic"] = bool(context.get("synthetic", False))
        version = session.scalar(select(SoarWorkflowVersion).where(
            SoarWorkflowVersion.workflow_id == workflow_id,
            SoarWorkflowVersion.definition_version == workflow.definition_version))
        execution = SoarExecution(workflow_id=workflow_id, status="queued", request_id=request_id,
                                  workflow_version_id=version.id if version else None,
                                  correlation_id=request_id, trigger_type=trigger_type, trigger_payload=context,
                                  actor_sub=(context.get("_actor") or {}).get("sub"),
                                  actor_username=(context.get("_actor") or {}).get("username"),
                                  input=context, synthetic=bool(context.get("synthetic") or
                                      (context.get("alert") or {}).get("synthetic")),
                                  dry_run=bool(context.get("synthetic") or
                                      (context.get("alert") or {}).get("synthetic") or workflow.dry_run_default),
                                  mode=workflow.mode)
        session.add(execution)
        session.flush()
        session.add(SoarOutbox(topic="workflow.execute", idempotency_key=f"workflow.execute:{request_id}",
                               aggregate_type="execution", aggregate_id=str(execution.id),
                               payload={"execution_id": execution.id, "workflow_id": workflow_id,
                                        "context": context}, status="pending"))
        session.add(SoarExecutionEvent(execution_id=execution.id, event_type="execution_queued",
                                       data={"request_id": request_id}))
        if delivery_id is not None:
            session.add(SoarWebhookDelivery(source="webhook", delivery_id=delivery_id,
                request_id=request_id, payload_hash=payload_hash, signature_valid=True,
                status="processed", execution_id=execution.id,
                processed_at=datetime.now(timezone.utc)))
        session.commit()
        return {"id": execution.id, "workflow_id": workflow_id, "status": "queued",
                "request_id": request_id, "duplicate": False}


def claim_soar_outbox(worker_id: str = "api-worker",
                      topics: Sequence[str] | None = None) -> dict | None:
    """Claim the oldest available SOAR message, recovering stale worker locks.

    ``topics`` limits the claim to those message topics.
    """
    from datetime import timedelta
    now = datetime.now(timezone.utc)
    with SessionLocal() as session:
        row = session.scalar(select(SoarOutbox).where(
            ((SoarOutbox.status == "pending") & (SoarOutbox.available_at <= now)) |
            ((SoarOutbox.status == "processing") & (SoarOutbox.locked_at < now - timedelta(minutes=5))),
            *([SoarOutbox.topic.in_(topics)] if topics else [])
        ).order_by(SoarOutbox.id).with_for_update(skip_locked=True).limit(1))
        if row is None:
            return None
        row.status, row.locked_at, row.locked_by = "processing", now, worker_id
        row.attempts += 1
        session.commit()
        return {"id": row.id, "topic": row.topic, "payload": row.payload,
                "attempts": row.attempts, "max_attempts": row.max_attempts}


def enqueue_ready_soar_resumes(limit: int = 50) -> int:
    """Queue native workflows whose approved response action has finished.

    The decided step, the execution status and the queue message commit together,
    so a crash cannot lose a resume or run it twice.
    """
    queued = 0
    decided_step = aliased(SoarStepRun)
    with SessionLocal() as session:
        # Only an approved action qualifies: a requested one is also "accepted".
        rows = session.execute(
            select(SoarExecution, SoarStepRun, SoarResponseAction)
            .join(SoarStepRun, SoarStepRun.execution_id == SoarExecution.id)
            .join(SoarResponseAction, SoarResponseAction.execution_id == SoarExecution.id)
            .join(SoarApproval, SoarApproval.request_id == SoarResponseAction.request_id)
            .where(
                SoarExecution.status == "waiting_approval",
                SoarExecution.mode == "native",
                SoarStepRun.status == "waiting_approval",
                SoarStepRun.attempt == 1,
                SoarResponseAction.request_id
                == literal("wf:") + cast(SoarExecution.id, String) + ":" + SoarStepRun.step_id,
                SoarApproval.status == "approved",
                SoarResponseAction.result.is_not(None),
                SoarResponseAction.status.in_(
                    ("accepted", "completed", "failed", "rejected", "dry_run", "expired")
                ),
                ~select(decided_step.id).where(
                    decided_step.execution_id == SoarExecution.id,
                    decided_step.step_id == SoarStepRun.step_id,
                    decided_step.attempt == 2,
                ).exists(),
            )
            .order_by(SoarExecution.id)
            .with_for_update(of=SoarExecution, skip_locked=True)
            .limit(limit)
        ).all()
        for execution, step, action in rows:
            output = {**(action.result or {}), "status": action.status,
                      "request_id": action.request_id}
            # "accepted" means the provider took the action, so the step is done.
            step_status = {"accepted": "completed", "expired": "completed"}.get(
                action.status, action.status
            )
            session.add(SoarStepRun(
                execution_id=execution.id, step_id=step.step_id, step_type=step.step_type,
                attempt=2, status=step_status, input=step.input, output=output,
                error=output.get("error"), dry_run=action.dry_run,
            ))
            session.add(SoarOutbox(
                topic="workflow.resume",
                idempotency_key=f"workflow.resume:{execution.id}:{step.id}",
                aggregate_type="execution", aggregate_id=str(execution.id),
                payload={"execution_id": execution.id, "workflow_id": execution.workflow_id,
                         "step_id": step.step_id, "context": execution.input or {}},
                status="pending",
            ))
            session.add(SoarExecutionEvent(
                execution_id=execution.id, event_type="execution_resume_queued",
                data={"step_id": step.step_id, "status": action.status},
            ))
            execution.status = "queued"
            queued += 1
        session.commit()
    return queued


def soar_outbox_schema_available() -> bool:
    """Return whether the SOAR queue migration is present in the active database."""
    try:
        return inspect(engine).has_table("soar_outbox")
    except Exception:
        return False


def finish_soar_outbox(message_id: int, error: str | None = None) -> None:
    from datetime import timedelta
    with SessionLocal() as session:
        row = session.get(SoarOutbox, message_id)
        if row is None:
            return
        if error is None:
            row.status, row.completed_at = "completed", datetime.now(timezone.utc)
        elif row.attempts >= row.max_attempts:
            row.status, row.last_error = "dead", error[:500]
            if row.aggregate_type == "execution" and row.aggregate_id:
                execution = session.get(SoarExecution, int(row.aggregate_id))
                if execution is not None and execution.status in {"queued", "running"}:
                    execution.status = "failed"
                    execution.error = "queue_delivery_failed"
                    execution.finished_at = datetime.now(timezone.utc)
        else:
            row.status, row.last_error = "pending", error[:500]
            row.available_at = datetime.now(timezone.utc) + timedelta(seconds=min(2 ** row.attempts, 300))
        row.locked_at, row.locked_by = None, None
        session.commit()


def list_soar_connectors() -> list[dict]:
    with SessionLocal() as session:
        rows = session.scalars(select(SoarConnector).order_by(SoarConnector.name)).all()
        return [{"name": row.name, "connector_type": row.connector_type, "enabled": row.enabled,
                 "config": row.config, "credentials_configured": bool(row.secret_ciphertext),
                 "last_test_at": row.last_test_at.isoformat() if row.last_test_at else None,
                 "last_test_status": row.last_test_status, "last_test_error": row.last_test_error}
                for row in rows]


def get_soar_connector(name: str) -> dict | None:
    """Internal-only read including ciphertext; callers must never serialize it."""
    with SessionLocal() as session:
        row = session.scalar(select(SoarConnector).where(SoarConnector.name == name))
        if row is None:
            return None
        return {"name": row.name, "connector_type": row.connector_type, "enabled": row.enabled,
                "config": row.config, "secret_ciphertext": row.secret_ciphertext,
                "secret_key_version": row.secret_key_version}


def upsert_soar_connector(name: str, connector_type: str, config: dict, enabled: bool,
                          secret_ciphertext: str | None, secret_key_version: str | None,
                          actor: dict) -> dict:
    with SessionLocal() as session:
        row = session.scalar(select(SoarConnector).where(SoarConnector.name == name))
        if row is None:
            row = SoarConnector(name=name, connector_type=connector_type, config=config,
                                enabled=enabled, created_by_sub=actor.get("sub"),
                                created_by_username=actor.get("preferred_username"))
            session.add(row)
        row.connector_type = connector_type
        row.config = config
        row.enabled = enabled
        if secret_ciphertext is not None:
            row.secret_ciphertext = secret_ciphertext
            row.secret_key_version = secret_key_version
        row.updated_by_sub = actor.get("sub")
        row.updated_by_username = actor.get("preferred_username")
        row.last_test_at = None
        row.last_test_status = None
        row.last_test_error = None
        session.commit()
        session.refresh(row)
        return {"name": row.name, "connector_type": row.connector_type, "enabled": row.enabled,
                "config": row.config, "credentials_configured": bool(row.secret_ciphertext),
                "last_test_status": row.last_test_status}


def update_soar_connector_test(name: str, status: str, error: str | None = None) -> None:
    with SessionLocal() as session:
        row = session.scalar(select(SoarConnector).where(SoarConnector.name == name))
        if row is None:
            return
        row.last_test_at = datetime.now(timezone.utc)
        row.last_test_status = status
        row.last_test_error = error[:500] if error else None
        session.commit()
def _normalize_suppression_value(value):
    if value is None:
        return None
    return str(value).strip().casefold()


def _invalidate_suppression_cache() -> None:
    global _suppression_cache_expiry, _suppression_cache_records
    with _suppression_cache_lock:
        _suppression_cache_expiry = 0.0
        _suppression_cache_records = None


def create_suppression(rule_id, hostname, user_name, reason, expires_at, actor=None):
    def update(state):
        records = state.setdefault("detection_suppressions", [])
        next_id = int(state.get("detection_suppression_next_id", 1))
        record = {
            "id": next_id, "rule_id": int(rule_id), "hostname": hostname,
            "user_name": user_name, "reason": reason,
            "expires_at": expires_at, "active": True, "revoked_at": None,
        }
        records.append(record)
        state["detection_suppression_next_id"] = next_id + 1
        return dict(record)
    record = update_application_state(update)
    _invalidate_suppression_cache()
    with SessionLocal() as session:
        _record_audit(session, "detection_suppression", str(record["id"]),
                      "suppression.created",
                      actor or {"sub": "api-key", "preferred_username": "API key"}, record)
        session.commit()
    return record


def list_suppressions():
    global _suppression_cache_expiry, _suppression_cache_records
    now = datetime.now(timezone.utc)
    with _suppression_cache_lock:
        now_monotonic = time.monotonic()
        if (
            _suppression_cache_records is None
            or now_monotonic >= _suppression_cache_expiry
        ):
            _suppression_cache_records = [
                dict(record)
                for record in get_application_state().get(
                    "detection_suppressions", []
                )
            ]
            _suppression_cache_expiry = (
                now_monotonic + _SUPPRESSION_CACHE_TTL_SECONDS
            )
        records = deepcopy(_suppression_cache_records)

    for record in records:
        expires_at = record.get("expires_at")
        if isinstance(expires_at, str):
            try:
                expires_at = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
                if expires_at.tzinfo is None:
                    expires_at = expires_at.replace(tzinfo=timezone.utc)
            except ValueError:
                expires_at = None
        if expires_at is not None and expires_at <= now:
            record["active"] = False
            record["expired"] = True
    return records


def revoke_suppression(suppression_id, actor=None):
    def update(state):
        for record in state.get("detection_suppressions", []):
            if int(record["id"]) == int(suppression_id):
                record["active"] = False
                record["revoked_at"] = datetime.now(timezone.utc).isoformat()
                return dict(record)
        return None
    record = update_application_state(update)
    if record:
        _invalidate_suppression_cache()
        with SessionLocal() as session:
            _record_audit(session, "detection_suppression", str(record["id"]),
                          "suppression.revoked",
                          actor or {"sub": "api-key", "preferred_username": "API key"}, record)
            session.commit()
    return record


def is_alert_suppressed(rule_id, hostname, user_name):
    now = datetime.now(timezone.utc)
    for record in list_suppressions():
        if not record.get("active"):
            continue
        expires_at = record.get("expires_at")
        if isinstance(expires_at, str):
            try:
                expires_at = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
                if expires_at.tzinfo is None:
                    expires_at = expires_at.replace(tzinfo=timezone.utc)
            except ValueError:
                expires_at = None
        if expires_at is not None and expires_at <= now:
            record["active"] = False
            continue
        if int(record["rule_id"]) != int(rule_id):
            continue
        if _normalize_suppression_value(record.get("hostname")) != _normalize_suppression_value(hostname):
            continue
        if _normalize_suppression_value(record.get("user_name")) != _normalize_suppression_value(user_name):
            continue
        return True
    return False


def get_detection_rule_states(environment: str) -> dict[str, dict[str, Any]]:
    if environment not in DETECTION_ENVIRONMENTS:
        raise ValueError("environment must be dev, test, or prod")
    with SessionLocal() as session:
        rows = session.scalars(
            select(DetectionRuleState).where(
                DetectionRuleState.environment == environment
            )
        ).all()
    return {
        str(row.rule_id): {
            "rule_id": row.rule_id,
            "environment": row.environment,
            "enabled": row.enabled,
            "tuning": row.tuning or {},
            "reason": row.reason,
            "updated_by_sub": row.updated_by_sub,
            "updated_by_username": row.updated_by_username,
            "updated_at": row.updated_at.isoformat(),
        }
        for row in rows
    }


def get_mitre_coverage_inputs(environment: str) -> dict[str, Any]:
    if environment not in DETECTION_ENVIRONMENTS:
        raise ValueError("environment must be dev, test, or prod")
    with SessionLocal() as session:
        if session.get_bind().dialect.name == "postgresql":
            session.execute(sql_text("SET LOCAL statement_timeout = '10s'"))
        rows = session.scalars(
            select(DetectionRuleState).where(
                DetectionRuleState.environment == environment
            )
        ).all()
        state_row = session.get(ApplicationState, _DASHBOARD_STATE_KEY)
        suppression_records = (
            (state_row.payload or {}).get("detection_suppressions", [])
            if state_row is not None
            else []
        )
    rule_states = {
        str(row.rule_id): {
            "rule_id": row.rule_id,
            "environment": row.environment,
            "enabled": row.enabled,
            "tuning": row.tuning or {},
        }
        for row in rows
    }
    return {
        "rule_states": rule_states,
        "suppressions": [dict(record) for record in suppression_records],
    }


def get_detection_rule_state_history(
    rule_id: int,
    environment: str,
    limit: int = 100,
    offset: int = 0,
) -> list[dict[str, Any]]:
    if environment not in DETECTION_ENVIRONMENTS:
        raise ValueError("environment must be dev, test, or prod")
    if not 1 <= limit <= 500 or not 0 <= offset <= 10_000:
        raise ValueError("history pagination is outside the supported bounds")
    with SessionLocal() as session:
        rows = session.scalars(
            select(DetectionRuleStateHistory)
            .where(
                DetectionRuleStateHistory.rule_id == int(rule_id),
                DetectionRuleStateHistory.environment == environment,
            )
            .order_by(
                DetectionRuleStateHistory.changed_at.desc(),
                DetectionRuleStateHistory.id.desc(),
            )
            .offset(offset)
            .limit(limit)
        ).all()
    return [
        {
            "id": row.id,
            "rule_id": row.rule_id,
            "environment": row.environment,
            "enabled": row.enabled,
            "tuning": row.tuning or {},
            "reason": row.reason,
            "changed_by_sub": row.changed_by_sub,
            "changed_by_username": row.changed_by_username,
            "changed_at": row.changed_at.isoformat(),
        }
        for row in rows
    ]


def set_detection_rule_state(
    rule_id: int,
    environment: str,
    enabled: bool,
    tuning: dict[str, Any],
    reason: str,
    actor: dict[str, Any],
) -> dict[str, Any]:
    if environment not in DETECTION_ENVIRONMENTS:
        raise ValueError("environment must be dev, test, or prod")
    rule_id = int(rule_id)
    if rule_id < 1:
        raise ValueError("rule_id must be positive")
    changed_at = datetime.now(timezone.utc)
    actor_sub = str(actor["sub"])
    actor_username = str(
        actor.get("preferred_username") or actor.get("name") or actor_sub
    )
    saved = {
        "rule_id": rule_id,
        "environment": environment,
        "enabled": bool(enabled),
        "tuning": dict(tuning),
        "reason": reason,
        "updated_by_sub": actor_sub,
        "updated_by_username": actor_username,
        "updated_at": changed_at.isoformat(),
    }
    row_values = {
        **saved,
        "updated_at": changed_at,
    }

    with SessionLocal() as session:
        dialect = session.get_bind().dialect.name
        if dialect == "postgresql":
            statement = postgresql_insert(DetectionRuleState).values(**row_values)
            statement = statement.on_conflict_do_update(
                index_elements=["rule_id", "environment"],
                set_={
                    "enabled": statement.excluded.enabled,
                    "tuning": statement.excluded.tuning,
                    "reason": statement.excluded.reason,
                    "updated_by_sub": statement.excluded.updated_by_sub,
                    "updated_by_username": statement.excluded.updated_by_username,
                    "updated_at": statement.excluded.updated_at,
                },
            )
            session.execute(statement)
        elif dialect == "sqlite":
            statement = sqlite_insert(DetectionRuleState).values(**row_values)
            statement = statement.on_conflict_do_update(
                index_elements=["rule_id", "environment"],
                set_={
                    "enabled": statement.excluded.enabled,
                    "tuning": statement.excluded.tuning,
                    "reason": statement.excluded.reason,
                    "updated_by_sub": statement.excluded.updated_by_sub,
                    "updated_by_username": statement.excluded.updated_by_username,
                    "updated_at": statement.excluded.updated_at,
                },
            )
            session.execute(statement)
        else:
            row = session.get(
                DetectionRuleState,
                {"rule_id": rule_id, "environment": environment},
            )
            if row is None:
                session.add(DetectionRuleState(**row_values))
            else:
                for key in (
                    "enabled",
                    "tuning",
                    "reason",
                    "updated_by_sub",
                    "updated_by_username",
                    "updated_at",
                ):
                    setattr(row, key, row_values[key])

        session.add(
            DetectionRuleStateHistory(
                rule_id=rule_id,
                environment=environment,
                enabled=bool(enabled),
                tuning=dict(tuning),
                reason=reason,
                changed_by_sub=actor_sub,
                changed_by_username=actor_username,
                changed_at=changed_at,
            )
        )
        _record_audit(
            session,
            "detection_rule",
            f"{environment}:{rule_id}",
            "rule.state.updated",
            actor,
            saved,
        )
        session.commit()
    return saved
