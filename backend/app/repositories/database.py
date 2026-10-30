"""Database access for detection alerts, agents, and cases."""
from datetime import datetime, timedelta, timezone
from copy import deepcopy
from pathlib import Path
import json
import hashlib
from typing import Any, Callable, Optional, TypeVar

from sqlalchemy import (
    JSON,
    String,
    Text,
    cast,
    create_engine,
    delete,
    func,
    inspect,
    literal,
    or_,
    select,
    union_all,
)
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import selectinload, sessionmaker

from ..core.config import DATABASE_URL, EVENT_RETENTION_DAYS
from ..models.database_models import (
    Agent, ApplicationState, AuditLog, Case, CaseEvidence, CaseNote,
    DetectionAlert, IngestedEvent, ProcessedQueueMessage, SoarExecution, SoarWorkflow, ThreatIntelLookup,
)
from ..models.soar_models import (SoarConnector, SoarExecutionEvent, SoarOutbox,
                                  SoarStepRun, SoarWorkflowVersion)

if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL must be set before starting the backend.")

engine = create_engine(
    DATABASE_URL,
    echo=False,
    future=True,
    pool_pre_ping=True,
    pool_recycle=1800,
)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

SEVERITY_LEVELS = {"low": 3, "medium": 6, "high": 10, "critical": 13}
_DASHBOARD_STATE_KEY = "dashboard"
_SEED_PATH = Path(__file__).resolve().parents[1] / "data" / "mock_data.json"
_STATE_RESULT = TypeVar("_STATE_RESULT")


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


def update_application_state(update: Callable[[dict], _STATE_RESULT]) -> _STATE_RESULT:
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
        session.commit()
        return result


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


def _serialize_case(case: Case) -> dict:
    opened = case.created_at
    if opened.tzinfo is not None:
        opened = opened.astimezone(timezone.utc)
    return {
        "id": f"C-{case.id:03d}",
        "title": case.title,
        "owner": case.owner,
        "status": case.status,
        "severity": _severity(case.level),
        "opened": opened.date().isoformat(),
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
            {
                "id": str(alert.id),
                "title": alert.description,
                "status": alert.status,
                "severity": _severity(alert.level),
                "createdAt": alert.ts.isoformat(),
            }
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


def _serialize_alert(alert: DetectionAlert) -> dict:
    return {
        "id": alert.id,
        "ts": alert.ts,
        "agent_id": alert.agent_id,
        "hostname": alert.hostname,
        "rule_id": alert.rule_id,
        "level": alert.level,
        "status": alert.status,
        "description": alert.description,
        "source_ip": alert.source_ip,
        "log": alert.log,
        "event_id": alert.event_id,
        "synthetic": alert.synthetic,
        "user_name": alert.user_name,
        "case_id": f"C-{alert.case_id:03d}" if alert.case_id else None,
    }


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


def touch_agent(agent_id: str, hostname: str) -> None:
    now = datetime.now(timezone.utc)

    with SessionLocal() as session:
        agent = session.get(Agent, agent_id)
        if agent is None:
            agent = Agent(agent_id=agent_id, hostname=hostname, last_seen=now)
            session.add(agent)
            try:
                session.commit()
                return
            except IntegrityError:
                session.rollback()
                agent = session.get(Agent, agent_id)
                if agent is None:
                    raise

                agent.hostname = hostname
                agent.last_seen = now
        else:
            agent.hostname = hostname
            agent.last_seen = now

        session.commit()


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
) -> None:
    if event_id and f"EventID={event_id}" not in log:
        log = f"{log}; EventID={event_id}"
    if event_id or synthetic:
        log = f"{log}; Synthetic={synthetic}"
    with SessionLocal() as session:
        alert = DetectionAlert(
                agent_id=agent_id,
                hostname=hostname,
                ts=datetime.fromtimestamp(ts, tz=timezone.utc),
                rule_id=rule_id,
                level=level,
                description=desc,
                source_ip=ip,
                log=log[:1000],
                event_id=event_id or None,
                synthetic=synthetic,
                user_name=user_name,
            )
        session.add(alert)
        session.flush()
        _enqueue_alert_created_workflows(session, [alert])
        session.commit()


def _enqueue_alert_created_workflows(session, alerts: list[DetectionAlert]) -> None:
    """Atomically queue enabled alert-triggered workflows with their alert."""
    workflows = session.scalars(select(SoarWorkflow).where(SoarWorkflow.enabled.is_(True))).all()
    for alert in alerts:
        for workflow in workflows:
            trigger = (workflow.definition or {}).get("trigger") or {}
            if trigger.get("type", "manual") != "alert_created":
                continue
            request_id = f"alert:{alert.id}:workflow:{workflow.id}"
            existing = session.scalar(select(SoarExecution.id).where(SoarExecution.request_id == request_id))
            if existing is not None:
                continue
            alert_payload = {"id": alert.id, "agent_id": alert.agent_id, "hostname": alert.hostname,
                "source_ip": alert.source_ip, "level": alert.level, "description": alert.description,
                "synthetic": bool(alert.synthetic)}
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
            version = session.scalar(select(SoarWorkflowVersion).where(
                SoarWorkflowVersion.workflow_id == workflow.id,
                SoarWorkflowVersion.definition_version == workflow.definition_version))
            execution = SoarExecution(workflow_id=workflow.id, status="queued", request_id=request_id,
                workflow_version_id=version.id if version else None, correlation_id=request_id,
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
        session.add_all(IngestedEvent(**record) for record in records)
        session.commit()


def persist_queue_message(
    message_id: str,
    agent_id: str,
    hostname: str,
    records: list[dict],
    alerts: list[dict],
) -> bool:
    """Atomically persist one queue message's effects and its dedupe marker.

    Returns False when another attempt already committed this message. The
    unique marker and all event/alert rows share one database transaction, so
    a worker crash cannot commit the effects without also recording completion.
    """
    try:
        with SessionLocal() as session:
            if session.get(ProcessedQueueMessage, message_id) is not None:
                return False

            session.add(ProcessedQueueMessage(message_id=message_id))
            session.flush()

            agent = session.get(Agent, agent_id)
            now = datetime.now(timezone.utc)
            if agent is None:
                session.add(Agent(agent_id=agent_id, hostname=hostname, last_seen=now))
            else:
                agent.hostname = hostname
                agent.last_seen = now
            session.flush()

            session.add_all(IngestedEvent(**record) for record in records)
            alert_rows = [
                DetectionAlert(
                    agent_id=agent_id,
                    hostname=hostname,
                    ts=datetime.fromtimestamp(float(alert["ts"]), tz=timezone.utc),
                    rule_id=int(alert["rule_id"]),
                    level=int(alert["level"]),
                    description=str(alert["description"]),
                    source_ip=alert.get("source_ip"),
                    log=str(alert.get("log") or "")[:1000],
                    event_id=alert.get("event_id"),
                    synthetic=bool(alert.get("synthetic", False)),
                    user_name=alert.get("user_name"),
                )
                for alert in alerts
            ]
            session.add_all(alert_rows)
            session.flush()
            _enqueue_alert_created_workflows(session, alert_rows)
            session.commit()
            return True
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


def cleanup_ingested_events(retention_days: int = EVENT_RETENTION_DAYS) -> int:
    """Delete retained event payloads older than the configured window."""
    if retention_days < 1:
        raise ValueError("retention_days must be at least 1")
    cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
    with SessionLocal() as session:
        result = session.execute(
            delete(IngestedEvent).where(IngestedEvent.received_at < cutoff)
        )
        session.commit()
        return result.rowcount or 0


def get_ingested_events(
    limit: int = 100,
    agent_id: Optional[str] = None,
) -> list[dict]:
    """Return newest retained normalized events for the authenticated API."""
    stmt = select(IngestedEvent)
    if agent_id:
        stmt = stmt.where(IngestedEvent.agent_id == agent_id)
    stmt = stmt.order_by(IngestedEvent.id.desc()).limit(max(1, min(limit, 500)))

    with SessionLocal() as session:
        rows = session.scalars(stmt).all()
        return [
            {
                "id": row.id,
                "agent_id": row.agent_id,
                "hostname": row.hostname,
                "event_time": row.event_time,
                "source_type": row.source_type,
                "normalized_event": row.normalized_event,
                "ocsf_event": row.ocsf_event,
                "received_at": row.received_at,
            }
            for row in rows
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
    limit: int = 50,
    offset: int = 0,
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
    if not 1 <= limit <= 100 or not 0 <= offset <= 10000:
        raise ValueError("search pagination is outside the supported bounds")

    def literal_contains(value: str) -> str:
        escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        return f"%{escaped}%"

    events = None
    if record_type in {"all", "events"}:
        event_filters = [
            IngestedEvent.event_time >= start_time,
            IngestedEvent.event_time < end_time,
        ]
        if query.strip():
            event_filters.append(
                cast(IngestedEvent.normalized_event, Text).ilike(
                    literal_contains(query.strip()), escape="\\"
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

        events = select(
            literal("event", type_=String).label("record_type"),
            IngestedEvent.id.label("id"),
            IngestedEvent.event_time.label("timestamp"),
            IngestedEvent.hostname.label("hostname"),
            IngestedEvent.agent_id.label("agent_id"),
            IngestedEvent.source_type.label("source_type"),
            IngestedEvent.normalized_event["event_id"].as_string().label("event_id"),
            IngestedEvent.normalized_event["log"].as_string().label("message"),
            literal(None, type_=String).label("source_ip"),
            IngestedEvent.normalized_event.label("normalized_event"),
            IngestedEvent.ocsf_event.label("ocsf_event"),
        ).where(*event_filters)

    alerts = None
    if record_type in {"all", "alerts"} and source_type is None:
        alert_filters = [
            DetectionAlert.ts >= start_time,
            DetectionAlert.ts < end_time,
        ]
        if query.strip():
            search_pattern = literal_contains(query.strip())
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
        if event_id:
            alert_filters.append(
                DetectionAlert.log.ilike(
                    literal_contains(f"EventID={event_id}"), escape="\\"
                )
            )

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
            DetectionAlert.source_ip.label("source_ip"),
            literal(None, type_=JSON).label("normalized_event"),
            literal(None, type_=JSON).label("ocsf_event"),
        ).where(*alert_filters)

    statements = [statement for statement in (events, alerts) if statement is not None]
    records = union_all(*statements).subquery()
    with SessionLocal() as session:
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

    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "next_offset": offset + limit if offset + limit < total else None,
        "results": results,
    }


def get_alerts(
    min_level: int = 0,
    agent_id: Optional[str] = None,
    limit: int = 100,
    synthetic: bool = False,
) -> list[dict]:
    stmt = select(DetectionAlert).where(
        DetectionAlert.level >= min_level,
        DetectionAlert.synthetic.is_(synthetic),
    )

    if agent_id:
        stmt = stmt.where(DetectionAlert.agent_id == agent_id)

    stmt = stmt.order_by(DetectionAlert.id.desc()).limit(max(1, min(limit, 1000)))

    with SessionLocal() as session:
        alerts = session.scalars(stmt).all()
        return [_serialize_alert(alert) for alert in alerts]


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
            last_seen = agent.last_seen
            if last_seen.tzinfo is None:
                last_seen = last_seen.replace(tzinfo=timezone.utc)

            result.append(
                {
                    "agent_id": agent.agent_id,
                    "hostname": agent.hostname,
                    "last_seen": agent.last_seen,
                    "status": (
                        "active"
                        if (now - last_seen).total_seconds() < 60
                        else "disconnected"
                    ),
                }
            )

        return result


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


def create_case(title: str, severity: str, actor: dict[str, Any]) -> dict:
    with SessionLocal() as session:
        case = Case(
            title=title,
            status="open",
            level=SEVERITY_LEVELS[severity],
            owner="Tier 1 Analyst",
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


def update_case(
    case_id: str,
    actor: dict[str, Any],
    status: Optional[str] = None,
    owner: Optional[str] = None,
    note: Optional[str] = None,
) -> Optional[dict]:
    number = _case_number(case_id)
    if number is None:
        return None

    with SessionLocal() as session:
        case = session.get(Case, number)
        if case is None:
            return None

        if status is not None and status != case.status:
            previous_status = case.status
            case.status = status
            _record_audit(
                session,
                "case",
                f"C-{case.id:03d}",
                "status_changed",
                actor,
                {"from": previous_status, "to": status},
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


def get_threat_intel_lookup(indicator: str) -> Optional[dict]:
    stmt = (
        select(ThreatIntelLookup)
        .where(
            ThreatIntelLookup.indicator == indicator,
            ThreatIntelLookup.source == "AbuseIPDB",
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
    confidence: int,
    looked_up_at: datetime,
    expires_at: datetime,
    evidence: dict,
    actor: dict[str, Any],
) -> dict:
    username = str(
        actor.get("preferred_username") or actor.get("name") or actor["sub"]
    )
    with SessionLocal() as session:
        record = ThreatIntelLookup(
            indicator=indicator,
            source="AbuseIPDB",
            confidence=confidence,
            looked_up_at=looked_up_at,
            expires_at=expires_at,
            evidence=evidence,
            actor_sub=str(actor["sub"]),
            actor_username=username,
        )
        session.add(record)
        _record_audit(
            session,
            "indicator",
            indicator,
            "threat_intel_lookup",
            actor,
            {
                "source": "AbuseIPDB",
                "confidence": confidence,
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
                "provider": "n8n",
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


def enqueue_soar_execution(workflow_id: int, context: dict, request_id: str,
                           trigger_type: str = "manual") -> dict:
    """Atomically persist an execution and its durable worker message."""
    with SessionLocal() as session:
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
        session.commit()
        return {"id": execution.id, "workflow_id": workflow_id, "status": "queued",
                "request_id": request_id, "duplicate": False}


def claim_soar_outbox(worker_id: str = "api-worker") -> dict | None:
    """Claim the oldest available SOAR message, recovering stale worker locks."""
    from datetime import timedelta
    now = datetime.now(timezone.utc)
    with SessionLocal() as session:
        row = session.scalar(select(SoarOutbox).where(
            ((SoarOutbox.status == "pending") & (SoarOutbox.available_at <= now)) |
            ((SoarOutbox.status == "processing") & (SoarOutbox.locked_at < now - timedelta(minutes=5)))
        ).order_by(SoarOutbox.id).with_for_update(skip_locked=True).limit(1))
        if row is None:
            return None
        row.status, row.locked_at, row.locked_by = "processing", now, worker_id
        row.attempts += 1
        session.commit()
        return {"id": row.id, "topic": row.topic, "payload": row.payload,
                "attempts": row.attempts, "max_attempts": row.max_attempts}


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


def create_suppression(rule_id, hostname, user_name, reason, expires_at):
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
    with SessionLocal() as session:
        _record_audit(session, "detection_suppression", str(record["id"]),
                      "suppression.created", {"sub": "api-key", "preferred_username": "API key"}, record)
        session.commit()
    return record


def list_suppressions():
    now = datetime.now(timezone.utc)
    records = [dict(record) for record in get_application_state().get("detection_suppressions", [])]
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


def revoke_suppression(suppression_id):
    def update(state):
        for record in state.get("detection_suppressions", []):
            if int(record["id"]) == int(suppression_id):
                record["active"] = False
                record["revoked_at"] = datetime.now(timezone.utc).isoformat()
                return dict(record)
        return None
    record = update_application_state(update)
    if record:
        with SessionLocal() as session:
            _record_audit(session, "detection_suppression", str(record["id"]),
                          "suppression.revoked", {"sub": "api-key", "preferred_username": "API key"}, record)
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
    state = get_application_state()
    return dict(state.get("detection_rule_states", {}).get(environment, {}))


def set_detection_rule_state(
    rule_id: int, environment: str, enabled: bool, tuning: dict[str, Any], reason: str
) -> dict[str, Any]:
    key = str(int(rule_id))
    changed_at = datetime.now(timezone.utc).isoformat()
    record = {"rule_id": int(rule_id), "environment": environment,
              "enabled": bool(enabled), "tuning": dict(tuning),
              "reason": reason,
              "updated_at": changed_at}
    def update(state):
        environments = state.setdefault("detection_rule_states", {})
        env_state = environments.setdefault(environment, {})
        env_state[key] = record
        history = state.setdefault("detection_rule_state_history", [])
        history.append(dict(record))
        del history[:-1000]
        return dict(record)
    saved = update_application_state(update)
    with SessionLocal() as session:
        _record_audit(
            session, "detection_rule", f"{environment}:{key}", "rule.state.updated",
            {"sub": "api-key", "preferred_username": "API key"}, saved,
        )
        session.commit()
    return saved
