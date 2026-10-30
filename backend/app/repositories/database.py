"""Database access for detection alerts, agents, and cases."""
from datetime import datetime, timedelta, timezone
from copy import deepcopy
from pathlib import Path
import json
from typing import Any, Callable, Optional, TypeVar

from sqlalchemy import (
    JSON,
    String,
    Text,
    cast,
    create_engine,
    delete,
    func,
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
    DetectionAlert, IngestedEvent, ProcessedQueueMessage, ThreatIntelLookup,
)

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
        session.add(
            DetectionAlert(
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
        )
        session.commit()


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
            session.add_all(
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
            )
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
