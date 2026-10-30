"""Database access for detection alerts, agents, and cases."""
from datetime import datetime, timedelta, timezone
from copy import deepcopy
from pathlib import Path
import json
from typing import Callable, Optional, TypeVar

from sqlalchemy import create_engine, delete, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import selectinload, sessionmaker

from ..core.config import DATABASE_URL, EVENT_RETENTION_DAYS
from ..models.database_models import (
    Agent, ApplicationState, Case, CaseNote, DetectionAlert, DetectionSuppression, IngestedEvent,
    ProcessedQueueMessage,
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
    event_id: Optional[str] = None,
    synthetic: bool = False,
    user_name: Optional[str] = None,
) -> None:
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
                event_id=event_id,
                synthetic=synthetic,
                user_name=user_name,
                log=log[:1000],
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
                    user_name=alert.get("user_name"),
                    event_id=alert.get("event_id"),
                    synthetic=bool(alert.get("synthetic", False)),
                    log=str(alert.get("log") or "")[:1000],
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
        return [
            {
                "id": alert.id,
                "ts": alert.ts,
                "agent_id": alert.agent_id,
                "hostname": alert.hostname,
                "rule_id": alert.rule_id,
                "level": alert.level,
                "status": alert.status,
                "description": alert.description,
                "source_ip": alert.source_ip,
                "user_name": alert.user_name,
                "event_id": alert.event_id,
                "synthetic": alert.synthetic,
                "log": alert.log,
            }
            for alert in alerts
        ]


def is_alert_suppressed(
    rule_id: int, hostname: str, user_name: Optional[str]
) -> bool:
    now = datetime.now(timezone.utc)
    scope_matches = [
        DetectionSuppression.hostname.is_(None),
        func.lower(DetectionSuppression.hostname) == hostname.casefold(),
    ]
    user_scope_matches = [DetectionSuppression.user_name.is_(None)]
    if user_name:
        user_scope_matches.append(
            func.lower(DetectionSuppression.user_name) == user_name.casefold()
        )
    else:
        user_scope_matches.append(DetectionSuppression.user_name.is_(None))

    stmt = select(DetectionSuppression.id).where(
        DetectionSuppression.rule_id == rule_id,
        DetectionSuppression.revoked_at.is_(None),
        DetectionSuppression.expires_at > now,
        or_(*scope_matches),
        or_(*user_scope_matches),
    ).limit(1)
    with SessionLocal() as session:
        return session.scalar(stmt) is not None


def create_detection_suppression(
    rule_id: int,
    hostname: Optional[str],
    user_name: Optional[str],
    reason: str,
    expires_at: datetime,
) -> dict:
    suppression = DetectionSuppression(
        rule_id=rule_id,
        hostname=hostname,
        user_name=user_name,
        reason=reason,
        expires_at=expires_at,
    )
    with SessionLocal() as session:
        session.add(suppression)
        session.commit()
        session.refresh(suppression)
        return _serialize_suppression(suppression)


def _serialize_suppression(suppression: DetectionSuppression) -> dict:
    def iso_utc(value: Optional[datetime]) -> Optional[str]:
        if value is None:
            return None
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        else:
            value = value.astimezone(timezone.utc)
        return value.isoformat().replace("+00:00", "Z")

    expires_at = suppression.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    return {
        "id": suppression.id,
        "rule_id": suppression.rule_id,
        "hostname": suppression.hostname,
        "user_name": suppression.user_name,
        "reason": suppression.reason,
        "created_at": iso_utc(suppression.created_at),
        "expires_at": iso_utc(suppression.expires_at),
        "revoked_at": iso_utc(suppression.revoked_at),
        "active": suppression.revoked_at is None and expires_at > datetime.now(timezone.utc),
    }


def get_detection_suppressions(limit: int = 100) -> list[dict]:
    stmt = (
        select(DetectionSuppression)
        .order_by(DetectionSuppression.id.desc())
        .limit(max(1, min(limit, 1000)))
    )
    with SessionLocal() as session:
        return [_serialize_suppression(item) for item in session.scalars(stmt).all()]


def revoke_detection_suppression(suppression_id: int) -> Optional[dict]:
    with SessionLocal() as session:
        suppression = session.get(DetectionSuppression, suppression_id)
        if suppression is None:
            return None
        if suppression.revoked_at is None:
            suppression.revoked_at = datetime.now(timezone.utc)
            session.commit()
            session.refresh(suppression)
        return _serialize_suppression(suppression)


def update_alert_status(alert_id: str, status: Optional[str]) -> Optional[dict]:
    if not alert_id.isdecimal():
        return None

    with SessionLocal() as session:
        alert = session.get(DetectionAlert, int(alert_id))
        if alert is None:
            return None
        if status is not None:
            alert.status = status
            session.commit()
        session.refresh(alert)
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
        }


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
    stmt = select(Case).options(selectinload(Case.notes)).order_by(Case.id.desc())
    with SessionLocal() as session:
        return [_serialize_case(case) for case in session.scalars(stmt).all()]


def create_case(title: str, severity: str) -> dict:
    with SessionLocal() as session:
        case = Case(
            title=title,
            status="open",
            level=SEVERITY_LEVELS[severity],
            owner="Tier 1 Analyst",
        )
        session.add(case)
        session.commit()
        saved = session.scalar(
            select(Case)
            .options(selectinload(Case.notes))
            .where(Case.id == case.id)
        )
        return _serialize_case(saved)


def update_case(
    case_id: str,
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

        if status is not None:
            case.status = status
        if owner is not None and owner.strip():
            case.owner = owner.strip()
        if note is not None and note.strip():
            case.notes.append(
                CaseNote(author="SOC Analyst", content=note.strip())
            )

        session.commit()
        saved = session.scalar(
            select(Case)
            .options(selectinload(Case.notes))
            .where(Case.id == number)
        )
        return _serialize_case(saved)
