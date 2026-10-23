"""Database access for detection alerts, agents, and cases."""
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import create_engine, delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import selectinload, sessionmaker

from ..core.config import DATABASE_URL, EVENT_RETENTION_DAYS
from ..models.database_models import Agent, Case, CaseNote, DetectionAlert, IngestedEvent

if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL must be set before starting the backend.")

engine = create_engine(DATABASE_URL, echo=False, future=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

SEVERITY_LEVELS = {"low": 3, "medium": 6, "high": 10, "critical": 13}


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
) -> list[dict]:
    stmt = select(DetectionAlert).where(DetectionAlert.level >= min_level)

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
                "log": alert.log,
            }
            for alert in alerts
        ]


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
