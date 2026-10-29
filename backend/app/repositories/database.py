"""Database access for detection alerts, agents, and cases."""
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import create_engine, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import selectinload, sessionmaker

from ..core.config import DATABASE_URL
from ..models.database_models import (
    Agent,
    Case,
    CaseNote,
    DetectionAlert,
    DetectionSuppression,
)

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
                user_name=user_name,
                event_id=event_id,
                synthetic=synthetic,
                log=log[:1000],
            )
        )
        session.commit()


def get_alerts(
    min_level: int = 0,
    agent_id: Optional[str] = None,
    limit: int = 100,
    synthetic: bool = False,
) -> list[dict]:
    stmt = select(DetectionAlert).where(DetectionAlert.level >= min_level)
    stmt = stmt.where(DetectionAlert.synthetic.is_(synthetic))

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
            "user_name": alert.user_name,
            "event_id": alert.event_id,
            "synthetic": alert.synthetic,
            "log": alert.log,
        }


def is_alert_suppressed(
    rule_id: int, hostname: str, user_name: Optional[str]
) -> bool:
    now = datetime.now(timezone.utc)
    scope_matches = [
        DetectionSuppression.hostname.is_(None),
        func.lower(DetectionSuppression.hostname) == hostname.casefold(),
    ]
    user_scope_matches = [
        DetectionSuppression.user_name.is_(None),
    ]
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
        return [
            _serialize_suppression(item)
            for item in session.scalars(stmt).all()
        ]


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
