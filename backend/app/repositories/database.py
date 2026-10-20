"""SQLite storage for alerts and agents."""
import threading
from typing import Optional
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from ..core.config import DATABASE_URL

lock = threading.Lock()
engine = create_engine(DATABASE_URL, echo=False, future=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import select

from ..models.database_models import Agent, DetectionAlert


def touch_agent(agent_id: str, hostname: str) -> None:
    now = datetime.now(timezone.utc)

    with SessionLocal() as session:
        agent = session.get(Agent, agent_id)
        if agent is None:
            agent = Agent(agent_id=agent_id, hostname=hostname, last_seen=now)
            session.add(agent)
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

    print(f"[ALERT L{level}] rule {rule_id} {hostname}: {desc} | {log[:120]}")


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
                "description": alert.description,
                "source_ip": alert.source_ip,
                "log": alert.log,
            }
            for alert in alerts
        ]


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