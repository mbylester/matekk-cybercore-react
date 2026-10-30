from datetime import datetime
from typing import Optional

from sqlalchemy import DateTime, ForeignKey, Integer, JSON, String, Text, func
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


class Agent(Base):
    __tablename__ = "agents"

    agent_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    hostname: Mapped[str] = mapped_column(String(128))
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
    alerts: Mapped[list["DetectionAlert"]] = relationship(back_populates="agent")


class DetectionAlert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    agent_id: Mapped[str] = mapped_column(String(64), ForeignKey("agents.agent_id"))
    hostname: Mapped[str] = mapped_column(String(128))
    rule_id: Mapped[int] = mapped_column(Integer)
    level: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(32), default="new", server_default="new")
    description: Mapped[str] = mapped_column(Text)
    source_ip: Mapped[Optional[str]] = mapped_column(String(45))
    log: Mapped[Optional[str]] = mapped_column(Text)
    event_id: Mapped[Optional[str]] = mapped_column(String(32))
    synthetic: Mapped[bool] = mapped_column(default=False, server_default="false")
    user_name: Mapped[Optional[str]] = mapped_column(String(256))
    case_id: Mapped[Optional[int]] = mapped_column(ForeignKey("cases.id"), index=True)

    agent: Mapped["Agent"] = relationship(back_populates="alerts")
    case: Mapped[Optional["Case"]] = relationship(back_populates="alerts")


class IngestedEvent(Base):
    """Retain normalized and OCSF event records for investigation."""

    __tablename__ = "ingested_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    agent_id: Mapped[str] = mapped_column(String(64), ForeignKey("agents.agent_id"), index=True)
    hostname: Mapped[str] = mapped_column(String(128), index=True)
    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    source_type: Mapped[str] = mapped_column(String(32), index=True)
    normalized_event: Mapped[dict] = mapped_column(JSON)
    ocsf_event: Mapped[Optional[dict]] = mapped_column(JSON)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), index=True
    )


class ApplicationState(Base):
    """Persist mutable dashboard state while keeping the existing JSON API."""

    __tablename__ = "application_state"

    state_key: Mapped[str] = mapped_column(String(64), primary_key=True)
    payload: Mapped[dict] = mapped_column(JSON)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class Case(Base):
    __tablename__ = "cases"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    title: Mapped[str] = mapped_column(String(128))
    status: Mapped[str] = mapped_column(String(32), default="open")
    level: Mapped[int] = mapped_column(Integer)
    owner: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    log: Mapped[Optional[str]] = mapped_column(Text)
    notes: Mapped[list["CaseNote"]] = relationship(back_populates="case")
    alerts: Mapped[list["DetectionAlert"]] = relationship(back_populates="case")
    evidence: Mapped[list["CaseEvidence"]] = relationship(back_populates="case")


class CaseNote(Base):
    __tablename__ = "case_notes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    case_id: Mapped[int] = mapped_column(Integer, ForeignKey("cases.id"))
    author: Mapped[str] = mapped_column(String(64))
    content: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    case: Mapped["Case"] = relationship(back_populates="notes")


class CaseEvidence(Base):
    __tablename__ = "case_evidence"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"), index=True)
    title: Mapped[str] = mapped_column(String(128))
    uri: Mapped[str] = mapped_column(String(2048))
    description: Mapped[Optional[str]] = mapped_column(Text)
    created_by_sub: Mapped[str] = mapped_column(String(255))
    created_by_username: Mapped[str] = mapped_column(String(256))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    case: Mapped["Case"] = relationship(back_populates="evidence")


class Asset(Base):
    __tablename__ = "assets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    hostname: Mapped[str] = mapped_column(String(128))
    ip_address: Mapped[str] = mapped_column(String(45))
    risk: Mapped[int] = mapped_column(Integer, default=0)
    vulnerabilities: Mapped[list["AssetVulnerability"]] = relationship(back_populates="asset")


class AssetVulnerability(Base):
    __tablename__ = "asset_vulnerabilities"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    asset_id: Mapped[int] = mapped_column(Integer, ForeignKey("assets.id"))
    cve_id: Mapped[str] = mapped_column(String(32))
    description: Mapped[str] = mapped_column(Text)
    severity: Mapped[int] = mapped_column(Integer)
    discovered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    asset: Mapped["Asset"] = relationship(back_populates="vulnerabilities")


class ProcessedQueueMessage(Base):
    """Track queue messages that have already been processed."""

    __tablename__ = "processed_queue_messages"

    message_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    processed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    action: Mapped[str] = mapped_column(String(128))
    user: Mapped[str] = mapped_column(String(64))
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    details: Mapped[Optional[str]] = mapped_column(Text)
    entity_type: Mapped[Optional[str]] = mapped_column(String(32), index=True)
    entity_id: Mapped[Optional[str]] = mapped_column(String(64), index=True)
    actor_sub: Mapped[Optional[str]] = mapped_column(String(255))
    actor_username: Mapped[Optional[str]] = mapped_column(String(256))
    payload: Mapped[Optional[dict]] = mapped_column(JSON)


class ThreatIntelLookup(Base):
    __tablename__ = "threat_intel_lookups"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    indicator: Mapped[str] = mapped_column(String(64), index=True)
    source: Mapped[str] = mapped_column(String(32))
    confidence: Mapped[int] = mapped_column(Integer)
    looked_up_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    evidence: Mapped[dict] = mapped_column(JSON)
    actor_sub: Mapped[str] = mapped_column(String(255))
    actor_username: Mapped[str] = mapped_column(String(256))
