from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Computed,
    DateTime,
    ForeignKey,
    Float,
    BigInteger,
    Index,
    Integer,
    LargeBinary,
    JSON,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.sql.functions import FunctionElement


JSON_DOCUMENT = JSON().with_variant(JSONB(), "postgresql")
LARGE_ID = BigInteger().with_variant(Integer(), "sqlite")


class alert_change_marker(FunctionElement):
    """Marks the transaction that writes an alert, so readers can find what changed.

    PostgreSQL uses the transaction ID, which can be compared with a snapshot. SQLite
    commits one writer at a time, so a counter gives the same order.
    """

    type = BigInteger()
    inherit_cache = True


@compiles(alert_change_marker)
def _transaction_id_marker(_element, _compiler, **_kw):
    return "pg_current_xact_id()::text::bigint"


@compiles(alert_change_marker, "sqlite")
def _counter_marker(_element, _compiler, **_kw):
    return "(SELECT coalesce(max(change_xid), 0) + 1 FROM alerts)"


class Base(DeclarativeBase):
    pass


class Agent(Base):
    __tablename__ = "agents"

    agent_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    hostname: Mapped[str] = mapped_column(String(128))
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), onupdate=text("CURRENT_TIMESTAMP")
    )
    last_heartbeat_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_event_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    owner_user_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True, index=True)
    token_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, unique=True)
    status: Mapped[str] = mapped_column(String(24), default="active", server_default="active")
    last_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    os: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    version: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    collector_host: Mapped[Optional[str]] = mapped_column(String(256), nullable=True)
    enrolled_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"))
    disabled: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    alerts: Mapped[list["DetectionAlert"]] = relationship(back_populates="agent")


class DetectionIncident(Base):
    __tablename__ = "detection_incidents"
    __table_args__ = (
        Index("ix_detection_incidents_host_last_seen", "hostname", "last_seen"),
        Index("ix_detection_incidents_synthetic_last_seen", "synthetic", "last_seen"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    incident_key: Mapped[str] = mapped_column(String(64), unique=True)
    hostname: Mapped[str] = mapped_column(String(128))
    title: Mapped[str] = mapped_column(String(256))
    status: Mapped[str] = mapped_column(String(32), default="open", server_default="open")
    level: Mapped[int] = mapped_column(Integer)
    risk_score: Mapped[float] = mapped_column(Float)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    synthetic: Mapped[bool] = mapped_column(default=False, server_default="false")
    alert_count: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    event_timeline: Mapped[list] = mapped_column(JSON)
    event_fingerprints: Mapped[list] = mapped_column(JSON)
    entities: Mapped[dict] = mapped_column(JSON)
    mitre_techniques: Mapped[list] = mapped_column(JSON)
    case_id: Mapped[Optional[int]] = mapped_column(ForeignKey("cases.id"), index=True)

    alerts: Mapped[list["DetectionAlert"]] = relationship(back_populates="incident")
    case: Mapped[Optional["Case"]] = relationship(back_populates="incidents")


class EntityRiskState(Base):
    __tablename__ = "entity_risk_states"
    __table_args__ = (
        UniqueConstraint(
            "entity_type", "entity_value", "synthetic",
            name="uq_entity_risk_identity",
        ),
        Index("ix_entity_risk_updated_at", "updated_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    entity_type: Mapped[str] = mapped_column(String(16))
    entity_value: Mapped[str] = mapped_column(String(256))
    synthetic: Mapped[bool] = mapped_column(default=False, server_default="false")
    risk_score: Mapped[float] = mapped_column(Float)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), onupdate=text("CURRENT_TIMESTAMP")
    )


class DetectionAlert(Base):
    __tablename__ = "alerts"
    __table_args__ = (
        UniqueConstraint(
            "aggregation_key",
            "aggregation_bucket",
            name="uq_alerts_aggregation_key_bucket",
        ),
        Index(
            "ix_alerts_host_stats",
            "ts",
            "hostname",
            "level",
            postgresql_where=text("synthetic IS FALSE"),
            sqlite_where=text("synthetic IS FALSE"),
        ),
        Index("ix_alerts_ts_id", text("ts DESC"), "id"),
        Index("ix_alerts_hostname_ts", "hostname", "ts"),
        Index("ix_alerts_rule_ts", "rule_id", "ts"),
        Index(
            "ix_alerts_open_status",
            "status",
            "ts",
            postgresql_where=text("status IN ('new', 'open')"),
            sqlite_where=text("status IN ('new', 'open')"),
        ),
        Index("ix_alerts_change_xid", "change_xid"),
    )

    id: Mapped[int] = mapped_column(LARGE_ID, primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"))
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
    )
    occurrence_count: Mapped[int] = mapped_column(Integer, default=1, server_default="1")
    aggregation_key: Mapped[Optional[str]] = mapped_column(String(64))
    aggregation_bucket: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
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
    incident_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("detection_incidents.id"), index=True
    )
    risk_scores: Mapped[Optional[dict]] = mapped_column(JSON, default=dict)
    threat_intel_matches: Mapped[Optional[list]] = mapped_column(JSON, nullable=True)
    mitre_technique: Mapped[Optional[str]] = mapped_column(String(16))
    matched_fields: Mapped[Optional[dict]] = mapped_column(JSON)
    matched_events: Mapped[Optional[list]] = mapped_column(JSON)
    confidence: Mapped[Optional[str]] = mapped_column(String(16))
    # Null on alerts that have not changed since these columns were added.
    created_xid: Mapped[Optional[int]] = mapped_column(
        BigInteger, default=alert_change_marker()
    )
    change_xid: Mapped[Optional[int]] = mapped_column(
        BigInteger, default=alert_change_marker(), onupdate=alert_change_marker()
    )

    agent: Mapped["Agent"] = relationship(back_populates="alerts")
    case: Mapped[Optional["Case"]] = relationship(back_populates="alerts")
    incident: Mapped[Optional["DetectionIncident"]] = relationship(back_populates="alerts")


class IngestedEvent(Base):
    """Retain normalized and OCSF event records for investigation."""

    __tablename__ = "ingested_events"
    __table_args__ = (
        Index(
            "ix_ingested_events_coverage",
            "source_type",
            "event_id",
            "event_time",
        ),
        Index(
            "ix_ingested_events_synthetic_received_at",
            "synthetic",
            "received_at",
        ),
        Index(
            "ix_ingested_events_host_stats",
            text("lower(hostname)"),
            "event_time",
            "hostname",
            postgresql_where=text("synthetic IS FALSE"),
            sqlite_where=text("synthetic IS FALSE"),
        ),
        Index(
            "ix_ingested_events_src_ip_time_id",
            "src_ip",
            text("event_time DESC"),
            text("id DESC"),
        ),
        Index(
            "ix_ingested_events_dst_ip_time_id",
            "dst_ip",
            text("event_time DESC"),
            text("id DESC"),
        ),
        Index(
            "ix_ingested_events_host_ip_time_id",
            "host_ip_norm",
            text("event_time DESC"),
            text("id DESC"),
        ),
        Index(
            "ix_ingested_events_user_time_id",
            "user_norm",
            text("event_time DESC"),
            text("id DESC"),
        ),
        Index(
            "ix_ingested_events_channel_received_at",
            "channel_norm",
            text("received_at DESC"),
            text("id DESC"),
            postgresql_where=text("synthetic IS FALSE"),
            sqlite_where=text("synthetic IS FALSE"),
        ),
        Index(
            "ix_ingested_events_process_guid",
            "process_guid_norm",
            postgresql_where=text("source_type = 'process'"),
            sqlite_where=text("source_type = 'process'"),
        ),
    )

    id: Mapped[int] = mapped_column(LARGE_ID, primary_key=True)
    agent_id: Mapped[str] = mapped_column(String(64), ForeignKey("agents.agent_id"), index=True)
    hostname: Mapped[str] = mapped_column(String(128), index=True)
    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    source_type: Mapped[str] = mapped_column(String(32))
    event_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    synthetic: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    normalized_event: Mapped[dict] = mapped_column(JSON_DOCUMENT)
    raw_event: Mapped[Optional[dict]] = mapped_column(JSON_DOCUMENT, nullable=True)
    ocsf_event: Mapped[Optional[dict]] = mapped_column(JSON_DOCUMENT)
    src_ip: Mapped[Optional[str]] = mapped_column(
        Text,
        Computed(
            """lower(COALESCE(
                normalized_event ->> 'source_ip',
                normalized_event ->> 'src_ip',
                normalized_event ->> 'SourceIp',
                normalized_event ->> 'SourceAddress',
                normalized_event ->> 'SourceNetworkAddress',
                normalized_event ->> 'ClientIp',
                normalized_event ->> 'ip_address',
                normalized_event ->> 'IpAddress',
                normalized_event -> 'fields' ->> 'source_ip',
                normalized_event -> 'fields' ->> 'src_ip',
                normalized_event -> 'fields' ->> 'SourceIp',
                normalized_event -> 'fields' ->> 'SourceAddress',
                normalized_event -> 'fields' ->> 'SourceNetworkAddress',
                normalized_event -> 'fields' ->> 'ClientIp',
                normalized_event -> 'fields' ->> 'IpAddress'
            ))""",
            persisted=True,
        ),
    )
    dst_ip: Mapped[Optional[str]] = mapped_column(
        Text,
        Computed(
            """lower(COALESCE(
                normalized_event ->> 'dest_ip',
                normalized_event ->> 'dst_ip',
                normalized_event ->> 'destination_ip',
                normalized_event ->> 'DestinationIp',
                normalized_event ->> 'DestinationAddress',
                normalized_event ->> 'DestinationNetworkAddress',
                normalized_event ->> 'TargetIp',
                normalized_event -> 'fields' ->> 'dest_ip',
                normalized_event -> 'fields' ->> 'dst_ip',
                normalized_event -> 'fields' ->> 'destination_ip',
                normalized_event -> 'fields' ->> 'DestinationIp',
                normalized_event -> 'fields' ->> 'DestinationAddress',
                normalized_event -> 'fields' ->> 'DestinationNetworkAddress',
                normalized_event -> 'fields' ->> 'TargetIp'
            ))""",
            persisted=True,
        ),
    )
    host_ip_norm: Mapped[Optional[str]] = mapped_column(
        Text,
        Computed(
            """lower(COALESCE(
                normalized_event ->> 'host_ip',
                normalized_event ->> 'host_ip_address',
                normalized_event ->> 'id.orig_h',
                normalized_event ->> 'id.resp_h',
                normalized_event -> 'fields' ->> 'host_ip',
                normalized_event -> 'fields' ->> 'host_ip_address',
                normalized_event -> 'fields' ->> 'id.orig_h',
                normalized_event -> 'fields' ->> 'id.resp_h'
            ))""",
            persisted=True,
        ),
    )
    user_norm: Mapped[Optional[str]] = mapped_column(
        Text,
        Computed(
            """lower(COALESCE(
                normalized_event ->> 'user',
                normalized_event ->> 'user_name',
                normalized_event ->> 'username',
                normalized_event ->> 'User',
                normalized_event ->> 'UserName',
                normalized_event -> 'fields' ->> 'user',
                normalized_event -> 'fields' ->> 'user_name',
                normalized_event -> 'fields' ->> 'username',
                normalized_event -> 'fields' ->> 'User',
                normalized_event -> 'fields' ->> 'UserName',
                normalized_event -> 'fields' ->> 'TargetUserName',
                normalized_event -> 'fields' ->> 'SubjectUserName',
                normalized_event -> 'fields' ->> 'AccountName',
                normalized_event -> 'fields' ->> 'Account Name',
                normalized_event -> 'fields' ->> 'MemberName'
            ))""",
            persisted=True,
        ),
    )
    channel_norm: Mapped[Optional[str]] = mapped_column(
        Text,
        Computed(
            """lower(COALESCE(
                normalized_event ->> 'channel',
                normalized_event -> 'fields' ->> 'Channel'
            ))""",
            persisted=True,
        ),
    )
    process_guid_norm: Mapped[Optional[str]] = mapped_column(
        Text,
        Computed(
            """lower(replace(replace(
                normalized_event -> 'fields' ->> 'ProcessGuid',
                '{', ''
            ), '}', ''))""",
            persisted=True,
        ),
    )
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), index=True
    )


class DetectionFeedback(Base):
    __tablename__ = "detection_feedback"
    __table_args__ = (
        CheckConstraint(
            "verdict IN ('true_positive', 'false_positive')",
            name="ck_detection_feedback_verdict",
        ),
        CheckConstraint(
            "review_status IN ('pending', 'reviewed')",
            name="ck_detection_feedback_review_status",
        ),
        UniqueConstraint("alert_id", name="uq_detection_feedback_alert"),
        Index("ix_detection_feedback_rule_status", "rule_id", "review_status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    alert_id: Mapped[int] = mapped_column(
        LARGE_ID, ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False
    )
    rule_id: Mapped[int] = mapped_column(Integer, nullable=False)
    verdict: Mapped[str] = mapped_column(String(16), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    review_status: Mapped[str] = mapped_column(
        String(16), default="pending", server_default="pending", nullable=False
    )
    review_note: Mapped[Optional[str]] = mapped_column(Text)
    actor_sub: Mapped[str] = mapped_column(String(255), nullable=False)
    actor_username: Mapped[str] = mapped_column(String(256), nullable=False)
    reviewed_by_sub: Mapped[Optional[str]] = mapped_column(String(255))
    reviewed_by_username: Mapped[Optional[str]] = mapped_column(String(256))
    reviewed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), onupdate=text("CURRENT_TIMESTAMP"),
        nullable=False,
    )


class DetectionEvaluationRun(Base):
    __tablename__ = "detection_evaluation_runs"
    __table_args__ = (
        Index("ix_detection_evaluation_created_at", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_name: Mapped[str] = mapped_column(String(128), nullable=False)
    dataset_name: Mapped[str] = mapped_column(String(256), nullable=False)
    dataset_kind: Mapped[str] = mapped_column(String(32), nullable=False)
    report: Mapped[dict] = mapped_column(JSON, nullable=False)
    positive_test_ids: Mapped[list] = mapped_column(JSON, nullable=False)
    negative_test_ids: Mapped[list] = mapped_column(JSON, nullable=False)
    verified_techniques: Mapped[list] = mapped_column(
        JSON, default=list, server_default="[]", nullable=False
    )
    verification_reason: Mapped[Optional[str]] = mapped_column(Text)
    submitted_by_sub: Mapped[str] = mapped_column(String(255), nullable=False)
    submitted_by_username: Mapped[str] = mapped_column(String(256), nullable=False)
    verified_by_sub: Mapped[Optional[str]] = mapped_column(String(255))
    verified_by_username: Mapped[Optional[str]] = mapped_column(String(256))
    verified_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), nullable=False
    )


class DetectionSourceHealthState(Base):
    __tablename__ = "detection_source_health_states"

    source_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    details: Mapped[dict] = mapped_column(JSON, nullable=False)
    status_since: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_evaluated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class DetectionSourceHealthEvent(Base):
    __tablename__ = "detection_source_health_events"
    __table_args__ = (
        Index(
            "ix_detection_source_health_events_occurred_at",
            "occurred_at",
        ),
        Index(
            "ix_detection_source_health_events_source_occurred_at",
            "source_id",
            "occurred_at",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[str] = mapped_column(String(64), nullable=False)
    event_type: Mapped[str] = mapped_column(String(16), nullable=False)
    previous_status: Mapped[Optional[str]] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    details: Mapped[dict] = mapped_column(JSON, nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), nullable=False
    )


class ApplicationState(Base):
    """Persist mutable dashboard state while keeping the existing JSON API."""

    __tablename__ = "application_state"

    state_key: Mapped[str] = mapped_column(String(64), primary_key=True)
    payload: Mapped[dict] = mapped_column(JSON)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), onupdate=text("CURRENT_TIMESTAMP"), nullable=False
    )


class DetectionRuleState(Base):
    __tablename__ = "detection_rule_states"
    __table_args__ = (
        CheckConstraint("rule_id > 0", name="ck_detection_rule_state_rule_id"),
        CheckConstraint("length(environment) > 0", name="ck_detection_rule_state_environment"),
        Index("ix_detection_rule_states_environment", "environment"),
    )

    rule_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    environment: Mapped[str] = mapped_column(String(64), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False)
    tuning: Mapped[dict] = mapped_column(JSON, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    updated_by_sub: Mapped[str] = mapped_column(String(255), nullable=False)
    updated_by_username: Mapped[str] = mapped_column(String(256), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class DetectionRuleStateHistory(Base):
    __tablename__ = "detection_rule_state_history"
    __table_args__ = (
        CheckConstraint("rule_id > 0", name="ck_detection_rule_state_history_rule_id"),
        Index(
            "ix_detection_rule_state_history_rule_environment",
            "rule_id",
            "environment",
            "changed_at",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    rule_id: Mapped[int] = mapped_column(Integer, nullable=False)
    environment: Mapped[str] = mapped_column(String(64), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False)
    tuning: Mapped[dict] = mapped_column(JSON, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    changed_by_sub: Mapped[str] = mapped_column(String(255), nullable=False)
    changed_by_username: Mapped[str] = mapped_column(String(256), nullable=False)
    changed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class Case(Base):
    __tablename__ = "cases"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    title: Mapped[str] = mapped_column(String(128))
    status: Mapped[str] = mapped_column(String(32), default="open")
    level: Mapped[int] = mapped_column(Integer)
    owner: Mapped[str] = mapped_column(String(64))
    owner_sub: Mapped[Optional[str]] = mapped_column(String(255), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"))
    log: Mapped[Optional[str]] = mapped_column(Text)
    recovery_checklist: Mapped[Optional[list]] = mapped_column(JSON, nullable=True)
    closure_review: Mapped[Optional["CaseClosureReview"]] = relationship(
        back_populates="case",
        cascade="all, delete-orphan",
        uselist=False,
    )
    detection_feedback: Mapped[list["CaseDetectionFeedback"]] = relationship(
        back_populates="case",
        cascade="all, delete-orphan",
    )
    notes: Mapped[list["CaseNote"]] = relationship(back_populates="case")
    alerts: Mapped[list["DetectionAlert"]] = relationship(back_populates="case")
    incidents: Mapped[list["DetectionIncident"]] = relationship(back_populates="case")
    evidence: Mapped[list["CaseEvidence"]] = relationship(back_populates="case")
    evidence_files: Mapped[list["EvidenceFile"]] = relationship(back_populates="case")
    access_grants: Mapped[list["CaseAccessGrant"]] = relationship(back_populates="case")


class CaseClosureReview(Base):
    __tablename__ = "case_closure_reviews"

    case_id: Mapped[int] = mapped_column(
        ForeignKey("cases.id", ondelete="CASCADE"), primary_key=True
    )
    outcome: Mapped[Optional[str]] = mapped_column(String(32))
    root_cause: Mapped[Optional[str]] = mapped_column(Text)
    impact: Mapped[Optional[str]] = mapped_column(Text)
    resolution: Mapped[Optional[str]] = mapped_column(Text)
    lessons_learned: Mapped[Optional[str]] = mapped_column(Text)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=text("CURRENT_TIMESTAMP"),
        nullable=False,
    )
    updated_by_sub: Mapped[Optional[str]] = mapped_column(String(255))
    updated_by_username: Mapped[Optional[str]] = mapped_column(String(256))
    closed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    closed_by_sub: Mapped[Optional[str]] = mapped_column(String(255))
    closed_by_username: Mapped[Optional[str]] = mapped_column(String(256))

    case: Mapped["Case"] = relationship(back_populates="closure_review")


class CaseDetectionFeedback(Base):
    __tablename__ = "case_detection_feedback"
    __table_args__ = (
        CheckConstraint(
            "review_status IN ('pending', 'reviewed')",
            name="ck_case_detection_feedback_review_status",
        ),
        UniqueConstraint(
            "case_id",
            "closed_at",
            name="uq_case_detection_feedback_closure",
        ),
        Index("ix_case_detection_feedback_status_created", "review_status", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    case_id: Mapped[int] = mapped_column(
        ForeignKey("cases.id", ondelete="CASCADE"), nullable=False
    )
    case_title: Mapped[str] = mapped_column(String(128), nullable=False)
    closed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    root_cause: Mapped[Optional[str]] = mapped_column(Text)
    impact: Mapped[Optional[str]] = mapped_column(Text)
    resolution: Mapped[str] = mapped_column(Text, nullable=False)
    lessons_learned: Mapped[Optional[str]] = mapped_column(Text)
    alert_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    rule_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    technique_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    unmapped_alert_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    review_status: Mapped[str] = mapped_column(
        String(16), default="pending", server_default="pending", nullable=False
    )
    review_note: Mapped[Optional[str]] = mapped_column(Text)
    submitted_by_sub: Mapped[str] = mapped_column(String(255), nullable=False)
    submitted_by_username: Mapped[str] = mapped_column(String(256), nullable=False)
    reviewed_by_sub: Mapped[Optional[str]] = mapped_column(String(255))
    reviewed_by_username: Mapped[Optional[str]] = mapped_column(String(256))
    reviewed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), nullable=False
    )

    case: Mapped["Case"] = relationship(back_populates="detection_feedback")
    action: Mapped[Optional["CaseDetectionFeedbackAction"]] = relationship(
        back_populates="feedback",
        cascade="all, delete-orphan",
        uselist=False,
    )


class CaseDetectionFeedbackAction(Base):
    __tablename__ = "case_detection_feedback_actions"
    __table_args__ = (
        CheckConstraint(
            "disposition IN ('create_rule', 'update_rule', 'add_coverage', "
            "'add_regression_tests', 'improve_telemetry', 'no_action', 'duplicate')",
            name="ck_case_detection_feedback_action_disposition",
        ),
        CheckConstraint(
            "action_status IN ('open', 'in_progress', 'blocked', 'completed')",
            name="ck_case_detection_feedback_action_status",
        ),
        Index("ix_case_detection_feedback_action_status_due", "action_status", "action_due_at"),
    )

    feedback_id: Mapped[int] = mapped_column(
        ForeignKey("case_detection_feedback.id", ondelete="CASCADE"), primary_key=True
    )
    disposition: Mapped[str] = mapped_column(String(32), nullable=False)
    action_status: Mapped[str] = mapped_column(
        String(16), default="open", server_default="open", nullable=False
    )
    action_owner_sub: Mapped[Optional[str]] = mapped_column(String(255))
    action_owner_username: Mapped[Optional[str]] = mapped_column(String(256))
    action_due_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    regression_baseline_run_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("detection_evaluation_runs.id", ondelete="SET NULL")
    )
    regression_validation_run_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("detection_evaluation_runs.id", ondelete="SET NULL")
    )
    regression_details: Mapped[Optional[list]] = mapped_column(JSON)
    validation_run_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("detection_evaluation_runs.id", ondelete="SET NULL")
    )
    completion_note: Mapped[Optional[str]] = mapped_column(Text)
    completed_by_sub: Mapped[Optional[str]] = mapped_column(String(255))
    completed_by_username: Mapped[Optional[str]] = mapped_column(String(256))
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=text("CURRENT_TIMESTAMP"),
        onupdate=text("CURRENT_TIMESTAMP"),
        nullable=False,
    )

    feedback: Mapped["CaseDetectionFeedback"] = relationship(back_populates="action")
    baseline: Mapped[Optional["CaseDetectionActionBaseline"]] = relationship(
        back_populates="action",
        cascade="all, delete-orphan",
        uselist=False,
    )


class CaseDetectionActionBaseline(Base):
    __tablename__ = "case_detection_action_baselines"

    feedback_id: Mapped[int] = mapped_column(
        ForeignKey("case_detection_feedback_actions.feedback_id", ondelete="CASCADE"),
        primary_key=True,
    )
    validation_run_id: Mapped[int] = mapped_column(
        ForeignKey("detection_evaluation_runs.id", ondelete="RESTRICT"),
        nullable=False,
    )
    selected_by_sub: Mapped[str] = mapped_column(String(255), nullable=False)
    selected_by_username: Mapped[str] = mapped_column(String(256), nullable=False)
    selected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), nullable=False
    )

    action: Mapped["CaseDetectionFeedbackAction"] = relationship(back_populates="baseline")
    validation_run: Mapped["DetectionEvaluationRun"] = relationship()


class CaseTask(Base):
    __tablename__ = "case_tasks"
    __table_args__ = (
        CheckConstraint(
            "status IN ('not_started', 'in_progress', 'done', 'blocked')",
            name="ck_case_tasks_status",
        ),
        Index("ix_case_tasks_case_due", "case_id", "due_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    case_id: Mapped[int] = mapped_column(
        ForeignKey("cases.id", ondelete="CASCADE"), nullable=False
    )
    title: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text)
    assignee: Mapped[str] = mapped_column(String(64), nullable=False, default="Unassigned")
    assignee_sub: Mapped[Optional[str]] = mapped_column(String(255), index=True)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="not_started", server_default="not_started"
    )
    due_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    created_by_sub: Mapped[str] = mapped_column(String(255), nullable=False)
    created_by_username: Mapped[str] = mapped_column(String(256), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=text("CURRENT_TIMESTAMP"),
        onupdate=text("CURRENT_TIMESTAMP"),
        nullable=False,
    )
    detection_follow_up: Mapped[Optional["CaseTaskDetectionFollowUp"]] = relationship(
        back_populates="task",
        cascade="all, delete-orphan",
        uselist=False,
    )


class CaseTaskDetectionFollowUp(Base):
    __tablename__ = "case_task_detection_followups"

    case_task_id: Mapped[int] = mapped_column(
        ForeignKey("case_tasks.id", ondelete="CASCADE"), primary_key=True
    )
    technique_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    validation_run_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("detection_evaluation_runs.id", ondelete="SET NULL")
    )
    review_note: Mapped[Optional[str]] = mapped_column(Text)
    reviewed_by_sub: Mapped[Optional[str]] = mapped_column(String(255))
    reviewed_by_username: Mapped[Optional[str]] = mapped_column(String(256))
    reviewed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))

    task: Mapped["CaseTask"] = relationship(back_populates="detection_follow_up")


class CaseSlaNotification(Base):
    __tablename__ = "case_sla_notifications"
    __table_args__ = (
        Index("ix_case_sla_notifications_user", "recipient_sub", "created_at"),
        Index("ix_case_sla_notifications_team", "recipient_team", "created_at"),
    )

    notification_key: Mapped[str] = mapped_column(String(320), primary_key=True)
    case_id: Mapped[int] = mapped_column(
        ForeignKey("cases.id", ondelete="CASCADE"), nullable=False
    )
    task_id: Mapped[Optional[int]] = mapped_column(Integer)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    severity: Mapped[str] = mapped_column(String(8), nullable=False)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    recipient_sub: Mapped[Optional[str]] = mapped_column(String(255))
    recipient_team: Mapped[Optional[str]] = mapped_column(String(64))
    due_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), nullable=False
    )


class SavedSearchNotification(Base):
    __tablename__ = "saved_search_notifications"
    __table_args__ = (
        Index("ix_saved_search_notifications_owner_created", "owner_sub", "created_at"),
        Index("ix_saved_search_notifications_owner_read", "owner_sub", "read_at"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    owner_sub: Mapped[str] = mapped_column(String(255), nullable=False)
    saved_search_id: Mapped[str] = mapped_column(String(32), nullable=False)
    search_name: Mapped[str] = mapped_column(String(100), nullable=False)
    result_count: Mapped[int] = mapped_column(Integer, nullable=False)
    threshold: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), nullable=False
    )
    read_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))


class CaseAccessGrant(Base):
    __tablename__ = "case_access_grants"
    __table_args__ = (
        UniqueConstraint("case_id", "principal_sub", name="uq_case_access_principal"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id", ondelete="CASCADE"))
    principal_sub: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    granted_by_sub: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), nullable=False
    )
    case: Mapped["Case"] = relationship(back_populates="access_grants")


class EvidenceFile(Base):
    __tablename__ = "evidence_files"
    __table_args__ = (
        Index("ix_evidence_files_case_created", "case_id", "created_at"),
        Index("ix_evidence_files_retention", "retention_expires_at", "deleted"),
        Index("ix_evidence_files_purge", "purge_after", "legal_hold"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"), nullable=False)
    uploader_sub: Mapped[str] = mapped_column(String(255), nullable=False)
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    content_type: Mapped[str] = mapped_column(String(128), nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    storage_key: Mapped[str] = mapped_column(String(512), nullable=False, unique=True)
    bucket: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), nullable=False
    )
    retention_expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    retention_days: Mapped[int] = mapped_column(Integer, nullable=False)
    deleted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    deleted_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    purge_after: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    legal_hold: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    case: Mapped["Case"] = relationship(back_populates="evidence_files")


class CaseNote(Base):
    __tablename__ = "case_notes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    case_id: Mapped[int] = mapped_column(Integer, ForeignKey("cases.id"))
    author: Mapped[str] = mapped_column(String(64))
    content: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"))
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
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP")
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
    discovered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"))

    asset: Mapped["Asset"] = relationship(back_populates="vulnerabilities")


class ProcessedQueueMessage(Base):
    """Track queue messages that have already been processed."""

    __tablename__ = "processed_queue_messages"
    __table_args__ = (
        Index("ix_processed_queue_messages_processed_at", "processed_at"),
    )

    message_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    processed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP")
    )


class ProcessedEventKey(Base):
    """Stable ID of each event already saved, so a repeated delivery is dropped."""

    __tablename__ = "processed_event_keys"
    __table_args__ = (
        Index("ix_processed_event_keys_processed_at", "processed_at"),
    )

    event_key: Mapped[bytes] = mapped_column(LargeBinary(32), primary_key=True)
    processed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), nullable=False
    )


class SoarWorkflow(Base):
    """Workflow definition plus its execution mode and safety defaults."""

    __tablename__ = "soar_workflows"
    __table_args__ = (
        CheckConstraint(
            "mode IN ('native', 'shuffle_webhook', 'shuffle_api')",
            name="ck_soar_workflows_mode",
        ),
        Index("ix_soar_workflows_enabled", "enabled"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    description: Mapped[Optional[str]] = mapped_column(Text)
    definition: Mapped[dict] = mapped_column(JSON)
    enabled: Mapped[bool] = mapped_column(
        Boolean, default=True, server_default="true"
    )
    mode: Mapped[str] = mapped_column(
        String(16), default="native", server_default="native", nullable=False
    )
    schema_version: Mapped[str] = mapped_column(
        String(16), default="1.0", server_default="1.0", nullable=False
    )
    definition_version: Mapped[int] = mapped_column(
        Integer, default=1, server_default="1", nullable=False
    )
    definition_hash: Mapped[Optional[str]] = mapped_column(String(64))
    trigger_type: Mapped[str] = mapped_column(
        String(32), default="manual", server_default="manual", nullable=False
    )
    settings: Mapped[dict] = mapped_column(JSON, default=dict)
    dry_run_default: Mapped[bool] = mapped_column(
        Boolean, default=True, server_default="true", nullable=False
    )
    max_duration_seconds: Mapped[int] = mapped_column(
        Integer, default=3600, server_default="3600", nullable=False
    )
    shuffle_workflow_id: Mapped[Optional[str]] = mapped_column(String(128))
    created_by_sub: Mapped[Optional[str]] = mapped_column(String(255))
    created_by_username: Mapped[Optional[str]] = mapped_column(String(256))
    updated_by_sub: Mapped[Optional[str]] = mapped_column(String(255))
    updated_by_username: Mapped[Optional[str]] = mapped_column(String(256))
    archived_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"))
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), onupdate=text("CURRENT_TIMESTAMP")
    )


class SoarExecution(Base):
    """One queued/running/completed workflow execution."""

    __tablename__ = "soar_executions"
    __table_args__ = (
        CheckConstraint(
            "status IN ("
            "'queued', 'pending', 'accepted', 'running', 'waiting_approval', 'completed', "
            "'failed', 'denied', 'rejected', 'dry_run', 'expired', 'cancelled'"
            ")",
            name="ck_soar_executions_status",
        ),
        Index("ix_soar_executions_workflow_started", "workflow_id", "started_at"),
        Index("ix_soar_executions_status", "status"),
        Index("ix_soar_executions_synthetic_started", "synthetic", "started_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workflow_id: Mapped[Optional[int]] = mapped_column(Integer, ForeignKey("soar_workflows.id"), nullable=True)
    workflow_version_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("soar_workflow_versions.id", ondelete="SET NULL")
    )
    request_id: Mapped[Optional[str]] = mapped_column(
        String(64), unique=True, index=True
    )
    correlation_id: Mapped[Optional[str]] = mapped_column(String(64), index=True)
    trigger_type: Mapped[str] = mapped_column(
        String(32), default="manual", server_default="manual", nullable=False
    )
    trigger_ref: Mapped[Optional[str]] = mapped_column(String(128))
    trigger_payload: Mapped[Optional[dict]] = mapped_column(JSON)
    actor_sub: Mapped[Optional[str]] = mapped_column(String(255))
    actor_username: Mapped[Optional[str]] = mapped_column(String(256))
    reason: Mapped[Optional[str]] = mapped_column(Text)
    dry_run: Mapped[bool] = mapped_column(
        Boolean, default=True, server_default="true", nullable=False
    )
    synthetic: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false", nullable=False
    )
    mode: Mapped[Optional[str]] = mapped_column(String(16))
    input: Mapped[Optional[dict]] = mapped_column(JSON)
    output: Mapped[Optional[dict]] = mapped_column(JSON)
    error: Mapped[Optional[str]] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(32), default="pending")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"))
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), onupdate=text("CURRENT_TIMESTAMP")
    )
    result: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    __table_args__ = (Index("ix_audit_logs_action", "action"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    action: Mapped[str] = mapped_column(String(128))
    user: Mapped[str] = mapped_column(String(64))
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"))
    details: Mapped[Optional[str]] = mapped_column(Text)
    entity_type: Mapped[Optional[str]] = mapped_column(String(32), index=True)
    entity_id: Mapped[Optional[str]] = mapped_column(String(64), index=True)
    actor_sub: Mapped[Optional[str]] = mapped_column(String(255))
    actor_username: Mapped[Optional[str]] = mapped_column(String(256))
    payload: Mapped[Optional[dict]] = mapped_column(JSON)
    request_id: Mapped[Optional[str]] = mapped_column(String(128))
    ip_address: Mapped[Optional[str]] = mapped_column(String(64))


class ReportRecord(Base):
    __tablename__ = "report_records"
    __table_args__ = (
        Index("ix_report_records_owner_created", "owner_sub", "created_at"),
        Index("ix_report_records_retention", "retention_until"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    owner_sub: Mapped[str] = mapped_column(String(255), index=True)
    owner_username: Mapped[Optional[str]] = mapped_column(String(256))
    report_type: Mapped[str] = mapped_column(String(64))
    format: Mapped[str] = mapped_column(String(8))
    title: Mapped[str] = mapped_column(String(160))
    filters: Mapped[dict] = mapped_column(JSON, default=dict)
    file_name: Mapped[str] = mapped_column(String(255))
    file_path: Mapped[str] = mapped_column(String(1024))
    size_bytes: Mapped[int] = mapped_column(Integer)
    row_count: Mapped[int] = mapped_column(Integer)
    truncated: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(32), default="ready")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"))
    retention_until: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class ReportSchedule(Base):
    __tablename__ = "report_schedules"
    __table_args__ = (
        Index("ix_report_schedules_owner", "owner_sub"),
        Index("ix_report_schedules_next_run", "next_run"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    owner_sub: Mapped[str] = mapped_column(String(255), index=True)
    owner_username: Mapped[Optional[str]] = mapped_column(String(256))
    report_type: Mapped[str] = mapped_column(String(64))
    format: Mapped[str] = mapped_column(String(8))
    title: Mapped[str] = mapped_column(String(160))
    filters: Mapped[dict] = mapped_column(JSON, default=dict)
    frequency: Mapped[str] = mapped_column(String(16))
    timezone_name: Mapped[str] = mapped_column(String(64), default="UTC")
    run_hour: Mapped[int] = mapped_column(Integer)
    run_minute: Mapped[int] = mapped_column(Integer, default=0)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    next_run: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    claimed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_run_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_status: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    last_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    pause_reason: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), onupdate=text("CURRENT_TIMESTAMP"))


class ThreatIntelLookup(Base):
    __tablename__ = "threat_intel_lookups"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    indicator: Mapped[str] = mapped_column(String(64), index=True)
    source: Mapped[str] = mapped_column(String(32))
    confidence: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    looked_up_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP")
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    evidence: Mapped[dict] = mapped_column(JSON)
    actor_sub: Mapped[str] = mapped_column(String(255))
    actor_username: Mapped[str] = mapped_column(String(256))


class ThreatIntelIndicator(Base):
    __tablename__ = "threat_intel_indicators"
    __table_args__ = (
        UniqueConstraint(
            "indicator_type",
            "indicator_value",
            "source",
            name="uq_threat_intel_indicator_source",
        ),
        Index(
            "ix_threat_intel_indicator_lookup",
            "indicator_type",
            "indicator_value",
            "expires_at",
        ),
        Index("ix_threat_intel_indicator_expiry", "expires_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    indicator_type: Mapped[str] = mapped_column(String(16))
    indicator_value: Mapped[str] = mapped_column(String(2048))
    source: Mapped[str] = mapped_column(String(128))
    confidence: Mapped[int] = mapped_column(Integer)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    tags: Mapped[list] = mapped_column(JSON, default=list)
    context: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), onupdate=text("CURRENT_TIMESTAMP")
    )


class ThreatIntelFeedState(Base):
    __tablename__ = "threat_intel_feed_states"

    feed_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    last_attempt_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_success_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    indicator_count: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    last_error: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)


class RegressionFilterPreset(Base):
    __tablename__ = "regression_filter_presets"
    __table_args__ = (
        UniqueConstraint(
            "owner_sub",
            "name_key",
            name="uq_regression_filter_preset_owner_name",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    owner_sub: Mapped[str] = mapped_column(String(255), nullable=False)
    name: Mapped[str] = mapped_column(String(50), nullable=False)
    name_key: Mapped[str] = mapped_column(String(150), nullable=False)
    filters: Mapped[dict] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=text("CURRENT_TIMESTAMP"),
        nullable=False,
    )


class SharedRegressionFilterPreset(Base):
    __tablename__ = "shared_regression_filter_presets"
    __table_args__ = (
        UniqueConstraint(
            "team",
            "name_key",
            name="uq_shared_regression_filter_preset_team_name",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    team: Mapped[str] = mapped_column(String(255), nullable=False)
    name: Mapped[str] = mapped_column(String(50), nullable=False)
    name_key: Mapped[str] = mapped_column(String(150), nullable=False)
    filters: Mapped[dict] = mapped_column(JSON, nullable=False)
    created_by_sub: Mapped[str] = mapped_column(String(255), nullable=False)
    updated_by_sub: Mapped[Optional[str]] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=text("CURRENT_TIMESTAMP"),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=text("CURRENT_TIMESTAMP"),
        onupdate=text("CURRENT_TIMESTAMP"),
        nullable=False,
    )

