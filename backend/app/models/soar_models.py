"""SQLAlchemy models for the SOAR layer.

The workflow/execution tables already exist as a small prototype.  Columns for
the production engine are added to those classes in ``database_models``; all
new tables live here so the SOAR domain can be reviewed in one place.

Secrets are deliberately absent from this module.  Connector credentials are
stored as Fernet ciphertext (``soar_connectors.secret_ciphertext``) and are
never serialized by the API.
"""
from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from .database_models import Base


ACTION_STATUSES = (
    "requested",
    "accepted",
    "running",
    "completed",
    "failed",
    "denied",
    "rejected",
    "dry_run",
    "expired",
)
STEP_STATUSES = (
    "pending",
    "running",
    "waiting_approval",
    "completed",
    "failed",
    "skipped",
    "denied",
    "rejected",
    "dry_run",
    "expired",
)
APPROVAL_STATUSES = ("pending", "approved", "denied", "expired", "cancelled")
OUTBOX_STATUSES = ("pending", "processing", "completed", "dead")
DESTRUCTIVE_ACTIONS = ("block_ip", "isolate_host")


def _in(column: str, values: tuple[str, ...]) -> str:
    quoted = ", ".join(f"'{value}'" for value in values)
    return f"{column} IN ({quoted})"


SOAR_ID = BigInteger().with_variant(Integer, "sqlite")


class SoarWorkflowVersion(Base):
    """Immutable snapshot of a workflow definition at publish time."""

    __tablename__ = "soar_workflow_versions"
    __table_args__ = (
        UniqueConstraint(
            "workflow_id",
            "definition_version",
            name="uq_soar_workflow_versions_workflow_version",
        ),
        Index("ix_soar_workflow_versions_workflow_id", "workflow_id"),
    )

    id: Mapped[int] = mapped_column(SOAR_ID, primary_key=True)
    workflow_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("soar_workflows.id", ondelete="CASCADE"), nullable=False
    )
    definition_version: Mapped[int] = mapped_column(Integer, nullable=False)
    mode: Mapped[str] = mapped_column(String(16), nullable=False, default="native")
    schema_version: Mapped[str] = mapped_column(
        String(16), nullable=False, default="1.0"
    )
    definition: Mapped[dict] = mapped_column(JSON, nullable=False)
    definition_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    dry_run_default: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True
    )
    created_by_sub: Mapped[Optional[str]] = mapped_column(String(255))
    created_by_username: Mapped[Optional[str]] = mapped_column(String(256))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), nullable=False
    )


class SoarStepRun(Base):
    """One attempt of one workflow step, with redacted input/output."""

    __tablename__ = "soar_step_runs"
    __table_args__ = (
        UniqueConstraint(
            "execution_id",
            "step_id",
            "attempt",
            name="uq_soar_step_runs_execution_step_attempt",
        ),
        CheckConstraint(_in("status", STEP_STATUSES), name="ck_soar_step_runs_status"),
        CheckConstraint("attempt >= 1", name="ck_soar_step_runs_attempt_positive"),
        Index("ix_soar_step_runs_execution_created", "execution_id", "created_at"),
        Index("ix_soar_step_runs_status", "status"),
    )

    id: Mapped[int] = mapped_column(SOAR_ID, primary_key=True)
    execution_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("soar_executions.id", ondelete="CASCADE"), nullable=False
    )
    step_id: Mapped[str] = mapped_column(String(64), nullable=False)
    step_type: Mapped[str] = mapped_column(String(32), nullable=False)
    attempt: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="pending"
    )
    input: Mapped[Optional[dict]] = mapped_column(JSON)
    output: Mapped[Optional[dict]] = mapped_column(JSON)
    error: Mapped[Optional[str]] = mapped_column(Text)
    next_step_id: Mapped[Optional[str]] = mapped_column(String(64))
    branch: Mapped[Optional[str]] = mapped_column(String(64))
    dry_run: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    idempotency_key: Mapped[Optional[str]] = mapped_column(String(128), unique=True)
    external_ref: Mapped[Optional[str]] = mapped_column(String(128))
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), nullable=False
    )


class SoarApproval(Base):
    """Pending human decision for one approval level."""

    __tablename__ = "soar_approvals"
    __table_args__ = (
        UniqueConstraint(
            "execution_id",
            "step_run_id",
            "approval_level",
            name="uq_soar_approvals_execution_step_level",
        ),
        CheckConstraint(
            _in("status", APPROVAL_STATUSES), name="ck_soar_approvals_status"
        ),
        CheckConstraint(
            "approval_level IN (1, 2)", name="ck_soar_approvals_level"
        ),
        CheckConstraint(
            "length(reason) >= 10", name="ck_soar_approvals_reason_length"
        ),
        CheckConstraint(
            "decided_by_sub IS NULL OR decided_by_sub <> requested_by_sub",
            name="ck_soar_approvals_distinct_approver",
        ),
        Index("ix_soar_approvals_status_expires", "status", "expires_at"),
        Index("ix_soar_approvals_execution_id", "execution_id"),
    )

    id: Mapped[int] = mapped_column(SOAR_ID, primary_key=True)
    execution_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("soar_executions.id", ondelete="CASCADE"), nullable=True
    )
    step_run_id: Mapped[Optional[int]] = mapped_column(
        BigInteger, ForeignKey("soar_step_runs.id", ondelete="SET NULL")
    )
    request_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    target: Mapped[str] = mapped_column(String(128), nullable=False)
    target_type: Mapped[str] = mapped_column(String(16), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    payload_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    required_role: Mapped[str] = mapped_column(
        String(16), nullable=False, default="approver"
    )
    approval_level: Mapped[int] = mapped_column(
        SmallInteger, nullable=False, default=1
    )
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="pending"
    )
    requested_by_sub: Mapped[str] = mapped_column(String(255), nullable=False)
    requested_by_username: Mapped[str] = mapped_column(String(256), nullable=False)
    requested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), nullable=False
    )
    decided_by_sub: Mapped[Optional[str]] = mapped_column(String(255))
    decided_by_username: Mapped[Optional[str]] = mapped_column(String(256))
    decided_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    decision_comment: Mapped[Optional[str]] = mapped_column(Text)
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), nullable=False
    )


class SoarResponseAction(Base):
    """Durable lifecycle of a response action, independent of a single run."""

    __tablename__ = "soar_response_actions"
    __table_args__ = (
        CheckConstraint(
            _in("action", ("block_ip", "isolate_host", "unblock_ip", "release_host")),
            name="ck_soar_response_actions_action",
        ),
        CheckConstraint(
            _in("status", ACTION_STATUSES), name="ck_soar_response_actions_status"
        ),
        CheckConstraint(
            "length(reason) >= 10",
            name="ck_soar_response_actions_reason_length",
        ),
        CheckConstraint(
            "dry_run = false OR status = 'dry_run'",
            name="ck_soar_response_actions_dry_run_status",
        ),
        Index("ix_soar_response_actions_target_status", "target", "status"),
        Index("ix_soar_response_actions_status_expires", "status", "expires_at"),
        Index("ix_soar_response_actions_execution_id", "execution_id"),
    )

    id: Mapped[int] = mapped_column(SOAR_ID, primary_key=True)
    execution_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("soar_executions.id", ondelete="SET NULL")
    )
    step_run_id: Mapped[Optional[int]] = mapped_column(
        BigInteger, ForeignKey("soar_step_runs.id", ondelete="SET NULL")
    )
    request_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    target: Mapped[str] = mapped_column(String(128), nullable=False)
    target_type: Mapped[str] = mapped_column(String(16), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="requested"
    )
    dry_run: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    provider: Mapped[Optional[str]] = mapped_column(String(32))
    provider_ref: Mapped[Optional[str]] = mapped_column(String(128))
    payload_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    result: Mapped[Optional[dict]] = mapped_column(JSON)
    requested_by_sub: Mapped[str] = mapped_column(String(255), nullable=False)
    requested_by_username: Mapped[str] = mapped_column(String(256), nullable=False)
    approved_by_sub: Mapped[Optional[str]] = mapped_column(String(255))
    approved_by_username: Mapped[Optional[str]] = mapped_column(String(256))
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    verified_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    verification: Mapped[Optional[dict]] = mapped_column(JSON)
    rollback_of_id: Mapped[Optional[int]] = mapped_column(
        BigInteger, ForeignKey("soar_response_actions.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=text("CURRENT_TIMESTAMP"),
        onupdate=text("CURRENT_TIMESTAMP"),
        nullable=False,
    )


class SoarAuditEvent(Base):
    """Append-only, hash-chained audit record.

    A PostgreSQL trigger rejects UPDATE, DELETE, and TRUNCATE.  The application
    role should additionally be granted INSERT/SELECT only on this table.
    """

    __tablename__ = "soar_audit_events"
    __table_args__ = (
        Index("ix_soar_audit_events_entity", "entity_type", "entity_id"),
        Index("ix_soar_audit_events_request_id", "request_id"),
        Index("ix_soar_audit_events_created_at", "created_at"),
    )

    id: Mapped[int] = mapped_column(SOAR_ID, primary_key=True)
    event_id: Mapped[str] = mapped_column(String(36), unique=True, nullable=False)
    prev_hash: Mapped[Optional[str]] = mapped_column(String(64))
    entry_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    actor_type: Mapped[str] = mapped_column(
        String(16), nullable=False, default="user"
    )
    actor_sub: Mapped[Optional[str]] = mapped_column(String(255))
    actor_username: Mapped[Optional[str]] = mapped_column(String(256))
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    entity_type: Mapped[Optional[str]] = mapped_column(String(32))
    entity_id: Mapped[Optional[str]] = mapped_column(String(64))
    request_id: Mapped[Optional[str]] = mapped_column(String(64))
    payload_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    payload: Mapped[Optional[dict]] = mapped_column(JSON)
    source_ip: Mapped[Optional[str]] = mapped_column(String(45))
    user_agent: Mapped[Optional[str]] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), nullable=False
    )


class SoarConnector(Base):
    """Connector configuration plus write-only encrypted credentials."""

    __tablename__ = "soar_connectors"
    __table_args__ = (Index("ix_soar_connectors_type", "connector_type"),)

    id: Mapped[int] = mapped_column(SOAR_ID, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    connector_type: Mapped[str] = mapped_column(String(32), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    config: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    secret_ciphertext: Mapped[Optional[str]] = mapped_column(Text)
    secret_key_version: Mapped[Optional[str]] = mapped_column(String(32))
    last_test_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    last_test_status: Mapped[Optional[str]] = mapped_column(String(16))
    last_test_error: Mapped[Optional[str]] = mapped_column(Text)
    created_by_sub: Mapped[Optional[str]] = mapped_column(String(255))
    created_by_username: Mapped[Optional[str]] = mapped_column(String(256))
    updated_by_sub: Mapped[Optional[str]] = mapped_column(String(255))
    updated_by_username: Mapped[Optional[str]] = mapped_column(String(256))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=text("CURRENT_TIMESTAMP"),
        onupdate=text("CURRENT_TIMESTAMP"),
        nullable=False,
    )


class SoarOutbox(Base):
    """Transactional outbox: durable work is committed with its business row."""

    __tablename__ = "soar_outbox"
    __table_args__ = (
        CheckConstraint(_in("status", OUTBOX_STATUSES), name="ck_soar_outbox_status"),
        Index("ix_soar_outbox_status_available", "status", "available_at"),
        Index("ix_soar_outbox_topic_status", "topic", "status"),
    )

    id: Mapped[int] = mapped_column(SOAR_ID, primary_key=True)
    topic: Mapped[str] = mapped_column(String(64), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    aggregate_type: Mapped[Optional[str]] = mapped_column(String(32))
    aggregate_id: Mapped[Optional[str]] = mapped_column(String(64))
    payload: Mapped[dict] = mapped_column(JSON, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=8)
    available_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), nullable=False
    )
    locked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    locked_by: Mapped[Optional[str]] = mapped_column(String(64))
    last_error: Mapped[Optional[str]] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), nullable=False
    )
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))


class SoarSchedule(Base):
    __tablename__ = "soar_schedules"
    __table_args__ = (Index("ix_soar_schedules_enabled_next", "enabled", "next_run_at"),)

    id: Mapped[int] = mapped_column(SOAR_ID, primary_key=True)
    workflow_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("soar_workflows.id", ondelete="CASCADE"), nullable=False
    )
    cron: Mapped[str] = mapped_column(String(64), nullable=False)
    timezone: Mapped[str] = mapped_column(String(64), nullable=False, default="UTC")
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    next_run_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    last_run_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=text("CURRENT_TIMESTAMP"),
        onupdate=text("CURRENT_TIMESTAMP"),
        nullable=False,
    )


class SoarProtectedAsset(Base):
    """Gateway, DNS, domain-controller, analyst and other never-touch assets."""

    __tablename__ = "soar_protected_assets"
    __table_args__ = (
        UniqueConstraint("kind", "value", name="uq_soar_protected_assets_kind_value"),
        CheckConstraint(
            _in("kind", ("ip", "cidr", "hostname", "agent_id")),
            name="ck_soar_protected_assets_kind",
        ),
        Index("ix_soar_protected_assets_active", "active"),
    )

    id: Mapped[int] = mapped_column(SOAR_ID, primary_key=True)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    value: Mapped[str] = mapped_column(String(255), nullable=False)
    label: Mapped[str] = mapped_column(String(128), nullable=False)
    reason: Mapped[Optional[str]] = mapped_column(Text)
    source: Mapped[str] = mapped_column(String(16), nullable=False, default="manual")
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_by_sub: Mapped[Optional[str]] = mapped_column(String(255))
    created_by_username: Mapped[Optional[str]] = mapped_column(String(256))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), nullable=False
    )


class SoarSettings(Base):
    """Singleton global safety controls."""

    __tablename__ = "soar_settings"
    __table_args__ = (CheckConstraint("id = 1", name="ck_soar_settings_singleton"),)

    id: Mapped[int] = mapped_column(SmallInteger, primary_key=True, default=1)
    automation_paused: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    pause_reason: Mapped[Optional[str]] = mapped_column(Text)
    paused_by_sub: Mapped[Optional[str]] = mapped_column(String(255))
    paused_by_username: Mapped[Optional[str]] = mapped_column(String(256))
    paused_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    global_dry_run: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=text("CURRENT_TIMESTAMP"),
        onupdate=text("CURRENT_TIMESTAMP"),
        nullable=False,
    )


class SoarRateLimitPolicy(Base):
    __tablename__ = "soar_rate_limit_policies"
    __table_args__ = (
        CheckConstraint("max_events > 0", name="ck_soar_rate_limits_max_events"),
        CheckConstraint("window_seconds > 0", name="ck_soar_rate_limits_window"),
        CheckConstraint(
            _in("scope", ("global", "actor", "target")),
            name="ck_soar_rate_limits_scope",
        ),
    )

    id: Mapped[int] = mapped_column(SOAR_ID, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    action_pattern: Mapped[str] = mapped_column(String(64), nullable=False)
    scope: Mapped[str] = mapped_column(String(16), nullable=False, default="actor")
    max_events: Mapped[int] = mapped_column(Integer, nullable=False)
    window_seconds: Mapped[int] = mapped_column(Integer, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=text("CURRENT_TIMESTAMP"),
        onupdate=text("CURRENT_TIMESTAMP"),
        nullable=False,
    )


class SoarRateLimitCounter(Base):
    __tablename__ = "soar_rate_limit_counters"
    __table_args__ = (
        UniqueConstraint(
            "policy_id",
            "scope_key",
            "window_start",
            name="uq_soar_rate_limit_counters_policy_key_window",
        ),
        Index("ix_soar_rate_limit_counters_window", "window_start"),
    )

    id: Mapped[int] = mapped_column(SOAR_ID, primary_key=True)
    policy_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("soar_rate_limit_policies.id", ondelete="CASCADE"),
        nullable=False,
    )
    scope_key: Mapped[str] = mapped_column(String(255), nullable=False)
    window_start: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class SoarWebhookDelivery(Base):
    """Replay protection and provenance for inbound callbacks/webhooks."""

    __tablename__ = "soar_webhook_deliveries"
    __table_args__ = (
        UniqueConstraint(
            "source", "delivery_id", name="uq_soar_webhook_deliveries_source_delivery"
        ),
        Index("ix_soar_webhook_deliveries_received_at", "received_at"),
    )

    id: Mapped[int] = mapped_column(SOAR_ID, primary_key=True)
    source: Mapped[str] = mapped_column(String(32), nullable=False)
    delivery_id: Mapped[str] = mapped_column(String(128), nullable=False)
    request_id: Mapped[Optional[str]] = mapped_column(String(64))
    payload_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    signature_valid: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="received")
    execution_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("soar_executions.id", ondelete="SET NULL")
    )
    headers: Mapped[Optional[dict]] = mapped_column(JSON)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), nullable=False
    )
    processed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))


class SoarExecutionEvent(Base):
    """Append-only timeline used by the execution inspector."""

    __tablename__ = "soar_execution_events"
    __table_args__ = (
        Index("ix_soar_execution_events_execution_created", "execution_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(SOAR_ID, primary_key=True)
    execution_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("soar_executions.id", ondelete="CASCADE"), nullable=False
    )
    step_run_id: Mapped[Optional[int]] = mapped_column(
        BigInteger, ForeignKey("soar_step_runs.id", ondelete="SET NULL")
    )
    event_type: Mapped[str] = mapped_column(String(40), nullable=False)
    data: Mapped[Optional[dict]] = mapped_column(JSON)
    actor_sub: Mapped[Optional[str]] = mapped_column(String(255))
    actor_username: Mapped[Optional[str]] = mapped_column(String(256))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("CURRENT_TIMESTAMP"), nullable=False
    )


__all__ = [
    "ACTION_STATUSES",
    "APPROVAL_STATUSES",
    "DESTRUCTIVE_ACTIONS",
    "OUTBOX_STATUSES",
    "STEP_STATUSES",
    "SoarApproval",
    "SoarAuditEvent",
    "SoarConnector",
    "SoarExecutionEvent",
    "SoarOutbox",
    "SoarProtectedAsset",
    "SoarRateLimitCounter",
    "SoarRateLimitPolicy",
    "SoarResponseAction",
    "SoarSchedule",
    "SoarSettings",
    "SoarStepRun",
    "SoarWebhookDelivery",
    "SoarWorkflowVersion",
]

