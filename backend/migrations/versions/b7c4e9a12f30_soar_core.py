"""SOAR core schema: workflows, durable queue, approvals, actions, audit.

Revision ID: b7c4e9a12f30
Revises: 4c8a2f6d1b73
Create Date: 2026-10-30

Design notes
------------
* The two prototype tables (``soar_workflows`` / ``soar_executions``) are
  extended in place; all new tables are additive.
* ``soar_outbox`` is the durable queue.  Work is inserted in the same
  transaction as the business row, so a committed alert can never lose its
  workflow execution.
* ``soar_audit_events`` is append-only.  A trigger rejects UPDATE/DELETE/
  TRUNCATE in addition to the hash chain maintained by the application.
* No secret is stored in plaintext.  ``soar_connectors.secret_ciphertext``
  holds Fernet ciphertext written by the application.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "b7c4e9a12f30"
down_revision: Union[str, Sequence[str], None] = "4c8a2f6d1b73"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    if op.get_bind().dialect.name == "sqlite":
        return

    # ------------------------------------------------------------------
    # Existing prototype tables
    #
    # The prototype models were never shipped with a migration.  Create the
    # base tables only when missing, then add the production columns with
    # IF NOT EXISTS so this migration is safe for a database that already has
    # the prototype tables and for a fresh database.
    # ------------------------------------------------------------------
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS soar_workflows (
            id SERIAL PRIMARY KEY,
            name VARCHAR(128) NOT NULL UNIQUE,
            description TEXT,
            definition JSON NOT NULL,
            enabled BOOLEAN NOT NULL DEFAULT TRUE,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )
        """
    )
    op.execute(
        """
        ALTER TABLE soar_workflows
            ADD COLUMN IF NOT EXISTS mode VARCHAR(16) NOT NULL DEFAULT 'native',
            ADD COLUMN IF NOT EXISTS schema_version VARCHAR(16) NOT NULL DEFAULT '1.0',
            ADD COLUMN IF NOT EXISTS definition_version INTEGER NOT NULL DEFAULT 1,
            ADD COLUMN IF NOT EXISTS definition_hash VARCHAR(64),
            ADD COLUMN IF NOT EXISTS trigger_type VARCHAR(32) NOT NULL DEFAULT 'manual',
            ADD COLUMN IF NOT EXISTS settings JSON NOT NULL DEFAULT '{}'::json,
            ADD COLUMN IF NOT EXISTS dry_run_default BOOLEAN NOT NULL DEFAULT TRUE,
            ADD COLUMN IF NOT EXISTS max_duration_seconds INTEGER NOT NULL DEFAULT 3600,
            ADD COLUMN IF NOT EXISTS shuffle_workflow_id VARCHAR(128),
            ADD COLUMN IF NOT EXISTS created_by_sub VARCHAR(255),
            ADD COLUMN IF NOT EXISTS created_by_username VARCHAR(256),
            ADD COLUMN IF NOT EXISTS updated_by_sub VARCHAR(255),
            ADD COLUMN IF NOT EXISTS updated_by_username VARCHAR(256),
            ADD COLUMN IF NOT EXISTS archived_at TIMESTAMPTZ
        """
    )
    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM pg_constraint WHERE conname = 'ck_soar_workflows_mode'
            ) THEN
                ALTER TABLE soar_workflows
                    ADD CONSTRAINT ck_soar_workflows_mode
                    CHECK (mode IN ('native', 'shuffle_webhook', 'shuffle_api'));
            END IF;
        END
        $$;
        """
    )
    op.execute("CREATE INDEX IF NOT EXISTS ix_soar_workflows_enabled ON soar_workflows (enabled)")

    op.create_table(
        "soar_workflow_versions",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("workflow_id", sa.Integer(), nullable=False),
        sa.Column("definition_version", sa.Integer(), nullable=False),
        sa.Column("mode", sa.String(length=16), nullable=False),
        sa.Column("schema_version", sa.String(length=16), nullable=False),
        sa.Column("definition", sa.JSON(), nullable=False),
        sa.Column("definition_hash", sa.String(length=64), nullable=False),
        sa.Column("dry_run_default", sa.Boolean(), nullable=False),
        sa.Column("created_by_sub", sa.String(length=255), nullable=True),
        sa.Column("created_by_username", sa.String(length=256), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.ForeignKeyConstraint(
            ["workflow_id"], ["soar_workflows.id"],
            name="fk_soar_workflow_versions_workflow_id",
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint(
            "workflow_id", "definition_version",
            name="uq_soar_workflow_versions_workflow_version",
        ),
    )
    op.create_index(
        "ix_soar_workflow_versions_workflow_id",
        "soar_workflow_versions",
        ["workflow_id"],
    )

    op.execute(
        """
        CREATE TABLE IF NOT EXISTS soar_executions (
            id SERIAL PRIMARY KEY,
            workflow_id INTEGER REFERENCES soar_workflows(id),
            status VARCHAR(32) NOT NULL DEFAULT 'pending',
            started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            finished_at TIMESTAMPTZ,
            result JSON
        )
        """
    )
    op.execute(
        """
        ALTER TABLE soar_executions
            ADD COLUMN IF NOT EXISTS workflow_version_id INTEGER,
            ADD COLUMN IF NOT EXISTS request_id VARCHAR(64),
            ADD COLUMN IF NOT EXISTS correlation_id VARCHAR(64),
            ADD COLUMN IF NOT EXISTS trigger_type VARCHAR(32) NOT NULL DEFAULT 'manual',
            ADD COLUMN IF NOT EXISTS trigger_ref VARCHAR(128),
            ADD COLUMN IF NOT EXISTS trigger_payload JSON,
            ADD COLUMN IF NOT EXISTS actor_sub VARCHAR(255),
            ADD COLUMN IF NOT EXISTS actor_username VARCHAR(256),
            ADD COLUMN IF NOT EXISTS reason TEXT,
            ADD COLUMN IF NOT EXISTS dry_run BOOLEAN NOT NULL DEFAULT TRUE,
            ADD COLUMN IF NOT EXISTS synthetic BOOLEAN NOT NULL DEFAULT FALSE,
            ADD COLUMN IF NOT EXISTS mode VARCHAR(16),
            ADD COLUMN IF NOT EXISTS input JSON,
            ADD COLUMN IF NOT EXISTS output JSON,
            ADD COLUMN IF NOT EXISTS error TEXT,
            ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
        """
    )
    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM pg_constraint
                WHERE conname = 'fk_soar_executions_workflow_version_id'
            ) THEN
                ALTER TABLE soar_executions
                    ADD CONSTRAINT fk_soar_executions_workflow_version_id
                    FOREIGN KEY (workflow_version_id)
                    REFERENCES soar_workflow_versions(id)
                    ON DELETE SET NULL;
            END IF;
        END
        $$;
        """
    )
    op.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS ix_soar_executions_request_id "
        "ON soar_executions (request_id)"
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_soar_executions_correlation_id "
        "ON soar_executions (correlation_id)"
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_soar_executions_workflow_started "
        "ON soar_executions (workflow_id, started_at)"
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_soar_executions_status "
        "ON soar_executions (status)"
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_soar_executions_synthetic_started "
        "ON soar_executions (synthetic, started_at)"
    )
    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM pg_constraint WHERE conname = 'ck_soar_executions_status'
            ) THEN
                ALTER TABLE soar_executions
                    ADD CONSTRAINT ck_soar_executions_status
                    CHECK (status IN (
                        'queued', 'pending', 'running', 'waiting_approval',
                        'completed', 'failed', 'denied', 'rejected', 'dry_run',
                        'expired', 'cancelled'
                    ));
            END IF;
        END
        $$;
        """
    )

    # ------------------------------------------------------------------
    # Execution detail
    # ------------------------------------------------------------------
    op.create_table(
        "soar_step_runs",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("execution_id", sa.Integer(), nullable=False),
        sa.Column("step_id", sa.String(length=64), nullable=False),
        sa.Column("step_type", sa.String(length=32), nullable=False),
        sa.Column("attempt", sa.Integer(), nullable=False, server_default=sa.text("1")),
        sa.Column("status", sa.String(length=24), nullable=False, server_default=sa.text("'pending'")),
        sa.Column("input", sa.JSON(), nullable=True),
        sa.Column("output", sa.JSON(), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("next_step_id", sa.String(length=64), nullable=True),
        sa.Column("branch", sa.String(length=64), nullable=True),
        sa.Column("dry_run", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("idempotency_key", sa.String(length=128), nullable=True),
        sa.Column("external_ref", sa.String(length=128), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.ForeignKeyConstraint(
            ["execution_id"], ["soar_executions.id"],
            name="fk_soar_step_runs_execution_id",
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint("idempotency_key", name="uq_soar_step_runs_idempotency_key"),
        sa.UniqueConstraint(
            "execution_id", "step_id", "attempt",
            name="uq_soar_step_runs_execution_step_attempt",
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'running', 'waiting_approval', 'completed', "
            "'failed', 'skipped', 'denied', 'rejected', 'dry_run', 'expired')",
            name="ck_soar_step_runs_status",
        ),
        sa.CheckConstraint("attempt >= 1", name="ck_soar_step_runs_attempt_positive"),
    )
    op.create_index(
        "ix_soar_step_runs_execution_created",
        "soar_step_runs",
        ["execution_id", "created_at"],
    )
    op.create_index("ix_soar_step_runs_status", "soar_step_runs", ["status"])

    op.create_table(
        "soar_execution_events",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("execution_id", sa.Integer(), nullable=False),
        sa.Column("step_run_id", sa.BigInteger(), nullable=True),
        sa.Column("event_type", sa.String(length=40), nullable=False),
        sa.Column("data", sa.JSON(), nullable=True),
        sa.Column("actor_sub", sa.String(length=255), nullable=True),
        sa.Column("actor_username", sa.String(length=256), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.ForeignKeyConstraint(
            ["execution_id"], ["soar_executions.id"],
            name="fk_soar_execution_events_execution_id",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["step_run_id"], ["soar_step_runs.id"],
            name="fk_soar_execution_events_step_run_id",
            ondelete="SET NULL",
        ),
    )
    op.create_index(
        "ix_soar_execution_events_execution_created",
        "soar_execution_events",
        ["execution_id", "created_at"],
    )

    op.create_table(
        "soar_approvals",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("execution_id", sa.Integer(), nullable=False),
        sa.Column("step_run_id", sa.BigInteger(), nullable=True),
        sa.Column("request_id", sa.String(length=64), nullable=False),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("target", sa.String(length=128), nullable=False),
        sa.Column("target_type", sa.String(length=16), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("payload_hash", sa.String(length=64), nullable=False),
        sa.Column("required_role", sa.String(length=16), nullable=False, server_default=sa.text("'approver'")),
        sa.Column("approval_level", sa.SmallInteger(), nullable=False, server_default=sa.text("1")),
        sa.Column("status", sa.String(length=16), nullable=False, server_default=sa.text("'pending'")),
        sa.Column("requested_by_sub", sa.String(length=255), nullable=False),
        sa.Column("requested_by_username", sa.String(length=256), nullable=False),
        sa.Column("requested_at", sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.Column("decided_by_sub", sa.String(length=255), nullable=True),
        sa.Column("decided_by_username", sa.String(length=256), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decision_comment", sa.Text(), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.ForeignKeyConstraint(
            ["execution_id"], ["soar_executions.id"],
            name="fk_soar_approvals_execution_id",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["step_run_id"], ["soar_step_runs.id"],
            name="fk_soar_approvals_step_run_id",
            ondelete="SET NULL",
        ),
        sa.UniqueConstraint("request_id", name="uq_soar_approvals_request_id"),
        sa.UniqueConstraint(
            "execution_id", "step_run_id", "approval_level",
            name="uq_soar_approvals_execution_step_level",
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'approved', 'denied', 'expired', 'cancelled')",
            name="ck_soar_approvals_status",
        ),
        sa.CheckConstraint("approval_level IN (1, 2)", name="ck_soar_approvals_level"),
        sa.CheckConstraint("char_length(reason) >= 10", name="ck_soar_approvals_reason_length"),
        sa.CheckConstraint(
            "decided_by_sub IS NULL OR decided_by_sub <> requested_by_sub",
            name="ck_soar_approvals_distinct_approver",
        ),
    )
    op.create_index(
        "ix_soar_approvals_status_expires",
        "soar_approvals",
        ["status", "expires_at"],
    )
    op.create_index("ix_soar_approvals_execution_id", "soar_approvals", ["execution_id"])

    op.create_table(
        "soar_response_actions",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("execution_id", sa.Integer(), nullable=True),
        sa.Column("step_run_id", sa.BigInteger(), nullable=True),
        sa.Column("request_id", sa.String(length=64), nullable=False),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("target", sa.String(length=128), nullable=False),
        sa.Column("target_type", sa.String(length=16), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False, server_default=sa.text("'requested'")),
        sa.Column("dry_run", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("provider", sa.String(length=32), nullable=True),
        sa.Column("provider_ref", sa.String(length=128), nullable=True),
        sa.Column("payload_hash", sa.String(length=64), nullable=False),
        sa.Column("result", sa.JSON(), nullable=True),
        sa.Column("requested_by_sub", sa.String(length=255), nullable=False),
        sa.Column("requested_by_username", sa.String(length=256), nullable=False),
        sa.Column("approved_by_sub", sa.String(length=255), nullable=True),
        sa.Column("approved_by_username", sa.String(length=256), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("verification", sa.JSON(), nullable=True),
        sa.Column("rollback_of_id", sa.BigInteger(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.ForeignKeyConstraint(
            ["execution_id"], ["soar_executions.id"],
            name="fk_soar_response_actions_execution_id",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["step_run_id"], ["soar_step_runs.id"],
            name="fk_soar_response_actions_step_run_id",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["rollback_of_id"], ["soar_response_actions.id"],
            name="fk_soar_response_actions_rollback_of_id",
            ondelete="SET NULL",
        ),
        sa.UniqueConstraint("request_id", name="uq_soar_response_actions_request_id"),
        sa.CheckConstraint(
            "action IN ('block_ip', 'isolate_host', 'unblock_ip', 'release_host')",
            name="ck_soar_response_actions_action",
        ),
        sa.CheckConstraint(
            "status IN ('requested', 'accepted', 'running', 'completed', 'failed', "
            "'denied', 'rejected', 'dry_run', 'expired')",
            name="ck_soar_response_actions_status",
        ),
        sa.CheckConstraint(
            "char_length(reason) >= 10",
            name="ck_soar_response_actions_reason_length",
        ),
        sa.CheckConstraint(
            "dry_run = false OR status = 'dry_run'",
            name="ck_soar_response_actions_dry_run_status",
        ),
    )
    op.create_index(
        "ix_soar_response_actions_target_status",
        "soar_response_actions",
        ["target", "status"],
    )
    op.create_index(
        "ix_soar_response_actions_status_expires",
        "soar_response_actions",
        ["status", "expires_at"],
    )
    op.create_index(
        "ix_soar_response_actions_execution_id",
        "soar_response_actions",
        ["execution_id"],
    )

    # ------------------------------------------------------------------
    # Audit, connectors, queue, schedules, safety controls
    # ------------------------------------------------------------------
    op.create_table(
        "soar_audit_events",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("event_id", sa.String(length=36), nullable=False),
        sa.Column("prev_hash", sa.String(length=64), nullable=True),
        sa.Column("entry_hash", sa.String(length=64), nullable=False),
        sa.Column("actor_type", sa.String(length=16), nullable=False, server_default=sa.text("'user'")),
        sa.Column("actor_sub", sa.String(length=255), nullable=True),
        sa.Column("actor_username", sa.String(length=256), nullable=True),
        sa.Column("action", sa.String(length=64), nullable=False),
        sa.Column("entity_type", sa.String(length=32), nullable=True),
        sa.Column("entity_id", sa.String(length=64), nullable=True),
        sa.Column("request_id", sa.String(length=64), nullable=True),
        sa.Column("payload_hash", sa.String(length=64), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=True),
        sa.Column("source_ip", sa.String(length=45), nullable=True),
        sa.Column("user_agent", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.UniqueConstraint("event_id", name="uq_soar_audit_events_event_id"),
        sa.UniqueConstraint("entry_hash", name="uq_soar_audit_events_entry_hash"),
    )
    op.create_index(
        "ix_soar_audit_events_entity",
        "soar_audit_events",
        ["entity_type", "entity_id"],
    )
    op.create_index(
        "ix_soar_audit_events_request_id",
        "soar_audit_events",
        ["request_id"],
    )
    op.create_index(
        "ix_soar_audit_events_created_at",
        "soar_audit_events",
        ["created_at"],
    )

    op.create_table(
        "soar_connectors",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("name", sa.String(length=64), nullable=False),
        sa.Column("connector_type", sa.String(length=32), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("config", sa.JSON(), nullable=False),
        sa.Column("secret_ciphertext", sa.Text(), nullable=True),
        sa.Column("secret_key_version", sa.String(length=32), nullable=True),
        sa.Column("last_test_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_test_status", sa.String(length=16), nullable=True),
        sa.Column("last_test_error", sa.Text(), nullable=True),
        sa.Column("created_by_sub", sa.String(length=255), nullable=True),
        sa.Column("created_by_username", sa.String(length=256), nullable=True),
        sa.Column("updated_by_sub", sa.String(length=255), nullable=True),
        sa.Column("updated_by_username", sa.String(length=256), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.UniqueConstraint("name", name="uq_soar_connectors_name"),
    )
    op.create_index("ix_soar_connectors_type", "soar_connectors", ["connector_type"])

    op.create_table(
        "soar_outbox",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("topic", sa.String(length=64), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("aggregate_type", sa.String(length=32), nullable=True),
        sa.Column("aggregate_id", sa.String(length=64), nullable=True),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False, server_default=sa.text("'pending'")),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("max_attempts", sa.Integer(), nullable=False, server_default=sa.text("8")),
        sa.Column("available_at", sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.Column("locked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("locked_by", sa.String(length=64), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("idempotency_key", name="uq_soar_outbox_idempotency_key"),
        sa.CheckConstraint(
            "status IN ('pending', 'processing', 'completed', 'dead')",
            name="ck_soar_outbox_status",
        ),
    )
    op.create_index(
        "ix_soar_outbox_status_available",
        "soar_outbox",
        ["status", "available_at"],
    )
    op.create_index(
        "ix_soar_outbox_topic_status",
        "soar_outbox",
        ["topic", "status"],
    )

    op.create_table(
        "soar_schedules",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("workflow_id", sa.Integer(), nullable=False),
        sa.Column("cron", sa.String(length=64), nullable=False),
        sa.Column("timezone", sa.String(length=64), nullable=False, server_default=sa.text("'UTC'")),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.ForeignKeyConstraint(
            ["workflow_id"], ["soar_workflows.id"],
            name="fk_soar_schedules_workflow_id",
            ondelete="CASCADE",
        ),
    )
    op.create_index(
        "ix_soar_schedules_enabled_next",
        "soar_schedules",
        ["enabled", "next_run_at"],
    )

    op.create_table(
        "soar_protected_assets",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("value", sa.String(length=255), nullable=False),
        sa.Column("label", sa.String(length=128), nullable=False),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("source", sa.String(length=16), nullable=False, server_default=sa.text("'manual'")),
        sa.Column("active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("created_by_sub", sa.String(length=255), nullable=True),
        sa.Column("created_by_username", sa.String(length=256), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.UniqueConstraint("kind", "value", name="uq_soar_protected_assets_kind_value"),
        sa.CheckConstraint(
            "kind IN ('ip', 'cidr', 'hostname', 'agent_id')",
            name="ck_soar_protected_assets_kind",
        ),
    )
    op.create_index("ix_soar_protected_assets_active", "soar_protected_assets", ["active"])

    op.create_table(
        "soar_settings",
        sa.Column("id", sa.SmallInteger(), primary_key=True),
        sa.Column("automation_paused", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("pause_reason", sa.Text(), nullable=True),
        sa.Column("paused_by_sub", sa.String(length=255), nullable=True),
        sa.Column("paused_by_username", sa.String(length=256), nullable=True),
        sa.Column("paused_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("global_dry_run", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.CheckConstraint("id = 1", name="ck_soar_settings_singleton"),
    )

    op.create_table(
        "soar_rate_limit_policies",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("name", sa.String(length=64), nullable=False),
        sa.Column("action_pattern", sa.String(length=64), nullable=False),
        sa.Column("scope", sa.String(length=16), nullable=False, server_default=sa.text("'actor'")),
        sa.Column("max_events", sa.Integer(), nullable=False),
        sa.Column("window_seconds", sa.Integer(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.UniqueConstraint("name", name="uq_soar_rate_limit_policies_name"),
        sa.CheckConstraint("max_events > 0", name="ck_soar_rate_limits_max_events"),
        sa.CheckConstraint("window_seconds > 0", name="ck_soar_rate_limits_window"),
        sa.CheckConstraint(
            "scope IN ('global', 'actor', 'target')",
            name="ck_soar_rate_limits_scope",
        ),
    )

    op.create_table(
        "soar_rate_limit_counters",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("policy_id", sa.BigInteger(), nullable=False),
        sa.Column("scope_key", sa.String(length=255), nullable=False),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.ForeignKeyConstraint(
            ["policy_id"], ["soar_rate_limit_policies.id"],
            name="fk_soar_rate_limit_counters_policy_id",
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint(
            "policy_id", "scope_key", "window_start",
            name="uq_soar_rate_limit_counters_policy_key_window",
        ),
    )
    op.create_index(
        "ix_soar_rate_limit_counters_window",
        "soar_rate_limit_counters",
        ["window_start"],
    )

    op.create_table(
        "soar_webhook_deliveries",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column("delivery_id", sa.String(length=128), nullable=False),
        sa.Column("request_id", sa.String(length=64), nullable=True),
        sa.Column("payload_hash", sa.String(length=64), nullable=False),
        sa.Column("signature_valid", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("status", sa.String(length=16), nullable=False, server_default=sa.text("'received'")),
        sa.Column("execution_id", sa.Integer(), nullable=True),
        sa.Column("headers", sa.JSON(), nullable=True),
        sa.Column("received_at", sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False),
        sa.Column("processed_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["execution_id"], ["soar_executions.id"],
            name="fk_soar_webhook_deliveries_execution_id",
            ondelete="SET NULL",
        ),
        sa.UniqueConstraint(
            "source", "delivery_id",
            name="uq_soar_webhook_deliveries_source_delivery",
        ),
    )
    op.create_index(
        "ix_soar_webhook_deliveries_received_at",
        "soar_webhook_deliveries",
        ["received_at"],
    )

    # ------------------------------------------------------------------
    # Safe defaults and example protected assets (documentation ranges only)
    # ------------------------------------------------------------------
    op.execute(
        "INSERT INTO soar_settings (id, automation_paused, global_dry_run) "
        "VALUES (1, false, true) ON CONFLICT (id) DO NOTHING"
    )
    op.execute(
        "INSERT INTO soar_protected_assets (kind, value, label, reason, source, active) VALUES "
        "('ip', '192.0.2.1', 'Example gateway (replace)', 'Network gateway; blocking it can cut off the SOC', 'seed', true), "
        "('ip', '192.0.2.53', 'Example DNS resolver (replace)', 'DNS resolver; blocking it breaks name resolution', 'seed', true), "
        "('ip', '192.0.2.10', 'Example domain controller (replace)', 'Domain controller; isolation breaks authentication', 'seed', true), "
        "('ip', '203.0.113.50', 'Example analyst workstation (replace)', 'Analyst workstation; never block the responder', 'seed', true) "
        "ON CONFLICT (kind, value) DO NOTHING"
    )
    op.execute(
        "INSERT INTO soar_rate_limit_policies "
        "(name, action_pattern, scope, max_events, window_seconds, enabled) VALUES "
        "('destructive_block', 'block_ip', 'target', 10, 3600, true), "
        "('destructive_isolate', 'isolate_host', 'target', 5, 3600, true), "
        "('external_lookup', 'external_lookup', 'actor', 100, 3600, true), "
        "('connector_dispatch', 'connector', 'actor', 300, 3600, true) "
        "ON CONFLICT (name) DO NOTHING"
    )

    # ------------------------------------------------------------------
    # Audit immutability
    # ------------------------------------------------------------------
    op.execute(
        """
        CREATE OR REPLACE FUNCTION soar_audit_events_reject_mutation()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            RAISE EXCEPTION 'soar_audit_events is append-only (attempted %)', TG_OP;
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_soar_audit_events_immutable
        BEFORE UPDATE OR DELETE OR TRUNCATE ON soar_audit_events
        FOR EACH STATEMENT EXECUTE FUNCTION soar_audit_events_reject_mutation();
        """
    )


def downgrade() -> None:
    if op.get_bind().dialect.name == "sqlite":
        return

    op.execute("DROP TRIGGER IF EXISTS trg_soar_audit_events_immutable ON soar_audit_events")
    op.execute("DROP FUNCTION IF EXISTS soar_audit_events_reject_mutation()")

    op.drop_index("ix_soar_webhook_deliveries_received_at", table_name="soar_webhook_deliveries")
    op.drop_table("soar_webhook_deliveries")

    op.drop_index("ix_soar_rate_limit_counters_window", table_name="soar_rate_limit_counters")
    op.drop_table("soar_rate_limit_counters")
    op.drop_table("soar_rate_limit_policies")
    op.drop_table("soar_settings")
    op.drop_index("ix_soar_protected_assets_active", table_name="soar_protected_assets")
    op.drop_table("soar_protected_assets")
    op.drop_index("ix_soar_schedules_enabled_next", table_name="soar_schedules")
    op.drop_table("soar_schedules")
    op.drop_index("ix_soar_outbox_topic_status", table_name="soar_outbox")
    op.drop_index("ix_soar_outbox_status_available", table_name="soar_outbox")
    op.drop_table("soar_outbox")
    op.drop_index("ix_soar_connectors_type", table_name="soar_connectors")
    op.drop_table("soar_connectors")
    op.drop_index("ix_soar_audit_events_created_at", table_name="soar_audit_events")
    op.drop_index("ix_soar_audit_events_request_id", table_name="soar_audit_events")
    op.drop_index("ix_soar_audit_events_entity", table_name="soar_audit_events")
    op.drop_table("soar_audit_events")

    op.drop_index("ix_soar_response_actions_execution_id", table_name="soar_response_actions")
    op.drop_index("ix_soar_response_actions_status_expires", table_name="soar_response_actions")
    op.drop_index("ix_soar_response_actions_target_status", table_name="soar_response_actions")
    op.drop_table("soar_response_actions")
    op.drop_index("ix_soar_approvals_execution_id", table_name="soar_approvals")
    op.drop_index("ix_soar_approvals_status_expires", table_name="soar_approvals")
    op.drop_table("soar_approvals")
    op.drop_index(
        "ix_soar_execution_events_execution_created",
        table_name="soar_execution_events",
    )
    op.drop_table("soar_execution_events")
    op.drop_index("ix_soar_step_runs_status", table_name="soar_step_runs")
    op.drop_index("ix_soar_step_runs_execution_created", table_name="soar_step_runs")
    op.drop_table("soar_step_runs")

    op.drop_constraint("ck_soar_executions_status", "soar_executions", type_="check")
    op.drop_index("ix_soar_executions_synthetic_started", table_name="soar_executions")
    op.drop_index("ix_soar_executions_status", table_name="soar_executions")
    op.drop_index("ix_soar_executions_workflow_started", table_name="soar_executions")
    op.drop_index("ix_soar_executions_correlation_id", table_name="soar_executions")
    op.drop_index("ix_soar_executions_request_id", table_name="soar_executions")
    op.drop_constraint(
        "fk_soar_executions_workflow_version_id",
        "soar_executions",
        type_="foreignkey",
    )
    op.drop_column("soar_executions", "updated_at")
    op.drop_column("soar_executions", "error")
    op.drop_column("soar_executions", "output")
    op.drop_column("soar_executions", "input")
    op.drop_column("soar_executions", "mode")
    op.drop_column("soar_executions", "synthetic")
    op.drop_column("soar_executions", "dry_run")
    op.drop_column("soar_executions", "reason")
    op.drop_column("soar_executions", "actor_username")
    op.drop_column("soar_executions", "actor_sub")
    op.drop_column("soar_executions", "trigger_payload")
    op.drop_column("soar_executions", "trigger_ref")
    op.drop_column("soar_executions", "trigger_type")
    op.drop_column("soar_executions", "correlation_id")
    op.drop_column("soar_executions", "request_id")
    op.drop_column("soar_executions", "workflow_version_id")

    op.drop_index("ix_soar_workflow_versions_workflow_id", table_name="soar_workflow_versions")
    op.drop_table("soar_workflow_versions")

    op.drop_index("ix_soar_workflows_enabled", table_name="soar_workflows")
    op.drop_constraint("ck_soar_workflows_mode", "soar_workflows", type_="check")
    op.drop_column("soar_workflows", "archived_at")
    op.drop_column("soar_workflows", "updated_by_username")
    op.drop_column("soar_workflows", "updated_by_sub")
    op.drop_column("soar_workflows", "created_by_username")
    op.drop_column("soar_workflows", "created_by_sub")
    op.drop_column("soar_workflows", "shuffle_workflow_id")
    op.drop_column("soar_workflows", "max_duration_seconds")
    op.drop_column("soar_workflows", "dry_run_default")
    op.drop_column("soar_workflows", "settings")
    op.drop_column("soar_workflows", "trigger_type")
    op.drop_column("soar_workflows", "definition_hash")
    op.drop_column("soar_workflows", "definition_version")
    op.drop_column("soar_workflows", "schema_version")
    op.drop_column("soar_workflows", "mode")

