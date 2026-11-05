"""Persist rule state and append-only change history.

Revision ID: bf2e3c4d5a61
Revises: 16b3f09a72cd
Create Date: 2026-11-06
"""
from datetime import datetime, timezone
import json
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "bf2e3c4d5a61"
down_revision: Union[str, Sequence[str], None] = "16b3f09a72cd"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _as_datetime(value) -> datetime:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    else:
        parsed = datetime.now(timezone.utc)
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed


def _state_values(rule_id, environment, record):
    return {
        "rule_id": int(record.get("rule_id", rule_id)),
        "environment": environment,
        "enabled": bool(record.get("enabled", True)),
        "tuning": record.get("tuning") if isinstance(record.get("tuning"), dict) else {},
        "reason": str(record.get("reason") or "Migrated persisted rule state"),
        "updated_by_sub": str(record.get("updated_by_sub") or "system:migration"),
        "updated_by_username": str(
            record.get("updated_by_username") or "Rule state migration"
        ),
        "updated_at": _as_datetime(record.get("updated_at")),
    }


def upgrade() -> None:
    op.add_column(
        "alerts", sa.Column("mitre_technique", sa.String(length=16), nullable=True)
    )
    op.add_column("alerts", sa.Column("matched_fields", sa.JSON(), nullable=True))
    op.add_column("alerts", sa.Column("matched_events", sa.JSON(), nullable=True))
    op.add_column("alerts", sa.Column("confidence", sa.String(length=16), nullable=True))
    op.create_table(
        "detection_rule_states",
        sa.Column("rule_id", sa.Integer(), nullable=False),
        sa.Column("environment", sa.String(length=64), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("tuning", sa.JSON(), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("updated_by_sub", sa.String(length=255), nullable=False),
        sa.Column("updated_by_username", sa.String(length=256), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("rule_id > 0", name="ck_detection_rule_state_rule_id"),
        sa.CheckConstraint(
            "length(environment) > 0",
            name="ck_detection_rule_state_environment",
        ),
        sa.PrimaryKeyConstraint("rule_id", "environment"),
    )
    op.create_index(
        "ix_detection_rule_states_environment",
        "detection_rule_states",
        ["environment"],
    )
    op.create_table(
        "detection_rule_state_history",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("rule_id", sa.Integer(), nullable=False),
        sa.Column("environment", sa.String(length=64), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("tuning", sa.JSON(), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("changed_by_sub", sa.String(length=255), nullable=False),
        sa.Column("changed_by_username", sa.String(length=256), nullable=False),
        sa.Column("changed_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "rule_id > 0", name="ck_detection_rule_state_history_rule_id"
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_detection_rule_state_history_rule_environment",
        "detection_rule_state_history",
        ["rule_id", "environment", "changed_at"],
    )

    connection = op.get_bind()
    rule_states = sa.Table(
        "detection_rule_states", sa.MetaData(), autoload_with=connection
    )
    rule_state_history = sa.Table(
        "detection_rule_state_history", sa.MetaData(), autoload_with=connection
    )
    application_state = sa.table(
        "application_state",
        sa.column("state_key", sa.String()),
        sa.column("payload", sa.JSON()),
    )
    row = connection.execute(
        sa.select(application_state.c.payload).where(
            application_state.c.state_key == "dashboard"
        )
    ).first()
    if row is None:
        return

    payload = row[0]
    if isinstance(payload, str):
        payload = json.loads(payload)
    if not isinstance(payload, dict):
        raise ValueError("application_state dashboard payload must be a JSON object")

    current_states = payload.pop("detection_rule_states", {})
    legacy_history = payload.pop("detection_rule_state_history", [])
    for environment, records in current_states.items():
        if not isinstance(records, dict):
            raise ValueError("legacy detection rule state must be an object")
        target_environments = (
            ("dev", "test", "prod") if environment == "default" else (environment,)
        )
        for rule_id, record in records.items():
            if not isinstance(record, dict):
                raise ValueError("legacy detection rule state record must be an object")
            for target_environment in target_environments:
                values = _state_values(rule_id, target_environment, record)
                connection.execute(sa.insert(rule_states).values(**values))
                if environment == "default":
                    history_values = {
                        "rule_id": values["rule_id"],
                        "environment": target_environment,
                        "enabled": values["enabled"],
                        "tuning": values["tuning"],
                        "reason": values["reason"],
                        "changed_by_sub": values["updated_by_sub"],
                        "changed_by_username": values["updated_by_username"],
                        "changed_at": values["updated_at"],
                    }
                    connection.execute(
                        sa.insert(rule_state_history).values(**history_values)
                    )

    if not isinstance(legacy_history, list):
        raise ValueError("legacy detection rule history must be a list")
    for record in legacy_history:
        if not isinstance(record, dict):
            raise ValueError("legacy detection rule history record must be an object")
        environment = str(record.get("environment") or "default")
        target_environments = (
            ("dev", "test", "prod") if environment == "default" else (environment,)
        )
        for target_environment in target_environments:
            values = _state_values(
                record.get("rule_id"),
                target_environment,
                record,
            )
            history_values = {
                "rule_id": values["rule_id"],
                "environment": values["environment"],
                "enabled": values["enabled"],
                "tuning": values["tuning"],
                "reason": values["reason"],
                "changed_by_sub": values["updated_by_sub"],
                "changed_by_username": values["updated_by_username"],
                "changed_at": values["updated_at"],
            }
            connection.execute(
                sa.insert(rule_state_history).values(**history_values)
            )

    connection.execute(
        application_state.update()
        .where(application_state.c.state_key == "dashboard")
        .values(payload=payload)
    )


def downgrade() -> None:
    connection = op.get_bind()
    state_rows = connection.execute(
        sa.text(
            "SELECT rule_id, environment, enabled, tuning, reason, "
            "updated_by_sub, updated_by_username, updated_at "
            "FROM detection_rule_states"
        )
    ).mappings().all()
    history_rows = connection.execute(
        sa.text(
            "SELECT rule_id, environment, enabled, tuning, reason, "
            "changed_by_sub, changed_by_username, changed_at "
            "FROM detection_rule_state_history ORDER BY id"
        )
    ).mappings().all()
    application_state = sa.table(
        "application_state",
        sa.column("state_key", sa.String()),
        sa.column("payload", sa.JSON()),
    )
    row = connection.execute(
        sa.select(application_state.c.payload).where(
            application_state.c.state_key == "dashboard"
        )
    ).first()
    if (state_rows or history_rows) and row is None:
        raise RuntimeError(
            "Cannot downgrade rule lifecycle tables without a dashboard state row"
        )
    if row is not None:
        payload = row[0]
        if isinstance(payload, str):
            payload = json.loads(payload)
        states = payload.setdefault("detection_rule_states", {})
        for record in state_rows:
            states.setdefault(record["environment"], {})[str(record["rule_id"])] = {
                "rule_id": record["rule_id"],
                "environment": record["environment"],
                "enabled": record["enabled"],
                "tuning": record["tuning"],
                "reason": record["reason"],
                "updated_by_sub": record["updated_by_sub"],
                "updated_by_username": record["updated_by_username"],
                "updated_at": _as_datetime(record["updated_at"]).isoformat(),
            }
        payload["detection_rule_state_history"] = [
            {
                "rule_id": record["rule_id"],
                "environment": record["environment"],
                "enabled": record["enabled"],
                "tuning": record["tuning"],
                "reason": record["reason"],
                "updated_by_sub": record["changed_by_sub"],
                "updated_by_username": record["changed_by_username"],
                "updated_at": _as_datetime(record["changed_at"]).isoformat(),
            }
            for record in history_rows
        ]
        connection.execute(
            application_state.update()
            .where(application_state.c.state_key == "dashboard")
            .values(payload=payload)
        )

    op.drop_index(
        "ix_detection_rule_state_history_rule_environment",
        table_name="detection_rule_state_history",
    )
    op.drop_table("detection_rule_state_history")
    op.drop_index(
        "ix_detection_rule_states_environment",
        table_name="detection_rule_states",
    )
    op.drop_table("detection_rule_states")
    op.drop_column("alerts", "confidence")
    op.drop_column("alerts", "matched_events")
    op.drop_column("alerts", "matched_fields")
    op.drop_column("alerts", "mitre_technique")
