"""Persist telemetry source health and alert transitions.

Revision ID: c39a7d6e5f21
Revises: e43b7a10d629, 3a7d9c2e5b10
Create Date: 2026-11-21
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op


revision: str = "c39a7d6e5f21"
down_revision: Union[str, Sequence[str], None] = (
    "e43b7a10d629",
    "3a7d9c2e5b10",
)
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "detection_source_health_states",
        sa.Column("source_id", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("details", sa.JSON(), nullable=False),
        sa.Column("status_since", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_evaluated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("source_id"),
    )
    op.create_table(
        "detection_source_health_events",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("source_id", sa.String(length=64), nullable=False),
        sa.Column("event_type", sa.String(length=16), nullable=False),
        sa.Column("previous_status", sa.String(length=32), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("details", sa.JSON(), nullable=False),
        sa.Column(
            "occurred_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_detection_source_health_events_occurred_at",
        "detection_source_health_events",
        ["occurred_at"],
    )
    op.create_index(
        "ix_detection_source_health_events_source_occurred_at",
        "detection_source_health_events",
        ["source_id", "occurred_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_detection_source_health_events_source_occurred_at",
        table_name="detection_source_health_events",
    )
    op.drop_index(
        "ix_detection_source_health_events_occurred_at",
        table_name="detection_source_health_events",
    )
    op.drop_table("detection_source_health_events")
    op.drop_table("detection_source_health_states")
