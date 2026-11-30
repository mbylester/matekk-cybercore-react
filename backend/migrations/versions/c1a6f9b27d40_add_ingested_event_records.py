"""Retain normalized and OCSF event records.

Revision ID: c1a6f9b27d40
Revises: 8a1e4f2c9d70
Create Date: 2026-10-24
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "c1a6f9b27d40"
down_revision: Union[str, Sequence[str], None] = "8a1e4f2c9d70"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "ingested_events",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("agent_id", sa.String(length=64), nullable=False),
        sa.Column("hostname", sa.String(length=128), nullable=False),
        sa.Column("event_time", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source_type", sa.String(length=32), nullable=False),
        sa.Column("normalized_event", sa.JSON(), nullable=False),
        sa.Column("ocsf_event", sa.JSON(), nullable=True),
        sa.Column(
            "received_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["agent_id"], ["agents.agent_id"]),
    )
    op.create_index("ix_ingested_events_agent_id", "ingested_events", ["agent_id"])
    op.create_index("ix_ingested_events_hostname", "ingested_events", ["hostname"])
    op.create_index("ix_ingested_events_event_time", "ingested_events", ["event_time"])
    op.create_index("ix_ingested_events_source_type", "ingested_events", ["source_type"])
    op.create_index("ix_ingested_events_received_at", "ingested_events", ["received_at"])
    bind = op.get_bind()
    if bind.dialect.name != "sqlite":
        op.execute("ALTER TABLE ingested_events ENABLE ROW LEVEL SECURITY")


def downgrade() -> None:
    op.drop_index("ix_ingested_events_received_at", table_name="ingested_events")
    op.drop_index("ix_ingested_events_source_type", table_name="ingested_events")
    op.drop_index("ix_ingested_events_event_time", table_name="ingested_events")
    op.drop_index("ix_ingested_events_hostname", table_name="ingested_events")
    op.drop_index("ix_ingested_events_agent_id", table_name="ingested_events")
    op.drop_table("ingested_events")
