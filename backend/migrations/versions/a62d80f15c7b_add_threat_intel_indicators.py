"""Add local threat-intelligence indicators and enrichment fields.

Revision ID: a62d80f15c7b
Revises: f4c2b9d1e8a7
Create Date: 2026-11-03
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op


revision: str = "a62d80f15c7b"
down_revision: Union[str, Sequence[str], None] = "f4c2b9d1e8a7"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "threat_intel_indicators",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("indicator_type", sa.String(length=16), nullable=False),
        sa.Column("indicator_value", sa.String(length=2048), nullable=False),
        sa.Column("source", sa.String(length=128), nullable=False),
        sa.Column("confidence", sa.Integer(), nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("tags", sa.JSON(), nullable=False),
        sa.Column("context", sa.JSON(), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "indicator_type",
            "indicator_value",
            "source",
            name="uq_threat_intel_indicator_source",
        ),
    )
    op.create_index(
        "ix_threat_intel_indicator_lookup",
        "threat_intel_indicators",
        ["indicator_type", "indicator_value", "expires_at"],
    )
    op.create_index(
        "ix_threat_intel_indicator_expiry",
        "threat_intel_indicators",
        ["expires_at"],
    )
    op.create_table(
        "threat_intel_feed_states",
        sa.Column("feed_id", sa.String(length=64), nullable=False),
        sa.Column("last_attempt_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_success_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "indicator_count", sa.Integer(), server_default="0", nullable=False
        ),
        sa.Column("last_error", sa.String(length=512), nullable=True),
        sa.PrimaryKeyConstraint("feed_id"),
    )
    with op.batch_alter_table("alerts") as batch_op:
        batch_op.add_column(sa.Column("threat_intel_matches", sa.JSON(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("alerts") as batch_op:
        batch_op.drop_column("threat_intel_matches")
    op.drop_table("threat_intel_feed_states")
    op.drop_index(
        "ix_threat_intel_indicator_expiry", table_name="threat_intel_indicators"
    )
    op.drop_index(
        "ix_threat_intel_indicator_lookup", table_name="threat_intel_indicators"
    )
    op.drop_table("threat_intel_indicators")

