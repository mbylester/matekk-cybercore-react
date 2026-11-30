"""Persist threat-intelligence lookups.

Revision ID: 4c8a2f6d1b73
Revises: 9f2b7c4a1d60
Create Date: 2026-10-30
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "4c8a2f6d1b73"
down_revision: Union[str, Sequence[str], None] = "9f2b7c4a1d60"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "threat_intel_lookups",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("indicator", sa.String(length=64), nullable=False),
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column("confidence", sa.Integer(), nullable=False),
        sa.Column(
            "looked_up_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column("actor_sub", sa.String(length=255), nullable=False),
        sa.Column("actor_username", sa.String(length=256), nullable=False),
    )
    op.create_index(
        "ix_threat_intel_lookups_indicator",
        "threat_intel_lookups",
        ["indicator"],
    )
    op.create_index(
        "ix_threat_intel_lookups_expires_at",
        "threat_intel_lookups",
        ["expires_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_threat_intel_lookups_expires_at", table_name="threat_intel_lookups")
    op.drop_index("ix_threat_intel_lookups_indicator", table_name="threat_intel_lookups")
    op.drop_table("threat_intel_lookups")

