"""Persist all MITRE techniques matched by a detection alert.

Revision ID: 2b8e4c71a9d5
Revises: c39a7d6e5f21
Create Date: 2026-11-23
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op


revision: str = "2b8e4c71a9d5"
down_revision: Union[str, Sequence[str], None] = "c39a7d6e5f21"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "alerts",
        sa.Column("mitre_techniques", sa.JSON(), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("alerts", "mitre_techniques")
