"""Add persisted status to detection alerts.

Revision ID: 8a1e4f2c9d70
Revises: 30e912bf5eb7
Create Date: 2026-10-20
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "8a1e4f2c9d70"
down_revision: Union[str, Sequence[str], None] = "30e912bf5eb7"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "alerts",
        sa.Column("status", sa.String(length=32), server_default="new", nullable=False),
    )


def downgrade() -> None:
    op.drop_column("alerts", "status")
