"""Persist case mitigation checklists.

Revision ID: 3a7d9c2e5b10
Revises: f1a6c8d93042
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "3a7d9c2e5b10"
down_revision: Union[str, Sequence[str], None] = "f1a6c8d93042"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("cases", sa.Column("recovery_checklist", sa.JSON(), nullable=True))


def downgrade() -> None:
    op.drop_column("cases", "recovery_checklist")
