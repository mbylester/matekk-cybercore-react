"""Allow provider lookups without a confidence score.

Revision ID: 5f1a7c3d9b20
Revises: 68a15385d277
Create Date: 2026-12-03
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "5f1a7c3d9b20"
down_revision: Union[str, Sequence[str], None] = "68a15385d277"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("threat_intel_lookups") as batch_op:
        batch_op.alter_column(
            "confidence",
            existing_type=sa.Integer(),
            nullable=True,
        )


def downgrade() -> None:
    with op.batch_alter_table("threat_intel_lookups") as batch_op:
        batch_op.alter_column(
            "confidence",
            existing_type=sa.Integer(),
            nullable=False,
        )
