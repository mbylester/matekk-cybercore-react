"""Add validation evidence to detection follow-up tasks.

Revision ID: f9b3c2a81d74
Revises: c6e4a1b9d23f
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "f9b3c2a81d74"
down_revision: Union[str, Sequence[str], None] = "c6e4a1b9d23f"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "case_task_detection_followups",
        sa.Column("case_task_id", sa.Integer(), nullable=False),
        sa.Column("technique_ids", sa.JSON(), nullable=False),
        sa.Column("validation_run_id", sa.Integer(), nullable=True),
        sa.Column("review_note", sa.Text(), nullable=True),
        sa.Column("reviewed_by_sub", sa.String(length=255), nullable=True),
        sa.Column("reviewed_by_username", sa.String(length=256), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["case_task_id"], ["case_tasks.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["validation_run_id"],
            ["detection_evaluation_runs.id"],
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("case_task_id"),
    )


def downgrade() -> None:
    op.drop_table("case_task_detection_followups")
