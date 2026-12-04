"""Track before-and-after evaluation runs for detection actions.

Revision ID: 3c7d91a4e205
Revises: b84f6d2a9031
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "3c7d91a4e205"
down_revision: Union[str, Sequence[str], None] = "b84f6d2a9031"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "case_detection_action_baselines",
        sa.Column("feedback_id", sa.Integer(), nullable=False),
        sa.Column("validation_run_id", sa.Integer(), nullable=False),
        sa.Column("selected_by_sub", sa.String(length=255), nullable=False),
        sa.Column("selected_by_username", sa.String(length=256), nullable=False),
        sa.Column(
            "selected_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["feedback_id"],
            ["case_detection_feedback_actions.feedback_id"],
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["validation_run_id"],
            ["detection_evaluation_runs.id"],
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("feedback_id"),
    )


def downgrade() -> None:
    op.drop_table("case_detection_action_baselines")
