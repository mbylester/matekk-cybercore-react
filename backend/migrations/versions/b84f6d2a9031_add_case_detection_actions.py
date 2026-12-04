"""Track analyst dispositions and verified detection improvement actions.

Revision ID: b84f6d2a9031
Revises: d1e5c4a790bf
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "b84f6d2a9031"
down_revision: Union[str, Sequence[str], None] = "d1e5c4a790bf"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "case_detection_feedback_actions",
        sa.Column("feedback_id", sa.Integer(), nullable=False),
        sa.Column("disposition", sa.String(length=32), nullable=False),
        sa.Column(
            "action_status",
            sa.String(length=16),
            server_default="open",
            nullable=False,
        ),
        sa.Column("action_owner_sub", sa.String(length=255), nullable=True),
        sa.Column("action_owner_username", sa.String(length=256), nullable=True),
        sa.Column("action_due_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("validation_run_id", sa.Integer(), nullable=True),
        sa.Column("completion_note", sa.Text(), nullable=True),
        sa.Column("completed_by_sub", sa.String(length=255), nullable=True),
        sa.Column("completed_by_username", sa.String(length=256), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "disposition IN ('create_rule', 'update_rule', 'add_coverage', "
            "'add_regression_tests', 'improve_telemetry', 'no_action', 'duplicate')",
            name="ck_case_detection_feedback_action_disposition",
        ),
        sa.CheckConstraint(
            "action_status IN ('open', 'in_progress', 'blocked', 'completed')",
            name="ck_case_detection_feedback_action_status",
        ),
        sa.ForeignKeyConstraint(
            ["feedback_id"],
            ["case_detection_feedback.id"],
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["validation_run_id"],
            ["detection_evaluation_runs.id"],
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("feedback_id"),
    )
    op.create_index(
        "ix_case_detection_feedback_action_status_due",
        "case_detection_feedback_actions",
        ["action_status", "action_due_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_case_detection_feedback_action_status_due",
        table_name="case_detection_feedback_actions",
    )
    op.drop_table("case_detection_feedback_actions")
