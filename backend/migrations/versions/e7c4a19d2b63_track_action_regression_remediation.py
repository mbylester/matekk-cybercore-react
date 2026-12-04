"""Persist blocked detection-action regression evidence.

Revision ID: e7c4a19d2b63
Revises: 3c7d91a4e205
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "e7c4a19d2b63"
down_revision: Union[str, Sequence[str], None] = "3c7d91a4e205"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("case_detection_feedback_actions") as batch_op:
        batch_op.add_column(
            sa.Column("regression_baseline_run_id", sa.Integer(), nullable=True)
        )
        batch_op.add_column(
            sa.Column("regression_validation_run_id", sa.Integer(), nullable=True)
        )
        batch_op.add_column(sa.Column("regression_details", sa.JSON(), nullable=True))
        batch_op.create_foreign_key(
            "fk_case_detection_action_regression_baseline_run",
            "detection_evaluation_runs",
            ["regression_baseline_run_id"],
            ["id"],
            ondelete="SET NULL",
        )
        batch_op.create_foreign_key(
            "fk_case_detection_action_regression_validation_run",
            "detection_evaluation_runs",
            ["regression_validation_run_id"],
            ["id"],
            ondelete="SET NULL",
        )


def downgrade() -> None:
    with op.batch_alter_table("case_detection_feedback_actions") as batch_op:
        batch_op.drop_constraint(
            "fk_case_detection_action_regression_validation_run",
            type_="foreignkey",
        )
        batch_op.drop_constraint(
            "fk_case_detection_action_regression_baseline_run",
            type_="foreignkey",
        )
        batch_op.drop_column("regression_details")
        batch_op.drop_column("regression_validation_run_id")
        batch_op.drop_column("regression_baseline_run_id")
