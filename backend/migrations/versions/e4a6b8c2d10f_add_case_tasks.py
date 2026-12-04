"""Add investigation tasks to cases.

Revision ID: e4a6b8c2d10f
Revises: c39a7d6e5f21
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "e4a6b8c2d10f"
down_revision: Union[str, Sequence[str], None] = "c39a7d6e5f21"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "case_tasks",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("case_id", sa.Integer(), nullable=False),
        sa.Column("title", sa.String(length=128), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("assignee", sa.String(length=64), nullable=False),
        sa.Column("assignee_sub", sa.String(length=255), nullable=True),
        sa.Column(
            "status",
            sa.String(length=16),
            server_default="not_started",
            nullable=False,
        ),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by_sub", sa.String(length=255), nullable=False),
        sa.Column("created_by_username", sa.String(length=256), nullable=False),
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
            "status IN ('not_started', 'in_progress', 'done', 'blocked')",
            name="ck_case_tasks_status",
        ),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_case_tasks_case_due", "case_tasks", ["case_id", "due_at"])
    op.create_index("ix_case_tasks_assignee_sub", "case_tasks", ["assignee_sub"])


def downgrade() -> None:
    op.drop_index("ix_case_tasks_assignee_sub", table_name="case_tasks")
    op.drop_index("ix_case_tasks_case_due", table_name="case_tasks")
    op.drop_table("case_tasks")
