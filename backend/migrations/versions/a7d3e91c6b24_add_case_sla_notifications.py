"""Persist deduplicated case and task SLA notifications.

Revision ID: a7d3e91c6b24
Revises: e4a6b8c2d10f
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "a7d3e91c6b24"
down_revision: Union[str, Sequence[str], None] = "e4a6b8c2d10f"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "case_sla_notifications",
        sa.Column("notification_key", sa.String(length=320), nullable=False),
        sa.Column("case_id", sa.Integer(), nullable=False),
        sa.Column("task_id", sa.Integer(), nullable=True),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("severity", sa.String(length=8), nullable=False),
        sa.Column("title", sa.String(length=256), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("recipient_sub", sa.String(length=255), nullable=True),
        sa.Column("recipient_team", sa.String(length=64), nullable=True),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("notification_key"),
    )
    op.create_index(
        "ix_case_sla_notifications_user",
        "case_sla_notifications",
        ["recipient_sub", "created_at"],
    )
    op.create_index(
        "ix_case_sla_notifications_team",
        "case_sla_notifications",
        ["recipient_team", "created_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_case_sla_notifications_team", table_name="case_sla_notifications")
    op.drop_index("ix_case_sla_notifications_user", table_name="case_sla_notifications")
    op.drop_table("case_sla_notifications")
