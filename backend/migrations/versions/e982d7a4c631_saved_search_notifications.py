"""Persist private saved-search alert notifications.

Revision ID: e982d7a4c631
Revises: d0a1f3b2c4e5
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "e982d7a4c631"
down_revision: Union[str, Sequence[str], None] = "d0a1f3b2c4e5"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "saved_search_notifications",
        sa.Column("id", sa.String(length=32), nullable=False),
        sa.Column("owner_sub", sa.String(length=255), nullable=False),
        sa.Column("saved_search_id", sa.String(length=32), nullable=False),
        sa.Column("search_name", sa.String(length=100), nullable=False),
        sa.Column("result_count", sa.Integer(), nullable=False),
        sa.Column("threshold", sa.Integer(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column("read_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_saved_search_notifications_owner_created",
        "saved_search_notifications",
        ["owner_sub", "created_at"],
    )
    op.create_index(
        "ix_saved_search_notifications_owner_read",
        "saved_search_notifications",
        ["owner_sub", "read_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_saved_search_notifications_owner_read",
        table_name="saved_search_notifications",
    )
    op.drop_index(
        "ix_saved_search_notifications_owner_created",
        table_name="saved_search_notifications",
    )
    op.drop_table("saved_search_notifications")
