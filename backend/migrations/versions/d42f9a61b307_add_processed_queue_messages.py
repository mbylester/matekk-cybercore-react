"""Track completed Redis queue messages for idempotent processing.

Revision ID: d42f9a61b307
Revises: 6d7fa31c4b90
Create Date: 2026-10-28
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "d42f9a61b307"
down_revision: Union[str, Sequence[str], None] = "6d7fa31c4b90"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "processed_queue_messages",
        sa.Column("message_id", sa.String(length=64), primary_key=True),
        sa.Column(
            "processed_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
    )


def downgrade() -> None:
    op.drop_table("processed_queue_messages")
