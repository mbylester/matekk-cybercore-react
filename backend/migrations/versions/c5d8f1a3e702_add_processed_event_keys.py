"""Track saved events by stable ID so repeated deliveries are dropped.

Revision ID: c5d8f1a3e702
Revises: fc2d4e6f8a1b
Create Date: 2026-12-23
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "c5d8f1a3e702"
down_revision: Union[str, Sequence[str], None] = "fc2d4e6f8a1b"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "processed_event_keys",
        sa.Column("event_key", sa.LargeBinary(length=32), primary_key=True),
        sa.Column(
            "processed_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
    )
    op.create_index(
        "ix_processed_event_keys_processed_at", "processed_event_keys", ["processed_at"]
    )


def downgrade() -> None:
    op.drop_table("processed_event_keys")
