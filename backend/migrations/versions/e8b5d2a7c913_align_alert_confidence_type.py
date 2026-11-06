"""Align persisted alert confidence with the runtime model.

Revision ID: e8b5d2a7c913
Revises: d7a4c91f8e20
Create Date: 2026-11-04
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "e8b5d2a7c913"
down_revision: Union[str, Sequence[str], None] = "d7a4c91f8e20"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    columns = {
        column["name"]: column
        for column in sa.inspect(bind).get_columns("alerts")
    }
    confidence = columns.get("confidence")
    if confidence is None or isinstance(confidence["type"], sa.String):
        return

    if bind.dialect.name == "postgresql":
        op.alter_column(
            "alerts",
            "confidence",
            existing_type=confidence["type"],
            type_=sa.String(length=16),
            postgresql_using="confidence::text",
        )
        return

    with op.batch_alter_table("alerts") as batch_op:
        batch_op.alter_column(
            "confidence",
            existing_type=confidence["type"],
            type_=sa.String(length=16),
        )


def downgrade() -> None:
    pass
