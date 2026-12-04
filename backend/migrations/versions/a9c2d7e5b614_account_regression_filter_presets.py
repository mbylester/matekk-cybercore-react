"""Store regression filter presets per authenticated analyst.

Revision ID: a9c2d7e5b614
Revises: f6d2b8a1c930
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op


revision: str = "a9c2d7e5b614"
down_revision: Union[str, Sequence[str], None] = "f6d2b8a1c930"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "regression_filter_presets",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("owner_sub", sa.String(length=255), nullable=False),
        sa.Column("name", sa.String(length=50), nullable=False),
        sa.Column("name_key", sa.String(length=150), nullable=False),
        sa.Column("filters", sa.JSON(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "owner_sub",
            "name_key",
            name="uq_regression_filter_preset_owner_name",
        ),
    )


def downgrade() -> None:
    op.drop_table("regression_filter_presets")
