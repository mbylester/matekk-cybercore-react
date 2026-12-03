"""Store team-shared regression filter presets.

Revision ID: b2c1f8d7a604
Revises: a9c2d7e5b614
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op


revision: str = "b2c1f8d7a604"
down_revision: Union[str, Sequence[str], None] = "a9c2d7e5b614"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "shared_regression_filter_presets",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("team", sa.String(length=255), nullable=False),
        sa.Column("name", sa.String(length=50), nullable=False),
        sa.Column("name_key", sa.String(length=150), nullable=False),
        sa.Column("filters", sa.JSON(), nullable=False),
        sa.Column("created_by_sub", sa.String(length=255), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "team",
            "name_key",
            name="uq_shared_regression_filter_preset_team_name",
        ),
    )


def downgrade() -> None:
    op.drop_table("shared_regression_filter_presets")
