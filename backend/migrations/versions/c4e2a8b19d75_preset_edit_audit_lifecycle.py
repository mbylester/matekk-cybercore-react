"""Add team preset edit metadata.

Revision ID: c4e2a8b19d75
Revises: b2c1f8d7a604
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op


revision: str = "c4e2a8b19d75"
down_revision: Union[str, Sequence[str], None] = "b2c1f8d7a604"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "shared_regression_filter_presets",
        sa.Column("updated_by_sub", sa.String(length=255), nullable=True),
    )
    op.add_column(
        "shared_regression_filter_presets",
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
    )


def downgrade() -> None:
    op.drop_column("shared_regression_filter_presets", "updated_at")
    op.drop_column("shared_regression_filter_presets", "updated_by_sub")
