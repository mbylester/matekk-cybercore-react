"""Add alert user context and expiring detection suppressions."""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "e43b7a10d629"
down_revision: Union[str, Sequence[str], None] = "c172a6d9e341"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("alerts", sa.Column("user_name", sa.String(length=256), nullable=True))
    op.create_table(
        "detection_suppressions",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("rule_id", sa.Integer(), nullable=False),
        sa.Column("hostname", sa.String(length=128), nullable=True),
        sa.Column("user_name", sa.String(length=256), nullable=True),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(
        "ix_detection_suppressions_active_rule",
        "detection_suppressions",
        ["rule_id", "expires_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_detection_suppressions_active_rule", table_name="detection_suppressions")
    op.drop_table("detection_suppressions")
    op.drop_column("alerts", "user_name")

