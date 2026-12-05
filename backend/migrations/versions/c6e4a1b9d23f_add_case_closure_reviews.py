"""Store structured case closure reviews.

Revision ID: c6e4a1b9d23f
Revises: a7d3e91c6b24
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "c6e4a1b9d23f"
down_revision: Union[str, Sequence[str], None] = "a7d3e91c6b24"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "case_closure_reviews",
        sa.Column("case_id", sa.Integer(), nullable=False),
        sa.Column("outcome", sa.String(length=32), nullable=True),
        sa.Column("root_cause", sa.Text(), nullable=True),
        sa.Column("impact", sa.Text(), nullable=True),
        sa.Column("resolution", sa.Text(), nullable=True),
        sa.Column("lessons_learned", sa.Text(), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column("updated_by_sub", sa.String(length=255), nullable=True),
        sa.Column("updated_by_username", sa.String(length=256), nullable=True),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("closed_by_sub", sa.String(length=255), nullable=True),
        sa.Column("closed_by_username", sa.String(length=256), nullable=True),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("case_id"),
    )


def downgrade() -> None:
    op.drop_table("case_closure_reviews")
