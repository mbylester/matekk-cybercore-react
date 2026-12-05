"""Add analyst review queue entries for case closures.

Revision ID: d1e5c4a790bf
Revises: f9b3c2a81d74
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "d1e5c4a790bf"
down_revision: Union[str, Sequence[str], None] = "f9b3c2a81d74"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "case_detection_feedback",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("case_id", sa.Integer(), nullable=False),
        sa.Column("case_title", sa.String(length=128), nullable=False),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("outcome", sa.String(length=32), nullable=False),
        sa.Column("root_cause", sa.Text(), nullable=True),
        sa.Column("impact", sa.Text(), nullable=True),
        sa.Column("resolution", sa.Text(), nullable=False),
        sa.Column("lessons_learned", sa.Text(), nullable=True),
        sa.Column("alert_ids", sa.JSON(), nullable=False),
        sa.Column("rule_ids", sa.JSON(), nullable=False),
        sa.Column("technique_ids", sa.JSON(), nullable=False),
        sa.Column("unmapped_alert_ids", sa.JSON(), nullable=False),
        sa.Column(
            "review_status",
            sa.String(length=16),
            server_default="pending",
            nullable=False,
        ),
        sa.Column("review_note", sa.Text(), nullable=True),
        sa.Column("submitted_by_sub", sa.String(length=255), nullable=False),
        sa.Column("submitted_by_username", sa.String(length=256), nullable=False),
        sa.Column("reviewed_by_sub", sa.String(length=255), nullable=True),
        sa.Column("reviewed_by_username", sa.String(length=256), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "review_status IN ('pending', 'reviewed')",
            name="ck_case_detection_feedback_review_status",
        ),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "case_id",
            "closed_at",
            name="uq_case_detection_feedback_closure",
        ),
    )
    op.create_index(
        "ix_case_detection_feedback_status_created",
        "case_detection_feedback",
        ["review_status", "created_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_case_detection_feedback_status_created",
        table_name="case_detection_feedback",
    )
    op.drop_table("case_detection_feedback")
