"""Add analyst feedback and reviewed evaluation runs.

Revision ID: ce5a927d3014
Revises: a62d80f15c7b
Create Date: 2026-11-04
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op


revision: str = "ce5a927d3014"
down_revision: Union[str, Sequence[str], None] = "a62d80f15c7b"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "detection_feedback",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("alert_id", sa.Integer(), nullable=False),
        sa.Column("rule_id", sa.Integer(), nullable=False),
        sa.Column("verdict", sa.String(length=16), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column(
            "review_status",
            sa.String(length=16),
            server_default="pending",
            nullable=False,
        ),
        sa.Column("review_note", sa.Text(), nullable=True),
        sa.Column("actor_sub", sa.String(length=255), nullable=False),
        sa.Column("actor_username", sa.String(length=256), nullable=False),
        sa.Column("reviewed_by_sub", sa.String(length=255), nullable=True),
        sa.Column("reviewed_by_username", sa.String(length=256), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "verdict IN ('true_positive', 'false_positive')",
            name="ck_detection_feedback_verdict",
        ),
        sa.CheckConstraint(
            "review_status IN ('pending', 'reviewed')",
            name="ck_detection_feedback_review_status",
        ),
        sa.ForeignKeyConstraint(
            ["alert_id"], ["alerts.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("alert_id", name="uq_detection_feedback_alert"),
    )
    op.create_index(
        "ix_detection_feedback_rule_status",
        "detection_feedback",
        ["rule_id", "review_status"],
    )
    op.create_table(
        "detection_evaluation_runs",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("run_name", sa.String(length=128), nullable=False),
        sa.Column("dataset_name", sa.String(length=256), nullable=False),
        sa.Column("dataset_kind", sa.String(length=32), nullable=False),
        sa.Column("report", sa.JSON(), nullable=False),
        sa.Column("positive_test_ids", sa.JSON(), nullable=False),
        sa.Column("negative_test_ids", sa.JSON(), nullable=False),
        sa.Column(
            "verified_techniques",
            sa.JSON(),
            server_default="[]",
            nullable=False,
        ),
        sa.Column("verification_reason", sa.Text(), nullable=True),
        sa.Column("submitted_by_sub", sa.String(length=255), nullable=False),
        sa.Column("submitted_by_username", sa.String(length=256), nullable=False),
        sa.Column("verified_by_sub", sa.String(length=255), nullable=True),
        sa.Column("verified_by_username", sa.String(length=256), nullable=True),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_detection_evaluation_created_at",
        "detection_evaluation_runs",
        ["created_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_detection_evaluation_created_at",
        table_name="detection_evaluation_runs",
    )
    op.drop_table("detection_evaluation_runs")
    op.drop_index(
        "ix_detection_feedback_rule_status",
        table_name="detection_feedback",
    )
    op.drop_table("detection_feedback")

