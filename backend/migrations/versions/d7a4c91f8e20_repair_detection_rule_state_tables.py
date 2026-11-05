"""Recreate detection rule lifecycle tables if they are missing.

Revision ID: d7a4c91f8e20
Revises: bf2e3c4d5a61
Create Date: 2026-11-04
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "d7a4c91f8e20"
down_revision: Union[str, Sequence[str], None] = "bf2e3c4d5a61"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if not inspector.has_table("detection_rule_states"):
        op.create_table(
            "detection_rule_states",
            sa.Column("rule_id", sa.Integer(), nullable=False),
            sa.Column("environment", sa.String(length=64), nullable=False),
            sa.Column("enabled", sa.Boolean(), nullable=False),
            sa.Column("tuning", sa.JSON(), nullable=False),
            sa.Column("reason", sa.Text(), nullable=False),
            sa.Column("updated_by_sub", sa.String(length=255), nullable=False),
            sa.Column("updated_by_username", sa.String(length=256), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.CheckConstraint(
                "rule_id > 0", name="ck_detection_rule_state_rule_id"
            ),
            sa.CheckConstraint(
                "length(environment) > 0",
                name="ck_detection_rule_state_environment",
            ),
            sa.PrimaryKeyConstraint("rule_id", "environment"),
        )
        op.create_index(
            "ix_detection_rule_states_environment",
            "detection_rule_states",
            ["environment"],
        )

    if not inspector.has_table("detection_rule_state_history"):
        op.create_table(
            "detection_rule_state_history",
            sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
            sa.Column("rule_id", sa.Integer(), nullable=False),
            sa.Column("environment", sa.String(length=64), nullable=False),
            sa.Column("enabled", sa.Boolean(), nullable=False),
            sa.Column("tuning", sa.JSON(), nullable=False),
            sa.Column("reason", sa.Text(), nullable=False),
            sa.Column("changed_by_sub", sa.String(length=255), nullable=False),
            sa.Column("changed_by_username", sa.String(length=256), nullable=False),
            sa.Column("changed_at", sa.DateTime(timezone=True), nullable=False),
            sa.CheckConstraint(
                "rule_id > 0", name="ck_detection_rule_state_history_rule_id"
            ),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index(
            "ix_detection_rule_state_history_rule_environment",
            "detection_rule_state_history",
            ["rule_id", "environment", "changed_at"],
        )


def downgrade() -> None:
    pass
