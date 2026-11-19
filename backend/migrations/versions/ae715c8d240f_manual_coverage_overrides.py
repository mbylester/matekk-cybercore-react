"""Persist audited MITRE manual coverage overrides.

Revision ID: ae715c8d240f
Revises: f1a6c8d93042
Create Date: 2026-11-05
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op


revision: str = "ae715c8d240f"
down_revision: Union[str, Sequence[str], None] = "f1a6c8d93042"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if inspector.has_table("mitre_coverage_overrides"):
        columns = {
            column["name"]
            for column in inspector.get_columns("mitre_coverage_overrides")
        }
        primary_key = inspector.get_pk_constraint(
            "mitre_coverage_overrides"
        ).get("constrained_columns", [])
        foreign_keys = inspector.get_foreign_keys("mitre_coverage_overrides")
        has_alert_foreign_key = any(
            key.get("constrained_columns") == ["alert_id"]
            and key.get("referred_table") == "alerts"
            for key in foreign_keys
        )
        if (
            not {
                "technique_id",
                "alert_id",
                "rule_id",
                "reason",
                "actor_sub",
                "actor_username",
                "created_at",
                "updated_at",
            }.issubset(columns)
            or primary_key != ["technique_id"]
            or not has_alert_foreign_key
        ):
            raise RuntimeError(
                "existing mitre_coverage_overrides table has an incompatible schema"
            )
        indexes = {
            index["name"]
            for index in inspector.get_indexes("mitre_coverage_overrides")
        }
        if "ix_mitre_coverage_overrides_alert_id" not in indexes:
            op.create_index(
                "ix_mitre_coverage_overrides_alert_id",
                "mitre_coverage_overrides",
                ["alert_id"],
            )
        return

    op.create_table(
        "mitre_coverage_overrides",
        sa.Column("technique_id", sa.String(length=16), nullable=False),
        sa.Column("alert_id", sa.Integer(), nullable=False),
        sa.Column("rule_id", sa.Integer(), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("actor_sub", sa.String(length=255), nullable=False),
        sa.Column("actor_username", sa.String(length=256), nullable=False),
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
        sa.ForeignKeyConstraint(
            ["alert_id"], ["alerts.id"], ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("technique_id"),
    )
    op.create_index(
        "ix_mitre_coverage_overrides_alert_id",
        "mitre_coverage_overrides",
        ["alert_id"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_mitre_coverage_overrides_alert_id",
        table_name="mitre_coverage_overrides",
    )
    op.drop_table("mitre_coverage_overrides")
