"""Persist correlation incidents and decaying entity risk.

Revision ID: f4c2b9d1e8a7
Revises: d193ab64e8c0
Create Date: 2026-11-02
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op


revision: str = "f4c2b9d1e8a7"
down_revision: Union[str, Sequence[str], None] = "d193ab64e8c0"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "detection_incidents",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("incident_key", sa.String(length=64), nullable=False),
        sa.Column("hostname", sa.String(length=128), nullable=False),
        sa.Column("title", sa.String(length=256), nullable=False),
        sa.Column("status", sa.String(length=32), server_default="open", nullable=False),
        sa.Column("level", sa.Integer(), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("synthetic", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column("alert_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("event_timeline", sa.JSON(), nullable=False),
        sa.Column("event_fingerprints", sa.JSON(), nullable=False),
        sa.Column("entities", sa.JSON(), nullable=False),
        sa.Column("mitre_techniques", sa.JSON(), nullable=False),
        sa.Column("case_id", sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("incident_key"),
    )
    op.create_index(
        "ix_detection_incidents_host_last_seen",
        "detection_incidents",
        ["hostname", "last_seen"],
    )
    op.create_index(
        "ix_detection_incidents_synthetic_last_seen",
        "detection_incidents",
        ["synthetic", "last_seen"],
    )
    op.create_table(
        "entity_risk_states",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("entity_type", sa.String(length=16), nullable=False),
        sa.Column("entity_value", sa.String(length=256), nullable=False),
        sa.Column("synthetic", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "entity_type",
            "entity_value",
            "synthetic",
            name="uq_entity_risk_identity",
        ),
    )
    op.create_index(
        "ix_entity_risk_updated_at", "entity_risk_states", ["updated_at"]
    )
    with op.batch_alter_table("alerts") as batch_op:
        batch_op.add_column(sa.Column("incident_id", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("risk_scores", sa.JSON(), nullable=True))
        batch_op.create_index("ix_alerts_incident_id", ["incident_id"])
        batch_op.create_foreign_key(
            "fk_alerts_incident_id_detection_incidents",
            "detection_incidents",
            ["incident_id"],
            ["id"],
        )


def downgrade() -> None:
    with op.batch_alter_table("alerts") as batch_op:
        batch_op.drop_constraint(
            "fk_alerts_incident_id_detection_incidents", type_="foreignkey"
        )
        batch_op.drop_index("ix_alerts_incident_id")
        batch_op.drop_column("risk_scores")
        batch_op.drop_column("incident_id")
    op.drop_index("ix_entity_risk_updated_at", table_name="entity_risk_states")
    op.drop_table("entity_risk_states")
    op.drop_index(
        "ix_detection_incidents_synthetic_last_seen", table_name="detection_incidents"
    )
    op.drop_index("ix_detection_incidents_host_last_seen", table_name="detection_incidents")
    op.drop_table("detection_incidents")

