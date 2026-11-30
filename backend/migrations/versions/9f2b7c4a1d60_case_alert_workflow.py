"""Add case alert links, evidence references, and identity audit history.

Revision ID: 9f2b7c4a1d60
Revises: d42f9a61b307, e43b7a10d629
Create Date: 2026-10-30
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "9f2b7c4a1d60"
down_revision: Union[str, Sequence[str], None] = (
    "d42f9a61b307",
    "e43b7a10d629",
)
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("alerts", sa.Column("case_id", sa.Integer(), nullable=True))
    op.create_index("ix_alerts_case_id", "alerts", ["case_id"])
    with op.batch_alter_table("alerts") as batch_op:
        batch_op.create_foreign_key(
            "fk_alerts_case_id_cases",
            "cases",
            ["case_id"],
            ["id"],
        )

    op.create_table(
        "case_evidence",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("case_id", sa.Integer(), nullable=False),
        sa.Column("title", sa.String(length=128), nullable=False),
        sa.Column("uri", sa.String(length=2048), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("created_by_sub", sa.String(length=255), nullable=False),
        sa.Column("created_by_username", sa.String(length=256), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"]),
    )
    op.create_index("ix_case_evidence_case_id", "case_evidence", ["case_id"])

    op.add_column(
        "audit_logs", sa.Column("entity_type", sa.String(length=32), nullable=True)
    )
    op.add_column(
        "audit_logs", sa.Column("entity_id", sa.String(length=64), nullable=True)
    )
    op.add_column(
        "audit_logs", sa.Column("actor_sub", sa.String(length=255), nullable=True)
    )
    op.add_column(
        "audit_logs", sa.Column("actor_username", sa.String(length=256), nullable=True)
    )
    op.add_column("audit_logs", sa.Column("payload", sa.JSON(), nullable=True))
    op.create_index(
        "ix_audit_logs_entity_type", "audit_logs", ["entity_type"]
    )
    op.create_index(
        "ix_audit_logs_entity_id", "audit_logs", ["entity_id"]
    )


def downgrade() -> None:
    op.drop_index("ix_audit_logs_entity_id", table_name="audit_logs")
    op.drop_index("ix_audit_logs_entity_type", table_name="audit_logs")
    op.drop_column("audit_logs", "payload")
    op.drop_column("audit_logs", "actor_username")
    op.drop_column("audit_logs", "actor_sub")
    op.drop_column("audit_logs", "entity_id")
    op.drop_column("audit_logs", "entity_type")
    op.drop_index("ix_case_evidence_case_id", table_name="case_evidence")
    op.drop_table("case_evidence")
    with op.batch_alter_table("alerts") as batch_op:
        batch_op.drop_constraint("fk_alerts_case_id_cases", type_="foreignkey")
        batch_op.drop_index("ix_alerts_case_id")
        batch_op.drop_column("case_id")

