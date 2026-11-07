"""Add private object-backed evidence and case access grants.

Revision ID: 16b3f09a72cd
Revises: ce5a927d3014
Create Date: 2026-11-01
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "16b3f09a72cd"
down_revision: Union[str, Sequence[str], None] = "ce5a927d3014"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("cases", sa.Column("owner_sub", sa.String(length=255), nullable=True))
    op.create_index("ix_cases_owner_sub", "cases", ["owner_sub"])
    op.create_table(
        "case_access_grants",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("case_id", sa.Integer(), nullable=False),
        sa.Column("principal_sub", sa.String(length=255), nullable=False),
        sa.Column("granted_by_sub", sa.String(length=255), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "case_id", "principal_sub", name="uq_case_access_principal"
        ),
    )
    op.create_index(
        "ix_case_access_grants_principal_sub",
        "case_access_grants",
        ["principal_sub"],
    )
    op.create_table(
        "evidence_files",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("case_id", sa.Integer(), nullable=False),
        sa.Column("uploader_sub", sa.String(length=255), nullable=False),
        sa.Column("original_filename", sa.String(length=255), nullable=False),
        sa.Column("content_type", sa.String(length=128), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("storage_key", sa.String(length=512), nullable=False),
        sa.Column("bucket", sa.String(length=255), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column("retention_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("retention_days", sa.Integer(), nullable=False),
        sa.Column("deleted", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("purge_after", sa.DateTime(timezone=True), nullable=True),
        sa.Column("legal_hold", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("storage_key"),
    )
    op.create_index(
        "ix_evidence_files_case_created", "evidence_files", ["case_id", "created_at"]
    )
    op.create_index("ix_evidence_files_sha256", "evidence_files", ["sha256"])
    op.create_index(
        "ix_evidence_files_retention",
        "evidence_files",
        ["retention_expires_at", "deleted"],
    )
    op.create_index(
        "ix_evidence_files_purge", "evidence_files", ["purge_after", "legal_hold"]
    )
    op.add_column("audit_logs", sa.Column("request_id", sa.String(length=128)))
    op.add_column("audit_logs", sa.Column("ip_address", sa.String(length=64)))


def downgrade() -> None:
    op.drop_column("audit_logs", "ip_address")
    op.drop_column("audit_logs", "request_id")
    op.drop_index("ix_evidence_files_purge", table_name="evidence_files")
    op.drop_index("ix_evidence_files_retention", table_name="evidence_files")
    op.drop_index("ix_evidence_files_sha256", table_name="evidence_files")
    op.drop_index("ix_evidence_files_case_created", table_name="evidence_files")
    op.drop_table("evidence_files")
    op.drop_index(
        "ix_case_access_grants_principal_sub", table_name="case_access_grants"
    )
    op.drop_table("case_access_grants")
    op.drop_index("ix_cases_owner_sub", table_name="cases")
    op.drop_column("cases", "owner_sub")

