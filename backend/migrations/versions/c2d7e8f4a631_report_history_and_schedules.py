"""Add report history and report schedules.

Revision ID: c2d7e8f4a631
Revises: ab84c7d2e610
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect


revision: str = "c2d7e8f4a631"
down_revision: Union[str, Sequence[str], None] = "ab84c7d2e610"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = inspect(bind)
    tables = set(inspector.get_table_names())
    if "report_records" not in tables:
        op.create_table(
        "report_records",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("owner_sub", sa.String(length=255), nullable=False),
        sa.Column("owner_username", sa.String(length=256), nullable=True),
        sa.Column("report_type", sa.String(length=64), nullable=False),
        sa.Column("format", sa.String(length=8), nullable=False),
        sa.Column("title", sa.String(length=160), nullable=False),
        sa.Column("filters", sa.JSON(), nullable=False),
        sa.Column("file_name", sa.String(length=255), nullable=False),
        sa.Column("file_path", sa.String(length=1024), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column("row_count", sa.Integer(), nullable=False),
        sa.Column("truncated", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="ready"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("CURRENT_TIMESTAMP")),
        sa.Column("retention_until", sa.DateTime(timezone=True), nullable=False),
        )
    record_indexes = {index["name"] for index in inspector.get_indexes("report_records")} if "report_records" in tables else set()
    if "ix_report_records_owner_created" not in record_indexes:
        op.create_index("ix_report_records_owner_created", "report_records", ["owner_sub", "created_at"])
    if "ix_report_records_retention" not in record_indexes:
        op.create_index("ix_report_records_retention", "report_records", ["retention_until"])

    if "report_schedules" not in tables:
        op.create_table(
        "report_schedules",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("owner_sub", sa.String(length=255), nullable=False),
        sa.Column("owner_username", sa.String(length=256), nullable=True),
        sa.Column("report_type", sa.String(length=64), nullable=False),
        sa.Column("format", sa.String(length=8), nullable=False),
        sa.Column("title", sa.String(length=160), nullable=False),
        sa.Column("filters", sa.JSON(), nullable=False),
        sa.Column("frequency", sa.String(length=16), nullable=False),
        sa.Column("timezone_name", sa.String(length=64), nullable=False, server_default="UTC"),
        sa.Column("run_hour", sa.Integer(), nullable=False),
        sa.Column("run_minute", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("next_run", sa.DateTime(timezone=True), nullable=False),
        sa.Column("claimed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_status", sa.String(length=32), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("pause_reason", sa.String(length=255), nullable=True),
        sa.Column("consecutive_failures", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("CURRENT_TIMESTAMP")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("CURRENT_TIMESTAMP")),
        )
    schedule_indexes = {index["name"] for index in inspector.get_indexes("report_schedules")} if "report_schedules" in tables else set()
    if "ix_report_schedules_owner" not in schedule_indexes:
        op.create_index("ix_report_schedules_owner", "report_schedules", ["owner_sub"])
    if "ix_report_schedules_next_run" not in schedule_indexes:
        op.create_index("ix_report_schedules_next_run", "report_schedules", ["next_run"])


def downgrade() -> None:
    inspector = inspect(op.get_bind())
    tables = set(inspector.get_table_names())
    if "report_schedules" in tables:
        schedule_indexes = {index["name"] for index in inspector.get_indexes("report_schedules")}
        if "ix_report_schedules_next_run" in schedule_indexes:
            op.drop_index("ix_report_schedules_next_run", table_name="report_schedules")
        if "ix_report_schedules_owner" in schedule_indexes:
            op.drop_index("ix_report_schedules_owner", table_name="report_schedules")
        op.drop_table("report_schedules")
    if "report_records" in tables:
        record_indexes = {index["name"] for index in inspector.get_indexes("report_records")}
        if "ix_report_records_retention" in record_indexes:
            op.drop_index("ix_report_records_retention", table_name="report_records")
        if "ix_report_records_owner_created" in record_indexes:
            op.drop_index("ix_report_records_owner_created", table_name="report_records")
        op.drop_table("report_records")
