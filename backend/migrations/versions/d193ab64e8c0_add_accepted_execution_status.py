"""Allow accepted provider executions to remain non-terminal.

Revision ID: d193ab64e8c0
Revises: c8a9d1e4f207
Create Date: 2026-10-30
"""
from typing import Sequence, Union

from alembic import op


revision: str = "d193ab64e8c0"
down_revision: Union[str, Sequence[str], None] = "c8a9d1e4f207"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    if op.get_bind().dialect.name == "sqlite":
        return
    op.drop_constraint("ck_soar_executions_status", "soar_executions", type_="check")
    op.create_check_constraint(
        "ck_soar_executions_status",
        "soar_executions",
        "status IN ('queued', 'pending', 'accepted', 'running', 'waiting_approval', "
        "'completed', 'failed', 'denied', 'rejected', 'dry_run', 'expired', 'cancelled')",
    )


def downgrade() -> None:
    if op.get_bind().dialect.name == "sqlite":
        return
    op.drop_constraint("ck_soar_executions_status", "soar_executions", type_="check")
    op.create_check_constraint(
        "ck_soar_executions_status",
        "soar_executions",
        "status IN ('queued', 'pending', 'running', 'waiting_approval', 'completed', "
        "'failed', 'denied', 'rejected', 'dry_run', 'expired', 'cancelled')",
    )
