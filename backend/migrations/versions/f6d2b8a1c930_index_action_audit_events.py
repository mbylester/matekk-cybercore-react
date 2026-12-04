"""Index audit actions for regression remediation reporting.

Revision ID: f6d2b8a1c930
Revises: e7c4a19d2b63
"""
from typing import Sequence, Union

from alembic import op


revision: str = "f6d2b8a1c930"
down_revision: Union[str, Sequence[str], None] = "e7c4a19d2b63"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_index("ix_audit_logs_action", "audit_logs", ["action"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_audit_logs_action", table_name="audit_logs")
