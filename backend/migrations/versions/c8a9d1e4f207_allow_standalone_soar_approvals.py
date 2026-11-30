"""Allow approvals for standalone response actions.

Revision ID: c8a9d1e4f207
Revises: b7c4e9a12f30
Create Date: 2026-10-30
"""
from typing import Sequence, Union

from alembic import op


revision: str = "c8a9d1e4f207"
down_revision: Union[str, Sequence[str], None] = "b7c4e9a12f30"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    if op.get_bind().dialect.name == "sqlite":
        return
    op.alter_column("soar_approvals", "execution_id", nullable=True)


def downgrade() -> None:
    if op.get_bind().dialect.name == "sqlite":
        return
    op.alter_column("soar_approvals", "execution_id", nullable=False)
