"""Mark the transaction that created and last changed each alert.

The live alert stream reads only alerts changed since its last read.

Revision ID: d8b3f6a1c274
Revises: c5d8f1a3e702
Create Date: 2026-12-23
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "d8b3f6a1c274"
down_revision: Union[str, Sequence[str], None] = "c5d8f1a3e702"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

INDEX = "ix_alerts_change_xid"


def upgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        op.add_column("alerts", sa.Column("created_xid", sa.BigInteger(), nullable=True))
        op.add_column("alerts", sa.Column("change_xid", sa.BigInteger(), nullable=True))
        op.create_index(INDEX, "alerts", ["change_xid"])
        return
    for column in ("created_xid", "change_xid"):
        # Set the default separately: adding both at once would rewrite the table.
        op.execute(f"ALTER TABLE alerts ADD COLUMN IF NOT EXISTS {column} bigint")
        op.execute(
            f"ALTER TABLE alerts ALTER COLUMN {column} "
            "SET DEFAULT pg_current_xact_id()::text::bigint"
        )
    with op.get_context().autocommit_block():
        op.execute(f"DROP INDEX CONCURRENTLY IF EXISTS {INDEX}")
        op.execute(f"CREATE INDEX CONCURRENTLY {INDEX} ON alerts (change_xid)")


def downgrade() -> None:
    op.drop_index(INDEX, table_name="alerts")
    op.drop_column("alerts", "change_xid")
    op.drop_column("alerts", "created_xid")
