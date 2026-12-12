"""Index host-list aggregation queries.

Revision ID: 8d4e2a6f1c90
Revises: c2d7e8f4a631
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "8d4e2a6f1c90"
down_revision: Union[str, Sequence[str], None] = "c2d7e8f4a631"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        statements = (
            """
            CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ingested_events_host_stats
            ON ingested_events (lower(hostname), event_time, hostname)
            WHERE synthetic IS FALSE
            """,
            """
            CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_alerts_host_stats
            ON alerts (ts, hostname, level)
            WHERE synthetic IS FALSE
            """,
        )
        with op.get_context().autocommit_block():
            for statement in statements:
                op.execute(statement)
        return

    op.create_index(
        "ix_ingested_events_host_stats",
        "ingested_events",
        [sa.text("lower(hostname)"), "event_time", "hostname"],
        sqlite_where=sa.text("synthetic IS FALSE"),
    )
    op.create_index(
        "ix_alerts_host_stats",
        "alerts",
        ["ts", "hostname", "level"],
        sqlite_where=sa.text("synthetic IS FALSE"),
    )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        with op.get_context().autocommit_block():
            op.execute("DROP INDEX CONCURRENTLY IF EXISTS ix_alerts_host_stats")
            op.execute(
                "DROP INDEX CONCURRENTLY IF EXISTS ix_ingested_events_host_stats"
            )
        return
    op.drop_index("ix_alerts_host_stats", table_name="alerts")
    op.drop_index("ix_ingested_events_host_stats", table_name="ingested_events")
