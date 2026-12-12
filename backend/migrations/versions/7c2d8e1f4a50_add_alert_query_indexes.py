"""Add alert query indexes.

Revision ID: 7c2d8e1f4a50
Revises: b3c7e1a9f204
Create Date: 2026-12-11
"""

from alembic import op


revision = "7c2d8e1f4a50"
down_revision = "b3c7e1a9f204"
branch_labels = None
depends_on = None


def upgrade() -> None:
    dialect = op.get_bind().dialect.name
    if dialect == "postgresql":
        op.execute("CREATE INDEX IF NOT EXISTS ix_alerts_ts_id ON alerts (ts DESC, id DESC)")
        op.execute("CREATE INDEX IF NOT EXISTS ix_alerts_hostname_ts ON alerts (hostname, ts)")
        op.execute("CREATE INDEX IF NOT EXISTS ix_alerts_rule_ts ON alerts (rule_id, ts)")
        op.execute(
            "CREATE INDEX IF NOT EXISTS ix_alerts_open_status "
            "ON alerts (status, ts) WHERE status IN ('new', 'open')"
        )
        op.execute("CREATE EXTENSION IF NOT EXISTS pg_stat_statements")


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ix_alerts_open_status")
    op.execute("DROP INDEX IF EXISTS ix_alerts_rule_ts")
    op.execute("DROP INDEX IF EXISTS ix_alerts_hostname_ts")
    op.execute("DROP INDEX IF EXISTS ix_alerts_ts_id")
