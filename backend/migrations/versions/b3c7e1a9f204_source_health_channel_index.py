"""Index channel lookups for telemetry source-health sampling.

Revision ID: b3c7e1a9f204
Revises: 8d4e2a6f1c90
"""
from typing import Sequence, Union

from alembic import op


revision: str = "b3c7e1a9f204"
down_revision: Union[str, Sequence[str], None] = "8d4e2a6f1c90"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.get_context().autocommit_block():
        op.execute(
            """
            CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ingested_events_channel_received_at
            ON ingested_events (
                lower(COALESCE(
                    normalized_event ->> 'channel',
                    normalized_event -> 'fields' ->> 'Channel'
                )),
                received_at DESC,
                id DESC
            )
            WHERE synthetic IS FALSE
            """
        )


def downgrade() -> None:
    with op.get_context().autocommit_block():
        op.execute(
            "DROP INDEX CONCURRENTLY IF EXISTS ix_ingested_events_channel_received_at"
        )
