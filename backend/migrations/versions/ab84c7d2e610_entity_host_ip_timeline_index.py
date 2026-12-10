"""Index normalized host IP lookups for the investigation timeline.

Revision ID: ab84c7d2e610
Revises: f0b8d2c4a916
"""
from typing import Sequence, Union

from alembic import op


revision: str = "ab84c7d2e610"
down_revision: Union[str, Sequence[str], None] = "f0b8d2c4a916"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.get_context().autocommit_block():
        op.execute(
            """
            CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ingested_events_host_ip_time_id
            ON ingested_events (
                lower(COALESCE(
                    normalized_event ->> 'host_ip',
                    normalized_event ->> 'host_ip_address',
                    normalized_event ->> 'id.orig_h',
                    normalized_event ->> 'id.resp_h',
                    normalized_event -> 'fields' ->> 'host_ip',
                    normalized_event -> 'fields' ->> 'host_ip_address',
                    normalized_event -> 'fields' ->> 'id.orig_h',
                    normalized_event -> 'fields' ->> 'id.resp_h'
                )),
                event_time DESC,
                id DESC
            )
            """
        )


def downgrade() -> None:
    with op.get_context().autocommit_block():
        op.execute(
            "DROP INDEX CONCURRENTLY IF EXISTS ix_ingested_events_host_ip_time_id"
        )
