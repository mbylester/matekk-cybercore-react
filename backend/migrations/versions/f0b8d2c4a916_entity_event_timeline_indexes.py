"""Index entity event lookups for the investigation timeline.

Revision ID: f0b8d2c4a916
Revises: e982d7a4c631
"""
import json
from typing import Any, Sequence, Union

from alembic import op
from sqlalchemy import text


revision: str = "f0b8d2c4a916"
down_revision: Union[str, Sequence[str], None] = "e982d7a4c631"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _replace_nul_characters(value: Any) -> Any:
    if isinstance(value, str):
        return value.replace("\x00", "\uFFFD")
    if isinstance(value, list):
        return [_replace_nul_characters(item) for item in value]
    if isinstance(value, dict):
        return {
            _replace_nul_characters(key): _replace_nul_characters(item)
            for key, item in value.items()
        }
    return value


def upgrade() -> None:
    connection = op.get_bind()
    rows = connection.execute(
        text(
            """
            SELECT id, normalized_event::text
            FROM ingested_events
            WHERE position(chr(92) || 'u0000' IN normalized_event::text) > 0
            """
        )
    ).all()
    for event_id, payload in rows:
        sanitized = _replace_nul_characters(json.loads(payload))
        connection.execute(
            text(
                """
                UPDATE ingested_events
                SET normalized_event = CAST(:payload AS json)
                WHERE id = :event_id
                """
            ),
            {"event_id": event_id, "payload": json.dumps(sanitized)},
        )

    indexes = (
        "ix_ingested_events_hostname_time_id",
        "ix_ingested_events_source_ip_time_id",
        "ix_ingested_events_dest_ip_time_id",
        "ix_ingested_events_user_time_id",
    )
    invalid_indexes = set(
        connection.execute(
            text(
                """
                SELECT index_class.relname
                FROM pg_index
                JOIN pg_class AS index_class ON index_class.oid = indexrelid
                WHERE NOT indisvalid
                  AND index_class.relname IN (
                    'ix_ingested_events_hostname_time_id',
                    'ix_ingested_events_source_ip_time_id',
                    'ix_ingested_events_dest_ip_time_id',
                    'ix_ingested_events_user_time_id'
                  )
                """
            )
        ).scalars()
    )
    with op.get_context().autocommit_block():
        for index_name in indexes:
            if index_name in invalid_indexes:
                op.execute(f"DROP INDEX CONCURRENTLY IF EXISTS {index_name}")

    statements = (
        """
        CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ingested_events_hostname_time_id
        ON ingested_events (lower(hostname), event_time DESC, id DESC)
        """,
        """
        CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ingested_events_source_ip_time_id
        ON ingested_events (
            lower(COALESCE(
                normalized_event ->> 'source_ip',
                normalized_event ->> 'src_ip',
                normalized_event ->> 'SourceIp',
                normalized_event ->> 'SourceAddress',
                normalized_event ->> 'SourceNetworkAddress',
                normalized_event ->> 'ClientIp',
                normalized_event ->> 'ip_address',
                normalized_event ->> 'IpAddress',
                normalized_event -> 'fields' ->> 'source_ip',
                normalized_event -> 'fields' ->> 'src_ip',
                normalized_event -> 'fields' ->> 'SourceIp',
                normalized_event -> 'fields' ->> 'SourceAddress',
                normalized_event -> 'fields' ->> 'SourceNetworkAddress',
                normalized_event -> 'fields' ->> 'ClientIp',
                normalized_event -> 'fields' ->> 'IpAddress'
            )),
            event_time DESC,
            id DESC
        )
        """,
        """
        CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ingested_events_dest_ip_time_id
        ON ingested_events (
            lower(COALESCE(
                normalized_event ->> 'dest_ip',
                normalized_event ->> 'dst_ip',
                normalized_event ->> 'destination_ip',
                normalized_event ->> 'DestinationIp',
                normalized_event ->> 'DestinationAddress',
                normalized_event ->> 'DestinationNetworkAddress',
                normalized_event ->> 'TargetIp',
                normalized_event -> 'fields' ->> 'dest_ip',
                normalized_event -> 'fields' ->> 'dst_ip',
                normalized_event -> 'fields' ->> 'destination_ip',
                normalized_event -> 'fields' ->> 'DestinationIp',
                normalized_event -> 'fields' ->> 'DestinationAddress',
                normalized_event -> 'fields' ->> 'DestinationNetworkAddress',
                normalized_event -> 'fields' ->> 'TargetIp'
            )),
            event_time DESC,
            id DESC
        )
        """,
        """
        CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_ingested_events_user_time_id
        ON ingested_events (
            lower(COALESCE(
                normalized_event ->> 'user',
                normalized_event ->> 'user_name',
                normalized_event ->> 'username',
                normalized_event ->> 'User',
                normalized_event ->> 'UserName',
                normalized_event -> 'fields' ->> 'user',
                normalized_event -> 'fields' ->> 'user_name',
                normalized_event -> 'fields' ->> 'username',
                normalized_event -> 'fields' ->> 'User',
                normalized_event -> 'fields' ->> 'UserName',
                normalized_event -> 'fields' ->> 'TargetUserName',
                normalized_event -> 'fields' ->> 'SubjectUserName',
                normalized_event -> 'fields' ->> 'AccountName',
                normalized_event -> 'fields' ->> 'Account Name',
                normalized_event -> 'fields' ->> 'MemberName'
            )),
            event_time DESC,
            id DESC
        )
        """,
    )
    with op.get_context().autocommit_block():
        for statement in statements:
            op.execute(statement)


def downgrade() -> None:
    statements = (
        "DROP INDEX CONCURRENTLY IF EXISTS ix_ingested_events_user_time_id",
        "DROP INDEX CONCURRENTLY IF EXISTS ix_ingested_events_dest_ip_time_id",
        "DROP INDEX CONCURRENTLY IF EXISTS ix_ingested_events_source_ip_time_id",
        "DROP INDEX CONCURRENTLY IF EXISTS ix_ingested_events_hostname_time_id",
    )
    with op.get_context().autocommit_block():
        for statement in statements:
            op.execute(statement)
