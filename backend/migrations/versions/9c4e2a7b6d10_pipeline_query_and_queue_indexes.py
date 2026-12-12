"""Add queue-retention and event-search indexes.

Revision ID: 9c4e2a7b6d10
Revises: 7c2d8e1f4a50
Create Date: 2026-12-11
"""

from alembic import op


revision = "9c4e2a7b6d10"
down_revision = "7c2d8e1f4a50"
branch_labels = None
depends_on = None


def upgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return

    op.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
    with op.get_context().autocommit_block():
        for index_name in (
            "ix_ingested_events_source_type",
            "ix_ingested_events_source_ip_time_id",
            "ix_ingested_events_dest_ip_time_id",
            "ix_ingested_events_host_ip_time_id",
            "ix_ingested_events_user_time_id",
            "ix_ingested_events_channel_received_at",
        ):
            op.execute(f"DROP INDEX CONCURRENTLY IF EXISTS {index_name}")

    op.execute(
        "ALTER TABLE ingested_events "
        "ALTER COLUMN normalized_event TYPE jsonb "
        "USING normalized_event::jsonb"
    )
    op.execute(
        "ALTER TABLE ingested_events "
        "ALTER COLUMN ocsf_event TYPE jsonb "
        "USING ocsf_event::jsonb"
    )
    op.execute(
        """ALTER TABLE ingested_events
        ADD COLUMN source_ip_norm text GENERATED ALWAYS AS (lower(COALESCE(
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
        ))) STORED"""
    )
    op.execute(
        """ALTER TABLE ingested_events
        ADD COLUMN dest_ip_norm text GENERATED ALWAYS AS (lower(COALESCE(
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
        ))) STORED"""
    )
    op.execute(
        """ALTER TABLE ingested_events
        ADD COLUMN host_ip_norm text GENERATED ALWAYS AS (lower(COALESCE(
            normalized_event ->> 'host_ip',
            normalized_event ->> 'host_ip_address',
            normalized_event ->> 'id.orig_h',
            normalized_event ->> 'id.resp_h',
            normalized_event -> 'fields' ->> 'host_ip',
            normalized_event -> 'fields' ->> 'host_ip_address',
            normalized_event -> 'fields' ->> 'id.orig_h',
            normalized_event -> 'fields' ->> 'id.resp_h'
        ))) STORED"""
    )
    op.execute(
        """ALTER TABLE ingested_events
        ADD COLUMN user_norm text GENERATED ALWAYS AS (lower(COALESCE(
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
        ))) STORED"""
    )
    op.execute(
        """ALTER TABLE ingested_events
        ADD COLUMN channel_norm text GENERATED ALWAYS AS (lower(COALESCE(
            normalized_event ->> 'channel',
            normalized_event -> 'fields' ->> 'Channel'
        ))) STORED"""
    )
    op.execute(
        """ALTER TABLE ingested_events
        ADD COLUMN process_guid_norm text GENERATED ALWAYS AS (lower(replace(replace(
            normalized_event -> 'fields' ->> 'ProcessGuid',
            '{', ''
        ), '}', ''))) STORED"""
    )
    op.execute(
        """DO $$
        DECLARE constraint_name text;
        BEGIN
            SELECT conname INTO constraint_name
            FROM pg_constraint
            WHERE conrelid = 'detection_feedback'::regclass
              AND confrelid = 'alerts'::regclass
              AND contype = 'f'
            LIMIT 1;
            IF constraint_name IS NOT NULL THEN
                EXECUTE format(
                    'ALTER TABLE detection_feedback DROP CONSTRAINT %I',
                    constraint_name
                );
            END IF;
        END
        $$"""
    )
    op.execute("ALTER TABLE ingested_events ALTER COLUMN id TYPE bigint")
    op.execute("ALTER TABLE alerts ALTER COLUMN id TYPE bigint")
    op.execute("ALTER TABLE detection_feedback ALTER COLUMN alert_id TYPE bigint")
    op.execute("ALTER SEQUENCE IF EXISTS ingested_events_id_seq AS bigint")
    op.execute("ALTER SEQUENCE IF EXISTS alerts_id_seq AS bigint")
    op.execute(
        """ALTER TABLE detection_feedback
        ADD CONSTRAINT detection_feedback_alert_id_fkey
        FOREIGN KEY (alert_id) REFERENCES alerts (id) ON DELETE CASCADE"""
    )
    with op.get_context().autocommit_block():
        op.execute(
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS "
            "ix_processed_queue_messages_processed_at "
            "ON processed_queue_messages (processed_at)"
        )
        op.execute(
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS "
            "ix_ingested_events_source_type "
            "ON ingested_events (source_type)"
        )
        op.execute(
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS "
            "ix_ingested_events_normalized_trgm "
            "ON ingested_events USING gin ((normalized_event::text) gin_trgm_ops)"
        )
        op.execute(
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS "
            "ix_ingested_events_source_ip_time_id "
            "ON ingested_events (source_ip_norm, event_time DESC, id DESC)"
        )
        op.execute(
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS "
            "ix_ingested_events_dest_ip_time_id "
            "ON ingested_events (dest_ip_norm, event_time DESC, id DESC)"
        )
        op.execute(
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS "
            "ix_ingested_events_host_ip_time_id "
            "ON ingested_events (host_ip_norm, event_time DESC, id DESC)"
        )
        op.execute(
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS "
            "ix_ingested_events_user_time_id "
            "ON ingested_events (user_norm, event_time DESC, id DESC)"
        )
        op.execute(
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS "
            "ix_ingested_events_channel_received_at "
            "ON ingested_events (channel_norm, received_at DESC, id DESC) "
            "WHERE synthetic IS FALSE"
        )
        op.execute(
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS "
            "ix_ingested_events_process_guid "
            "ON ingested_events (process_guid_norm) "
            "WHERE source_type = 'process'"
        )


def downgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return

    with op.get_context().autocommit_block():
        op.execute("DROP INDEX CONCURRENTLY IF EXISTS ix_ingested_events_process_guid")
        op.execute("DROP INDEX CONCURRENTLY IF EXISTS ix_ingested_events_normalized_trgm")
        op.execute(
            "DROP INDEX CONCURRENTLY IF EXISTS "
            "ix_processed_queue_messages_processed_at"
        )
        for index_name in (
            "ix_ingested_events_source_ip_time_id",
            "ix_ingested_events_dest_ip_time_id",
            "ix_ingested_events_host_ip_time_id",
            "ix_ingested_events_user_time_id",
            "ix_ingested_events_channel_received_at",
            "ix_ingested_events_process_guid",
        ):
            op.execute(f"DROP INDEX CONCURRENTLY IF EXISTS {index_name}")
        op.execute("DROP INDEX CONCURRENTLY IF EXISTS ix_ingested_events_source_type")
    op.execute(
        """ALTER TABLE ingested_events
        DROP COLUMN process_guid_norm,
        DROP COLUMN channel_norm,
        DROP COLUMN user_norm,
        DROP COLUMN host_ip_norm,
        DROP COLUMN dest_ip_norm,
        DROP COLUMN source_ip_norm"""
    )
    op.execute(
        """ALTER TABLE detection_feedback
        DROP CONSTRAINT detection_feedback_alert_id_fkey"""
    )
    op.execute("ALTER TABLE alerts ALTER COLUMN id TYPE integer")
    op.execute("ALTER TABLE detection_feedback ALTER COLUMN alert_id TYPE integer")
    op.execute("ALTER TABLE ingested_events ALTER COLUMN id TYPE integer")
    op.execute("ALTER SEQUENCE IF EXISTS alerts_id_seq AS integer")
    op.execute("ALTER SEQUENCE IF EXISTS ingested_events_id_seq AS integer")
    op.execute(
        """ALTER TABLE detection_feedback
        ADD CONSTRAINT detection_feedback_alert_id_fkey
        FOREIGN KEY (alert_id) REFERENCES alerts (id) ON DELETE CASCADE"""
    )
    op.execute(
        "ALTER TABLE ingested_events "
        "ALTER COLUMN normalized_event TYPE json "
        "USING normalized_event::json"
    )
    op.execute(
        "ALTER TABLE ingested_events "
        "ALTER COLUMN ocsf_event TYPE json "
        "USING ocsf_event::json"
    )
    with op.get_context().autocommit_block():
        op.execute(
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS "
            "ix_ingested_events_source_type ON ingested_events (source_type)"
        )
