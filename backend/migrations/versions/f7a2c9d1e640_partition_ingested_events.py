"""Partition ingested events and store raw payloads once.

Revision ID: f7a2c9d1e640
Revises: 9c4e2a7b6d10
Create Date: 2026-12-11
"""

from alembic import op


revision = "f7a2c9d1e640"
down_revision = "9c4e2a7b6d10"
branch_labels = None
depends_on = None


def _create_partition_indexes() -> None:
    for statement in (
        "CREATE INDEX ix_ingested_events_agent_id ON ingested_events (agent_id)",
        "CREATE INDEX ix_ingested_events_hostname ON ingested_events (hostname)",
        "CREATE INDEX ix_ingested_events_event_time ON ingested_events (event_time)",
        "CREATE INDEX ix_ingested_events_received_at ON ingested_events (received_at)",
        """CREATE INDEX ix_ingested_events_coverage
           ON ingested_events (source_type, event_id, event_time)""",
        """CREATE INDEX ix_ingested_events_synthetic_received_at
           ON ingested_events (synthetic, received_at)""",
        """CREATE INDEX ix_ingested_events_host_stats
           ON ingested_events (lower(hostname), event_time, hostname)
           WHERE synthetic IS FALSE""",
        """CREATE INDEX ix_ingested_events_src_ip_time_id
           ON ingested_events (src_ip, event_time DESC, id DESC)""",
        """CREATE INDEX ix_ingested_events_dst_ip_time_id
           ON ingested_events (dst_ip, event_time DESC, id DESC)""",
        """CREATE INDEX ix_ingested_events_host_ip_time_id
           ON ingested_events (host_ip_norm, event_time DESC, id DESC)""",
        """CREATE INDEX ix_ingested_events_user_time_id
           ON ingested_events (user_norm, event_time DESC, id DESC)""",
        """CREATE INDEX ix_ingested_events_channel_received_at
           ON ingested_events (channel_norm, received_at DESC, id DESC)
           WHERE synthetic IS FALSE""",
        """CREATE INDEX ix_ingested_events_process_guid
           ON ingested_events (process_guid_norm)
           WHERE source_type = 'process'""",
        """CREATE INDEX ix_ingested_events_normalized_trgm
           ON ingested_events USING gin ((normalized_event::text) gin_trgm_ops)""",
        """CREATE INDEX ix_ingested_events_raw_trgm
           ON ingested_events USING gin ((raw_event::text) gin_trgm_ops)""",
    ):
        op.execute(statement)


def upgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return

    op.execute("ALTER SEQUENCE ingested_events_id_seq OWNED BY NONE")
    op.execute(
        "ALTER TABLE ingested_events RENAME TO ingested_events_unpartitioned"
    )
    op.execute(
        """CREATE TABLE ingested_events (
            LIKE ingested_events_unpartitioned
            INCLUDING DEFAULTS INCLUDING GENERATED INCLUDING IDENTITY
        ) PARTITION BY RANGE (received_at)"""
    )
    op.execute(
        """ALTER TABLE ingested_events
        DROP COLUMN source_ip_norm,
        DROP COLUMN dest_ip_norm,
        ADD COLUMN raw_event jsonb,
        ADD COLUMN src_ip text GENERATED ALWAYS AS (lower(COALESCE(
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
        ))) STORED,
        ADD COLUMN dst_ip text GENERATED ALWAYS AS (lower(COALESCE(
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
        """DO $$
        DECLARE
            partition_day date;
            partition_name text;
            today_utc date := timezone('UTC', statement_timestamp())::date;
            day_offset integer;
        BEGIN
            FOR partition_day IN
                SELECT DISTINCT (received_at AT TIME ZONE 'UTC')::date
                FROM ingested_events_unpartitioned
                ORDER BY 1
            LOOP
                partition_name := 'ingested_events_' ||
                    to_char(partition_day, 'YYYYMMDD');
                EXECUTE format(
                    'CREATE TABLE public.%I PARTITION OF public.ingested_events '
                    'FOR VALUES FROM (%L) TO (%L)',
                    partition_name,
                    partition_day::timestamp AT TIME ZONE 'UTC',
                    (partition_day + 1)::timestamp AT TIME ZONE 'UTC'
                );
            END LOOP;

            FOR day_offset IN 0..3 LOOP
                partition_day := today_utc + day_offset;
                partition_name := 'ingested_events_' ||
                    to_char(partition_day, 'YYYYMMDD');
                IF to_regclass('public.' || quote_ident(partition_name)) IS NULL THEN
                    EXECUTE format(
                        'CREATE TABLE public.%I PARTITION OF public.ingested_events '
                        'FOR VALUES FROM (%L) TO (%L)',
                        partition_name,
                        partition_day::timestamp AT TIME ZONE 'UTC',
                        (partition_day + 1)::timestamp AT TIME ZONE 'UTC'
                    );
                END IF;
            END LOOP;
        END
        $$"""
    )
    op.execute(
        """INSERT INTO ingested_events (
            id, agent_id, hostname, event_time, source_type, event_id,
            synthetic, normalized_event, raw_event, ocsf_event, received_at
        )
        SELECT
            id, agent_id, hostname, event_time, source_type, event_id,
            synthetic,
            normalized_event - 'raw_event',
            COALESCE(
                normalized_event -> 'raw_event',
                NULLIF(ocsf_event ->> 'raw_data', '')::jsonb
            ),
            CASE
                WHEN ocsf_event IS NULL THEN NULL
                ELSE jsonb_set(
                    ocsf_event - 'raw_data',
                    '{unmapped}',
                    COALESCE(ocsf_event -> 'unmapped', '{}'::jsonb) - 'raw_event',
                    true
                )
            END,
            received_at
        FROM ingested_events_unpartitioned"""
    )
    op.execute("DROP TABLE ingested_events_unpartitioned")
    op.execute(
        """ALTER TABLE ingested_events
        ADD CONSTRAINT ingested_events_pkey PRIMARY KEY (id, received_at),
        ADD CONSTRAINT ingested_events_agent_id_fkey
            FOREIGN KEY (agent_id) REFERENCES agents (agent_id)"""
    )
    op.execute("ALTER SEQUENCE ingested_events_id_seq OWNED BY ingested_events.id")
    op.execute("ALTER TABLE ingested_events ENABLE ROW LEVEL SECURITY")
    _create_partition_indexes()
    op.execute(
        """DO $$
        DECLARE
            partition_name text;
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cybercore_app') THEN
                EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.ingested_events TO cybercore_app';
                FOR partition_name IN
                    SELECT child.relname
                    FROM pg_inherits
                    JOIN pg_class AS parent ON parent.oid = pg_inherits.inhparent
                    JOIN pg_class AS child ON child.oid = pg_inherits.inhrelid
                    WHERE parent.oid = 'public.ingested_events'::regclass
                LOOP
                    EXECUTE format(
                        'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.%I TO cybercore_app',
                        partition_name
                    );
                END LOOP;
            END IF;
        END
        $$"""
    )

    op.execute(
        """CREATE OR REPLACE FUNCTION public.ensure_ingested_event_partitions(
            p_days_ahead integer DEFAULT 3
        )
        RETURNS integer
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
        DECLARE
            partition_day date;
            partition_name text;
            created_count integer := 0;
        BEGIN
            IF p_days_ahead < 0 OR p_days_ahead > 31 THEN
                RAISE EXCEPTION 'p_days_ahead must be between 0 and 31';
            END IF;
            PERFORM pg_advisory_xact_lock(6812, 6021);

            FOR partition_day IN
                SELECT (timezone('UTC', statement_timestamp())::date + offsets.day_offset)::date
                FROM generate_series(0, p_days_ahead) AS offsets(day_offset)
            LOOP
                partition_name := 'ingested_events_' ||
                    to_char(partition_day, 'YYYYMMDD');
                IF to_regclass('public.' || quote_ident(partition_name)) IS NULL THEN
                    EXECUTE format(
                        'CREATE TABLE public.%I PARTITION OF public.ingested_events '
                        'FOR VALUES FROM (%L) TO (%L)',
                        partition_name,
                        partition_day::timestamp AT TIME ZONE 'UTC',
                        (partition_day + 1)::timestamp AT TIME ZONE 'UTC'
                    );
                    IF EXISTS (
                        SELECT 1 FROM pg_roles WHERE rolname = 'cybercore_app'
                    ) THEN
                        EXECUTE format(
                            'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.%I TO cybercore_app',
                            partition_name
                        );
                    END IF;
                    created_count := created_count + 1;
                END IF;
            END LOOP;
            RETURN created_count;
        END
        $$"""
    )
    op.execute(
        """CREATE OR REPLACE FUNCTION public.drop_expired_ingested_event_partitions(
            p_retention_cutoff timestamptz
        )
        RETURNS bigint
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $$
        DECLARE
            partition_name text;
            partition_day date;
            partition_rows bigint;
            partition_end timestamptz;
            removed_rows bigint := 0;
        BEGIN
            PERFORM pg_advisory_xact_lock(6812, 6021);
            FOR partition_name, partition_day, partition_rows IN
                SELECT child.relname,
                       to_date(right(child.relname, 8), 'YYYYMMDD'),
                       greatest(coalesce(child.reltuples, 0), 0)::bigint
                FROM pg_inherits
                JOIN pg_class AS parent ON parent.oid = pg_inherits.inhparent
                JOIN pg_class AS child ON child.oid = pg_inherits.inhrelid
                JOIN pg_namespace AS schema ON schema.oid = child.relnamespace
                WHERE parent.oid = 'public.ingested_events'::regclass
                  AND schema.nspname = 'public'
                  AND child.relname ~ '^ingested_events_[0-9]{8}$'
            LOOP
                partition_end := (partition_day + 1)::timestamp AT TIME ZONE 'UTC';
                IF partition_end <= p_retention_cutoff THEN
                    EXECUTE format(
                        'ALTER TABLE public.ingested_events DETACH PARTITION public.%I',
                        partition_name
                    );
                    EXECUTE format('DROP TABLE public.%I', partition_name);
                    removed_rows := removed_rows + partition_rows;
                END IF;
            END LOOP;
            RETURN removed_rows;
        END
        $$"""
    )
    op.execute(
        """REVOKE ALL ON FUNCTION public.ensure_ingested_event_partitions(integer)
           FROM PUBLIC"""
    )
    op.execute(
        """REVOKE ALL ON FUNCTION public.drop_expired_ingested_event_partitions(timestamptz)
           FROM PUBLIC"""
    )
    op.execute(
        """DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cybercore_app') THEN
                EXECUTE format(
                    'GRANT EXECUTE ON FUNCTION public.ensure_ingested_event_partitions(integer) TO %I',
                    'cybercore_app'
                );
                EXECUTE format(
                    'GRANT EXECUTE ON FUNCTION public.drop_expired_ingested_event_partitions(timestamptz) TO %I',
                    'cybercore_app'
                );
            END IF;
        END
        $$"""
    )


def downgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return

    op.execute(
        "DROP FUNCTION IF EXISTS public.drop_expired_ingested_event_partitions(timestamptz)"
    )
    op.execute(
        "DROP FUNCTION IF EXISTS public.ensure_ingested_event_partitions(integer)"
    )
    op.execute("ALTER SEQUENCE ingested_events_id_seq OWNED BY NONE")
    op.execute(
        """CREATE TABLE ingested_events_unpartitioned (
            LIKE ingested_events
            INCLUDING DEFAULTS INCLUDING GENERATED INCLUDING IDENTITY
        )"""
    )
    op.execute(
        """ALTER TABLE ingested_events_unpartitioned
        DROP COLUMN src_ip,
        DROP COLUMN dst_ip,
        DROP COLUMN raw_event,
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
        ))) STORED,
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
        """ALTER TABLE ingested_events_unpartitioned
        ADD CONSTRAINT ingested_events_pkey PRIMARY KEY (id),
        ADD CONSTRAINT ingested_events_agent_id_fkey
            FOREIGN KEY (agent_id) REFERENCES agents (agent_id)"""
    )
    op.execute(
        """INSERT INTO ingested_events_unpartitioned (
            id, agent_id, hostname, event_time, source_type, event_id,
            synthetic, normalized_event, ocsf_event, received_at
        )
        SELECT
            id, agent_id, hostname, event_time, source_type, event_id, synthetic,
            CASE WHEN raw_event IS NULL THEN normalized_event
                 ELSE normalized_event || jsonb_build_object('raw_event', raw_event)
            END,
            CASE
                WHEN ocsf_event IS NULL OR raw_event IS NULL THEN ocsf_event
                WHEN ocsf_event ->> 'class_uid' = '0' THEN
                    ocsf_event || jsonb_build_object('raw_data', raw_event::text)
                ELSE jsonb_set(
                    ocsf_event,
                    '{unmapped}',
                    coalesce(ocsf_event -> 'unmapped', '{}'::jsonb)
                        || jsonb_build_object('raw_event', raw_event),
                    true
                )
            END,
            received_at
        FROM ingested_events"""
    )
    op.execute("DROP TABLE ingested_events CASCADE")
    op.execute("ALTER TABLE ingested_events_unpartitioned RENAME TO ingested_events")
    op.execute("ALTER SEQUENCE ingested_events_id_seq OWNED BY ingested_events.id")
    op.execute("ALTER TABLE ingested_events ENABLE ROW LEVEL SECURITY")
    for statement in (
        "CREATE INDEX ix_ingested_events_agent_id ON ingested_events (agent_id)",
        "CREATE INDEX ix_ingested_events_hostname ON ingested_events (hostname)",
        "CREATE INDEX ix_ingested_events_event_time ON ingested_events (event_time)",
        "CREATE INDEX ix_ingested_events_source_type ON ingested_events (source_type)",
        "CREATE INDEX ix_ingested_events_received_at ON ingested_events (received_at)",
        """CREATE INDEX ix_ingested_events_coverage
           ON ingested_events (source_type, event_id, event_time)""",
        """CREATE INDEX ix_ingested_events_synthetic_received_at
           ON ingested_events (synthetic, received_at)""",
        """CREATE INDEX ix_ingested_events_host_stats
           ON ingested_events (lower(hostname), event_time, hostname)
           WHERE synthetic IS FALSE""",
        """CREATE INDEX ix_ingested_events_source_ip_time_id
           ON ingested_events (source_ip_norm, event_time DESC, id DESC)""",
        """CREATE INDEX ix_ingested_events_dest_ip_time_id
           ON ingested_events (dest_ip_norm, event_time DESC, id DESC)""",
        """CREATE INDEX ix_ingested_events_host_ip_time_id
           ON ingested_events (host_ip_norm, event_time DESC, id DESC)""",
        """CREATE INDEX ix_ingested_events_user_time_id
           ON ingested_events (user_norm, event_time DESC, id DESC)""",
        """CREATE INDEX ix_ingested_events_channel_received_at
           ON ingested_events (channel_norm, received_at DESC, id DESC)
           WHERE synthetic IS FALSE""",
        """CREATE INDEX ix_ingested_events_process_guid
           ON ingested_events (process_guid_norm)
           WHERE source_type = 'process'""",
        """CREATE INDEX ix_ingested_events_normalized_trgm
           ON ingested_events USING gin ((normalized_event::text) gin_trgm_ops)""",
    ):
        op.execute(statement)
