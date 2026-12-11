\set ON_ERROR_STOP on

CREATE EXTENSION IF NOT EXISTS pg_stat_statements;
CREATE EXTENSION IF NOT EXISTS pg_trgm;

SELECT format(
    'CREATE ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION',
    :'migrator_user',
    :'migrator_password'
)
WHERE NOT EXISTS (
    SELECT 1 FROM pg_roles WHERE rolname = :'migrator_user'
)
\gexec

SELECT format(
    'ALTER ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION',
    :'migrator_user',
    :'migrator_password'
)
\gexec

SELECT format(
    'CREATE ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION',
    :'app_user',
    :'app_password'
)
WHERE NOT EXISTS (
    SELECT 1 FROM pg_roles WHERE rolname = :'app_user'
)
\gexec

SELECT format(
    'ALTER ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION',
    :'app_user',
    :'app_password'
)
\gexec

SELECT format(
    'ALTER ROLE %I SET statement_timeout = %L',
    :'app_user',
    '60s'
)
\gexec

ALTER SCHEMA public OWNER TO :"migrator_user";

SELECT format(
    'ALTER %s %I.%I OWNER TO %I',
    CASE c.relkind
        WHEN 'S' THEN 'SEQUENCE'
        WHEN 'v' THEN 'VIEW'
        WHEN 'm' THEN 'MATERIALIZED VIEW'
        WHEN 'f' THEN 'FOREIGN TABLE'
        ELSE 'TABLE'
    END,
    n.nspname,
    c.relname,
    :'migrator_user'
)
FROM pg_class AS c
JOIN pg_namespace AS n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
  AND c.relowner = (SELECT oid FROM pg_roles WHERE rolname = :'owner_user')
  AND c.relkind IN ('r', 'p', 'S', 'v', 'm', 'f')
  AND NOT (
      c.relkind = 'S'
      AND EXISTS (
          SELECT 1
          FROM pg_depend AS d
          WHERE d.classid = 'pg_class'::regclass
            AND d.objid = c.oid
            AND d.refclassid = 'pg_class'::regclass
            AND d.deptype IN ('a', 'i')
      )
  )
\gexec

GRANT CONNECT ON DATABASE cybercore TO :"migrator_user", :"app_user";
GRANT USAGE ON SCHEMA public TO :"app_user";
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO :"app_user";
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO :"app_user";
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO :"app_user";

SELECT format(
    'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.ingested_events TO %I',
    :'app_user'
)
WHERE to_regclass('public.ingested_events') IS NOT NULL
\gexec

SELECT format(
    'ALTER FUNCTION public.ensure_ingested_event_partitions(integer) OWNER TO %I',
    :'migrator_user'
)
WHERE to_regprocedure('public.ensure_ingested_event_partitions(integer)') IS NOT NULL
\gexec

SELECT format(
    'ALTER FUNCTION public.drop_expired_ingested_event_partitions(timestamptz) OWNER TO %I',
    :'migrator_user'
)
WHERE to_regprocedure(
    'public.drop_expired_ingested_event_partitions(timestamptz)'
) IS NOT NULL
\gexec

SELECT format(
    'GRANT EXECUTE ON FUNCTION public.ensure_ingested_event_partitions(integer) TO %I',
    :'app_user'
)
WHERE to_regprocedure('public.ensure_ingested_event_partitions(integer)') IS NOT NULL
\gexec

SELECT format(
    'GRANT EXECUTE ON FUNCTION public.drop_expired_ingested_event_partitions(timestamptz) TO %I',
    :'app_user'
)
WHERE to_regprocedure(
    'public.drop_expired_ingested_event_partitions(timestamptz)'
) IS NOT NULL
\gexec

ALTER DEFAULT PRIVILEGES FOR ROLE :"migrator_user" IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO :"app_user";
ALTER DEFAULT PRIVILEGES FOR ROLE :"migrator_user" IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO :"app_user";
ALTER DEFAULT PRIVILEGES FOR ROLE :"migrator_user" IN SCHEMA public
    GRANT EXECUTE ON FUNCTIONS TO :"app_user";
