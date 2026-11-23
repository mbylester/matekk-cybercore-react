# Changelog

Notable project changes are recorded here. This changelog describes the current
backend, database, and related UI changes; it is not an exhaustive history of
every frontend change.

## 2026-11-04

### Detection processing and analyst workflow

- Added idempotent database repair migrations for missing detection-rule state
  tables and the alert confidence column type. The repair preserves existing
  records; Redis dead-letter entries are not automatically replayed.
- Disabled broad firewall-drop rule 5023 in `dev`, `test`, and `prod`. Firewall
  events remain ingested and searchable, and existing alerts are preserved.
- Documented that firewall rules 5209 and 5210 are threshold-based scan signals
  (nine distinct destination IPs or five distinct destination ports per source
  within five minutes), not confirmation of malicious activity.
- Clarified that Nmap rule 5141 detects process creation on a monitored Windows
  host, not remote network scans from another device.
- Improved the Alerts page with source-presence tabs and structured match and
  correlation evidence, while retaining raw evidence in a collapsed view and
  raw event search in Search (SIEM).
- Updated backend and Windows collector guidance for event-versus-alert
  semantics, database migrations, and dead-letter recovery.

## 2026-10-23

### Windows event collection and setup documentation

- Routed Sysmon's Operational channel through Fluent Bit's `winevtlog` input;
  retained `winlog` for Application, Setup, and Windows PowerShell channels.
- Added a separate Sysmon offset database and environment-configurable backend
  host (`SIEM_HOST`), defaulting to `127.0.0.1` for a local single-computer run.
- Updated the Fluent Bit launcher to set the repository root and host identity,
  display the selected backend host, and prompt again if the SIEM key is blank.
- Removed the temporary stdout debug output after a benign Sysmon Event ID 11
  probe reached the backend as alert 17 under rule 3001.
- Ignored runtime SQLite and generated JSONL data files so new local collector
  state is not added as source. Existing SQLite files already tracked by Git
  still require removal from the repository index in a future cleanup commit.
- Added a beginner-oriented Windows setup guide covering local and
  multi-computer deployment, Sysmon configuration, verification, and common
  connection and authentication errors.

## 2026-10-20

### Backend and database

- Consolidated the dashboard and detection-agent HTTP APIs under FastAPI.
- Added local `.env` loading for backend configuration, including `SIEM_KEY` and
  `DATABASE_URL`.
- Replaced the detection repository's SQLite operations with SQLAlchemy
  sessions using the configured PostgreSQL URL.
- Added SQLAlchemy models for agents, alerts, cases, case notes, assets,
  vulnerabilities, and audit logs, with timezone-aware datetime columns.
- Added Alembic configuration and an initial schema migration
  (`30e912bf5eb7_initial_schema`).
- Applied the initial migration to Supabase. Alembic reports that revision as
  the current head, and its schema check reported no pending model changes.
- Enabled Row Level Security (RLS) on the application tables and
  `alembic_version`.
- Kept machine event ingestion protected by the `X-API-Key` header. Analyst
  sign-in, role-based authorization, and audit logging are not implemented yet.
- Consolidated the implementation roadmap with the proposed 12-step tool list,
  updated completion statuses, and corrected older SQLite/project-status
  documentation.

### Current limitations

- Dashboard and case-management routes still use in-memory mock data; their
  changes do not persist across application restarts.
- Detection records use PostgreSQL. The dashboard mock alerts and cases are
  separate from those persisted detection records.
- Event ingestion is synchronous. No log collector or Redis Streams queue is
  configured yet.
- The migration creates the schema but does not transfer data from SQLite or
  mock fixtures.
