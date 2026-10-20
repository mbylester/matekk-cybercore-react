# Changelog

Notable project changes are recorded here. This changelog describes the current
backend and database work; it is not an exhaustive history of every frontend
change.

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
