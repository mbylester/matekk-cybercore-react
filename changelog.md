# Changelog

Notable project changes are recorded here. This changelog describes the current
backend, database, and related UI changes; it is not an exhaustive history of
every frontend change.

## 2026-12-08

### Queued-ingestion event IDs and Windows channel health

- Fixed queued ingestion dropping the persisted `event_id` and `synthetic`
  columns. The Redis queue worker now reuses the shared record builder instead
  of maintaining a divergent copy, so queue and direct-ingestion paths persist
  the same fields.
- Source-health reporting now falls back to the normalized event payload when
  the denormalized `event_id` column is empty, so already-stored records are not
  falsely reported as missing a required field.
- Enabled the Windows Security (filtered to the rule-relevant event IDs),
  PowerShell Operational (4104), and System (7045) inputs in the active
  Fluent Bit service configuration, then restarted the service. The
  `windows-security`, `windows-powershell`, and `windows-system` health sources
  now have telemetry instead of remaining silent. PowerShell Operational is a
  modern ETW channel, so it uses the `winevtlog` input rather than the legacy
  `winlog` plugin, which misreads that channel.
- Large batch validation failures now return a summarized 422 body. Fluent Bit's
  HTTP client cannot read responses above 4 KiB and treats them as failed
  deliveries, so returning every validation error caused retries to log a
  misleading `cannot increase buffer` error and never complete.
- `backend/tests/test_redis_stream.py` covers persisted event ID and synthetic
  flag propagation; all 14 tests pass.

## 2026-12-09

### Windows collector uses winevtlog for every channel

- Migrated the `Application`, `Setup`, `Windows PowerShell`, `Security`, and
  `System` inputs from the legacy `winlog` plugin to `winevtlog` with
  `read_existing_events: false` in `collector/fluent-bit-managed-windows.yaml`
  and `collector/fluent-bit-windows-lab.yaml`. A clean checkout, or one whose
  offset files were archived, now tails live records instead of replaying days of
  Windows event history into the API.
- Archived the legacy `winlog`-format offset databases rather than reusing them;
  `winevtlog` creates fresh offsets and keeps its own read position per channel.

### Logs view and event retention

- Added the Logs page with 1-hour, 24-hour, and 7-day views over ingested events.
- Scheduled raw-event cleanup: non-alert logs use the short retention window,
  logs from hosts with recent detection alerts are retained up to
  `EVENT_RETENTION_DAYS`, and alert records remain separate.
- Disabled GELF dual-shipping in the shared Fluent Bit delivery profile; the
  current collector profiles send events to CyberCore only.

## 2026-11-28

### Suricata runtime and DNS alert-noise controls

- Repaired the Windows Suricata runtime in a user-writable location without
  elevated writes to Program Files. The active configuration validates against
  41,988 loaded rules, uses a compatible rules copy, disables only signatures
  requiring unavailable `file.magic` support, and supplies explicit placeholders
  for missing rule files.
- Removed the ineffective DNS schema-version setting. The collector already
  supports Suricata 8's DNS `queries` array, so forcing an older schema is not
  required.
- Marked Suricata DNS responses as retained but not alert-eligible. Resolver
  replies remain searchable but cannot be counted as client queries.
- Added audited migration `a7f4c2d91e30` to disable rule 5203 in `dev`, `test`,
  and `prod` while preserving explicit operator state, DNS telemetry, and
  existing alerts. Live verification found no new rule-5203 alerts after the
  migration and API rebuild.
- Validation passed 864 backend tests with 2 skipped, Python compilation,
  PowerShell parsing, Alembic single-head checks, and `git diff --check`. The API,
  Suricata, and Fluent Bit remained healthy; Fluent Bit reported zero delivery
  errors, zero failed retries, and zero dropped records.

## 2026-11-27

### Rule architecture, collector operations, and coverage

- Unified the detection catalog behind the Sigma-backed loader, shared field
  mapping, portable compiler, and lifecycle policy. The validator catalog now
  contains 525 YAML files (473 curated and 52 converted), while the exported
  coverage inventory contains 523 unique, fully mapped runtime rules.
- Removed the duplicate compiler and unused loader/repository/route stubs,
  fixed ordinary detection processing after Windows logon correlation, and
  made missing lifecycle status default to disabled. Per-environment persisted
  state still overrides lifecycle defaults and is audited.
- Consolidated repeated Fluent Bit policy into shared Windows filter and
  delivery configuration, aligned Windows and Linux/Docker Suricata EVE paths,
  and documented separate Windows/Linux profiles and launcher behavior.
- Added atomic durable checkpoints for cloud and YARA producers. SQLite
  offsets and filesystem queues survive collector restarts; Windows event
  deduplication remains bounded and non-durable.
- Preserved native Suricata, Zeek, cloud, YARA, ETW, and Defender producer
  metadata instead of labeling those events as generic firewall traffic.
- Separated searchable firewall/WFP telemetry from alert eligibility. Benign
  endpoints remain available for investigation but cannot create alerts;
  allowed firewall traffic is excluded from scan correlations, and resolver
  retries no longer inflate distinct-query DNS thresholds.
- Documented external scan detection as rule 5209 (nine distinct destination
  IPs per source in five minutes), rule 5210 (four distinct destination ports
  per source in five minutes), rule 5211 (five distinct blocked WFP ports per
  source in two minutes), and rule 5212 (Suricata scan signatures). Visibility
  depends on monitored interfaces and targets, and slow or distributed scans
  can evade the thresholds.
- Regenerated ATT&CK Enterprise v14.1 coverage exports from the working-tree
  catalog and collector profiles. The exports contain 384 techniques with any
  mapped rule, 378 in-scope claimed techniques, and 321 techniques meeting the
  rule/test/configured-telemetry condition. Independent attack-validation
  evidence remains zero.
- Updated operational, setup, telemetry, lifecycle, gap, and coverage
  documentation; retained dated correction notes on historical snapshots.
- Added ignore rules for generated collector JSON/JSONL, Suricata logs, and
  collector logs so runtime evidence is not accidentally committed.
- Validation on 2026-11-27 passed 861 backend tests with 2 skipped on an
  isolated temporary SQLite database, 525-rule catalog validation with zero
  errors, Phase 6 closure/fixture checks, Python compilation, PowerShell
  parsing, native Fluent Bit 3.2.10 dry-runs for all three Windows profiles,
  and base/NDR/combined Compose configuration. Docker/PostgreSQL
  runtime checks and the frontend build were unavailable in this session;
  Suricata's installed ruleset also requires operator remediation for an
  unsupported `file.magic` keyword and a missing rule file.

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

> **Correction (2026-11-27):** Rule 5210 uses **four** distinct destination
> ports per source within five minutes, not five ports. The original entry is
> retained above as historical text.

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
