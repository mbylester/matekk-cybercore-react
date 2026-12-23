# SOAR Database Schema

Migration: `backend/migrations/versions/b7c4e9a12f30_soar_core.py`
Revision: `b7c4e9a12f30` (parent `4c8a2f6d1b73`)
Database: PostgreSQL 16+
ORM: `backend/app/models/soar_models.py` + extended classes in `database_models.py`

---

## 1. Design rules

1. **Additive migration.** The two prototype tables (`soar_workflows`, `soar_executions`) are created if missing and extended in place. No existing detection, case, alert, agent, or audit table is altered.
2. **PostgreSQL is authoritative.** No workflow state exists only in memory or Redis.
3. **No database enums.** Statuses use `VARCHAR` + `CHECK` constraints so adding a state is a normal migration, not an enum rewrite.
4. **Timezone-aware timestamps.** All times are `TIMESTAMPTZ`; the API returns ISO-8601 UTC.
5. **JSON for definitions and payloads.** The existing code uses SQLAlchemy `JSON`; SOAR follows it for consistency. A later migration can switch high-volume payload columns to `JSONB` without changing the API.
6. **No plaintext secrets.** Connector credentials are Fernet ciphertext; the key is outside the database.
7. **Append-only audit.** A trigger rejects `UPDATE`, `DELETE`, and `TRUNCATE`; the application also maintains a SHA-256 hash chain.
8. **Bigint for high-volume rows.** New execution-detail, audit, outbox, and delivery tables use `BIGINT` identities. The prototype workflow/execution ids stay `INTEGER` for API compatibility.

---

## 2. Entity relationship diagram

```mermaid
erDiagram
    SOAR_WORKFLOWS ||--o{ SOAR_WORKFLOW_VERSIONS : "publishes"
    SOAR_WORKFLOWS ||--o{ SOAR_EXECUTIONS : "runs"
    SOAR_WORKFLOW_VERSIONS ||--o{ SOAR_EXECUTIONS : "pins"
    SOAR_WORKFLOWS ||--o{ SOAR_SCHEDULES : "schedules"

    SOAR_EXECUTIONS ||--o{ SOAR_STEP_RUNS : "contains"
    SOAR_EXECUTIONS ||--o{ SOAR_APPROVALS : "requires"
    SOAR_EXECUTIONS ||--o{ SOAR_RESPONSE_ACTIONS : "produces"
    SOAR_EXECUTIONS ||--o{ SOAR_EXECUTION_EVENTS : "timeline"
    SOAR_EXECUTIONS ||--o{ SOAR_WEBHOOK_DELIVERIES : "receives"

    SOAR_STEP_RUNS ||--o{ SOAR_APPROVALS : "gates"
    SOAR_STEP_RUNS ||--o{ SOAR_RESPONSE_ACTIONS : "executes"
    SOAR_RESPONSE_ACTIONS ||--o| SOAR_RESPONSE_ACTIONS : "rolls_back"

    SOAR_RATE_LIMIT_POLICIES ||--o{ SOAR_RATE_LIMIT_COUNTERS : "counts"

    SOAR_WORKFLOWS {
        int id PK
        string name UK
        json definition
        string mode
        int definition_version
        bool enabled
        bool dry_run_default
    }
    SOAR_WORKFLOW_VERSIONS {
        bigint id PK
        int workflow_id FK
        int definition_version
        json definition
        string definition_hash
        string mode
    }
    SOAR_EXECUTIONS {
        int id PK
        int workflow_id FK
        int workflow_version_id FK
        string request_id UK
        string status
        bool synthetic
        bool dry_run
    }
    SOAR_STEP_RUNS {
        bigint id PK
        int execution_id FK
        string step_id
        string step_type
        int attempt
        string status
        json input
        json output
    }
    SOAR_APPROVALS {
        bigint id PK
        int execution_id FK
        bigint step_run_id FK
        string request_id UK
        smallint approval_level
        string status
        string requested_by_sub
        string decided_by_sub
    }
    SOAR_RESPONSE_ACTIONS {
        bigint id PK
        int execution_id FK
        bigint step_run_id FK
        string request_id UK
        string action
        string target
        string status
        bool dry_run
        timestamptz expires_at
    }
    SOAR_AUDIT_EVENTS {
        bigint id PK
        string event_id UK
        string prev_hash
        string entry_hash UK
        string action
        string payload_hash
    }
    SOAR_OUTBOX {
        bigint id PK
        string topic
        string idempotency_key UK
        string status
        int attempts
    }
    SOAR_CONNECTORS {
        bigint id PK
        string name UK
        string connector_type
        bool enabled
        text secret_ciphertext
    }
    SOAR_PROTECTED_ASSETS {
        bigint id PK
        string kind
        string value
        bool active
    }
    SOAR_SETTINGS {
        smallint id PK
        bool automation_paused
        bool global_dry_run
    }
```

---

## 3. Table catalog

### 3.1 `soar_workflows` (extended prototype)

Purpose: editable workflow identity and current published definition.

| Column | Type | Notes |
|---|---|---|
| `id` | `SERIAL` PK | API-compatible integer |
| `name` | `VARCHAR(128)` unique | Human name |
| `description` | `TEXT` | Optional |
| `definition` | `JSON` not null | Current DSL document |
| `enabled` | `BOOLEAN` not null default true | Disabled workflows never trigger |
| `mode` | `VARCHAR(16)` not null default `native` | `native`, `shuffle_webhook`, `shuffle_api` |
| `schema_version` | `VARCHAR(16)` not null default `1.0` | DSL version |
| `definition_version` | `INTEGER` not null default 1 | Increments on publish |
| `definition_hash` | `VARCHAR(64)` | SHA-256 of canonical definition |
| `trigger_type` | `VARCHAR(32)` not null default `manual` | `alert_created`, `manual`, `webhook`, `schedule` |
| `settings` | `JSON` not null default `{}` | Workflow-level caps and dry-run |
| `dry_run_default` | `BOOLEAN` not null default true | Safe default |
| `max_duration_seconds` | `INTEGER` not null default 3600 | Hard cap enforced again at runtime |
| `shuffle_workflow_id` | `VARCHAR(128)` | Mode B target |
| `created_by_sub`, `created_by_username` | `VARCHAR` | Actor attribution |
| `updated_by_sub`, `updated_by_username` | `VARCHAR` | Last editor |
| `archived_at` | `TIMESTAMPTZ` | Soft delete |
| `created_at`, `updated_at` | `TIMESTAMPTZ` not null | `updated_at` refreshed by ORM |

Constraints/indexes: `UNIQUE(name)`, `CHECK(mode IN (...))`, `ix_soar_workflows_enabled`.

### 3.2 `soar_workflow_versions` (new)

Purpose: immutable snapshot pinned by every execution. Editing the workflow cannot change a running or historical run.

| Column | Type | Notes |
|---|---|---|
| `id` | `BIGSERIAL` PK | |
| `workflow_id` | `INTEGER` FK → `soar_workflows.id` `ON DELETE CASCADE` | |
| `definition_version` | `INTEGER` not null | Unique per workflow |
| `mode` | `VARCHAR(16)` not null | Mode at publish time |
| `schema_version` | `VARCHAR(16)` not null | |
| `definition` | `JSON` not null | Full snapshot |
| `definition_hash` | `VARCHAR(64)` not null | Canonical SHA-256 |
| `dry_run_default` | `BOOLEAN` not null | |
| `created_by_sub`, `created_by_username` | `VARCHAR` | |
| `created_at` | `TIMESTAMPTZ` not null | |

Constraints: `UNIQUE(workflow_id, definition_version)`; index on `workflow_id`.

### 3.3 `soar_executions` (extended prototype)

Purpose: one trigger-to-completion run.

| Column | Type | Notes |
|---|---|---|
| `id` | `SERIAL` PK | |
| `workflow_id` | `INTEGER` FK → `soar_workflows.id` | Nullable for legacy rows |
| `workflow_version_id` | `INTEGER` FK → `soar_workflow_versions.id` `ON DELETE SET NULL` | Pinned snapshot |
| `request_id` | `VARCHAR(64)` unique | Idempotency key from trigger |
| `correlation_id` | `VARCHAR(64)` | Groups retries/reruns |
| `trigger_type` | `VARCHAR(32)` not null default `manual` | |
| `trigger_ref` | `VARCHAR(128)` | Alert id, webhook delivery, schedule id |
| `trigger_payload` | `JSON` | Original event, pinned |
| `actor_sub`, `actor_username` | `VARCHAR` | From JWT or `system` |
| `reason` | `TEXT` | Analyst reason, if manual |
| `dry_run` | `BOOLEAN` not null default true | |
| `synthetic` | `BOOLEAN` not null default false | Inherited from alert; never client-set |
| `mode` | `VARCHAR(16)` | Mode used for this run |
| `input` | `JSON` | Resolved trigger context |
| `output` | `JSON` | Final summary |
| `error` | `TEXT` | Last failure |
| `status` | `VARCHAR(32)` not null default `pending` | See §4 |
| `started_at`, `finished_at`, `updated_at` | `TIMESTAMPTZ` | |
| `result` | `JSON` | Legacy stub field, retained |

Constraints/indexes: status check, `UNIQUE(request_id)`, indexes on `(workflow_id, started_at)`, `status`, `(synthetic, started_at)`.

### 3.4 `soar_step_runs` (new)

Purpose: one attempt of one step, with redacted input/output and retry metadata.

| Column | Type | Notes |
|---|---|---|
| `id` | `BIGSERIAL` PK | |
| `execution_id` | `INTEGER` FK `ON DELETE CASCADE` | |
| `step_id` | `VARCHAR(64)` not null | DSL id |
| `step_type` | `VARCHAR(32)` not null | `enrich`, `notify`, etc. |
| `attempt` | `INTEGER` not null default 1 | |
| `status` | `VARCHAR(24)` not null default `pending` | See §4 |
| `input` | `JSON` | Resolved and redacted |
| `output` | `JSON` | Redacted |
| `error` | `TEXT` | Sanitized message |
| `next_step_id` | `VARCHAR(64)` | Branch target |
| `branch` | `VARCHAR(64)` | Branch label |
| `dry_run` | `BOOLEAN` not null default true | |
| `idempotency_key` | `VARCHAR(128)` unique | Prevents duplicate attempts |
| `external_ref` | `VARCHAR(128)` | Provider/Shuffle run id |
| `started_at`, `finished_at`, `created_at` | `TIMESTAMPTZ` | |

Constraints: `UNIQUE(execution_id, step_id, attempt)`, status check, `attempt >= 1`; indexes on `(execution_id, created_at)` and `status`.

### 3.5 `soar_approvals` (new)

Purpose: one human decision per approval level. Two rows are created for destructive actions.

| Column | Type | Notes |
|---|---|---|
| `id` | `BIGSERIAL` PK | |
| `execution_id` | `INTEGER` FK `ON DELETE CASCADE` | |
| `step_run_id` | `BIGINT` FK `ON DELETE SET NULL` | |
| `request_id` | `VARCHAR(64)` unique | Approval idempotency |
| `action` | `VARCHAR(32)` | `block_ip`, `isolate_host`, ... |
| `target` | `VARCHAR(128)` | Canonical target |
| `target_type` | `VARCHAR(16)` | `ip`, `hostname`, `agent` |
| `reason` | `TEXT` not null | `CHECK char_length >= 10` |
| `payload_hash` | `VARCHAR(64)` | Binds action + target + reason + execution |
| `required_role` | `VARCHAR(16)` default `approver` | |
| `approval_level` | `SMALLINT` | `1` or `2` |
| `status` | `VARCHAR(16)` default `pending` | See §4 |
| `requested_by_sub`, `requested_by_username` | `VARCHAR` not null | |
| `requested_at` | `TIMESTAMPTZ` | |
| `decided_by_sub`, `decided_by_username` | `VARCHAR` | |
| `decided_at` | `TIMESTAMPTZ` | |
| `decision_comment` | `TEXT` | |
| `expires_at` | `TIMESTAMPTZ` not null | |
| `created_at` | `TIMESTAMPTZ` | |

Constraints:
- `UNIQUE(execution_id, step_run_id, approval_level)`
- status check, level check, reason length check
- `CHECK(decided_by_sub IS NULL OR decided_by_sub <> requested_by_sub)`
- indexes on `(status, expires_at)` and `execution_id`

The “level 2 approver must differ from level 1 approver” rule is enforced in the approval service inside the same transaction; it cannot be expressed as a simple row check.

### 3.6 `soar_response_actions` (new)

Purpose: the durable, user-visible lifecycle of a response action. Entity 360 reads this table.

| Column | Type | Notes |
|---|---|---|
| `id` | `BIGSERIAL` PK | |
| `execution_id` | `INTEGER` FK `ON DELETE SET NULL` | |
| `step_run_id` | `BIGINT` FK `ON DELETE SET NULL` | |
| `request_id` | `VARCHAR(64)` unique | Provider idempotency key |
| `action` | `VARCHAR(32)` | `block_ip`, `isolate_host`, `unblock_ip`, `release_host` |
| `target` | `VARCHAR(128)` | Canonical IP/host |
| `target_type` | `VARCHAR(16)` | |
| `reason` | `TEXT` not null | `CHECK >= 10` |
| `status` | `VARCHAR(16)` default `requested` | See §4 |
| `dry_run` | `BOOLEAN` default true | `CHECK(dry_run = false OR status = 'dry_run')` |
| `provider` | `VARCHAR(32)` | Connector type |
| `provider_ref` | `VARCHAR(128)` | Provider rule/run id |
| `payload_hash` | `VARCHAR(64)` | Tamper binding |
| `result` | `JSON` | Provider response, redacted |
| `requested_by_sub`, `requested_by_username` | `VARCHAR` not null | |
| `approved_by_sub`, `approved_by_username` | `VARCHAR` | Final approver |
| `expires_at` | `TIMESTAMPTZ` | Block TTL |
| `verified_at` | `TIMESTAMPTZ` | Set only after read-back |
| `verification` | `JSON` | Evidence of final state |
| `rollback_of_id` | `BIGINT` FK self `ON DELETE SET NULL` | |
| `created_at`, `updated_at` | `TIMESTAMPTZ` | |

Constraints/indexes: action check, status check, reason length, dry-run/status consistency; indexes on `(target, status)`, `(status, expires_at)`, `execution_id`.

### 3.7 `soar_audit_events` (new, append-only)

Purpose: immutable who/what/when/why record with tamper evidence.

| Column | Type | Notes |
|---|---|---|
| `id` | `BIGSERIAL` PK | Monotonic order |
| `event_id` | `VARCHAR(36)` unique | UUID |
| `prev_hash` | `VARCHAR(64)` | Previous `entry_hash` (zeros for first) |
| `entry_hash` | `VARCHAR(64)` unique | SHA-256 |
| `actor_type` | `VARCHAR(16)` default `user` | `user`, `service`, `system` |
| `actor_sub`, `actor_username` | `VARCHAR` | |
| `action` | `VARCHAR(64)` not null | e.g. `approval.granted`, `action.completed` |
| `entity_type`, `entity_id` | `VARCHAR` | |
| `request_id` | `VARCHAR(64)` | Joins to execution |
| `payload_hash` | `VARCHAR(64)` not null | Hash of redacted payload |
| `payload` | `JSON` | Redacted only |
| `source_ip`, `user_agent` | `VARCHAR`/`TEXT` | Request provenance |
| `created_at` | `TIMESTAMPTZ` | |

Immutability:

```sql
CREATE TRIGGER trg_soar_audit_events_immutable
BEFORE UPDATE OR DELETE OR TRUNCATE ON soar_audit_events
FOR EACH STATEMENT EXECUTE FUNCTION soar_audit_events_reject_mutation();
```

Hash chain:

```text
entry_hash = sha256(canonical_json({
  event_id, prev_hash, actor_type, actor_sub, actor_username,
  action, entity_type, entity_id, request_id, payload_hash
}))
```

The writer takes `pg_advisory_xact_lock(<constant>)` before reading the previous hash, so concurrent writers cannot fork the chain. `created_at` is excluded from the hash because the database supplies it; the audit payload includes the application timestamp.

Recommended database roles:

```sql
REVOKE UPDATE, DELETE, TRUNCATE ON soar_audit_events FROM soar_app;
GRANT INSERT, SELECT ON soar_audit_events TO soar_app;
```

The table owner can still bypass grants; run the app as a non-owner role.

### 3.8 `soar_connectors` (new)

Purpose: connector registration and configuration. Secrets are write-only.

| Column | Type | Notes |
|---|---|---|
| `id` | `BIGSERIAL` PK | |
| `name` | `VARCHAR(64)` unique | e.g. `cloudflare-prod` |
| `connector_type` | `VARCHAR(32)` | `abuseipdb`, `slack`, `cloudflare`, `shuffle`, `generic_http`, ... |
| `enabled` | `BOOLEAN` default false | Safe default |
| `config` | `JSON` not null | Non-secret settings (region, channel, base URL) |
| `secret_ciphertext` | `TEXT` | Fernet token of the credential JSON |
| `secret_key_version` | `VARCHAR(32)` | Supports rotation |
| `last_test_at`, `last_test_status`, `last_test_error` | | Test-connection result |
| `created_by_*`, `updated_by_*`, `created_at`, `updated_at` | | Attribution |

Index on `connector_type`. The API never selects `secret_ciphertext` into a response schema.

Encryption format:

```text
Fernet(key_version_1).encrypt(json.dumps({"api_token": "..."}).encode())
```

Key management:

- `SOAR_SECRET_KEY` is a base64 32-byte Fernet key, supplied by env or a KMS-injected file.
- `SOAR_SECRET_KEYS` holds previous keys for `MultiFernet` rotation.
- The key never enters the database, logs, or API.
- A redaction filter replaces values of keys matching `token|secret|password|key|authorization|cookie` before any log/audit write.

### 3.9 `soar_outbox` (new)

Purpose: transactional queue. The business row and the work item commit together.

| Column | Type | Notes |
|---|---|---|
| `id` | `BIGSERIAL` PK | |
| `topic` | `VARCHAR(64)` | `execution.start`, `execution.resume`, `action.verify`, `action.expire`, `shuffle.poll`, `notification.send` |
| `idempotency_key` | `VARCHAR(128)` unique | e.g. `execution.start:<request_id>` |
| `aggregate_type`, `aggregate_id` | `VARCHAR` | Execution/action |
| `payload` | `JSON` not null | Minimal references, not secrets |
| `status` | `VARCHAR(16)` default `pending` | `pending`, `processing`, `completed`, `dead` |
| `attempts`, `max_attempts` | `INTEGER` | Default 0 / 8 |
| `available_at` | `TIMESTAMPTZ` | Backoff scheduling |
| `locked_at`, `locked_by` | | Stale-claim recovery |
| `last_error` | `TEXT` | Sanitized |
| `created_at`, `completed_at` | `TIMESTAMPTZ` | |

Claim query:

```sql
SELECT id FROM soar_outbox
WHERE status = 'pending' AND available_at <= now()
ORDER BY available_at, id
FOR UPDATE SKIP LOCKED
LIMIT 1;
```

Recovery: a processing row older than `SOAR_OUTBOX_LOCK_SECONDS` is reset to `pending` with exponential backoff. After `max_attempts`, it becomes `dead` and raises an alert.

### 3.10 `soar_schedules` (new)

Cron trigger definitions. The scheduler uses `croniter` to compute `next_run_at`; `FOR UPDATE SKIP LOCKED` prevents double firing across workers.

### 3.11 `soar_protected_assets` (new)

Never-touch assets: gateway, DNS, domain controller, analyst workstation, management IPs.

| Column | Type | Notes |
|---|---|---|
| `kind` | `VARCHAR(16)` | `ip`, `cidr`, `hostname`, `agent_id` |
| `value` | `VARCHAR(255)` | Canonical value |
| `label` | `VARCHAR(128)` | Human label |
| `reason` | `TEXT` | Why protected |
| `source` | `VARCHAR(16)` | `seed`, `config`, `manual` |
| `active` | `BOOLEAN` default true | |
| `created_by_*`, `created_at` | | |

`UNIQUE(kind, value)`. The migration seeds documentation-range examples (replace them in Settings before production):

| Kind | Value | Label |
|---|---|---|
| ip | `192.0.2.1` | Example gateway |
| ip | `192.0.2.53` | Example DNS resolver |
| ip | `192.0.2.10` | Example domain controller |
| ip | `203.0.113.50` | Example analyst workstation |

Environment-level self-protection (`SOAR_PROTECTED_CIDRS`, `SOAR_PROTECTED_HOSTNAMES`, the app server IP, firewall management IP) is evaluated in addition to this table and cannot be removed from the UI.

### 3.12 `soar_settings` (new, singleton)

| Column | Type | Default | Notes |
|---|---|---|---|
| `id` | `SMALLINT` PK | 1 | `CHECK(id = 1)` |
| `automation_paused` | `BOOLEAN` | false | Global kill switch |
| `pause_reason` | `TEXT` | | |
| `paused_by_sub`, `paused_by_username`, `paused_at` | | | Audit attribution |
| `global_dry_run` | `BOOLEAN` | **true** | Safe initial state |
| `updated_at` | `TIMESTAMPTZ` | now() | |

### 3.13 Rate limits

`soar_rate_limit_policies`

| Column | Notes |
|---|---|
| `name` | unique policy name |
| `action_pattern` | `block_ip`, `isolate_host`, `external_lookup`, `connector` |
| `scope` | `global`, `actor`, `target` |
| `max_events`, `window_seconds` | Both `> 0` |
| `enabled` | |

Seeded policies:

| Name | Action | Scope | Limit |
|---|---|---|---|
| `destructive_block` | `block_ip` | target | 10 / hour |
| `destructive_isolate` | `isolate_host` | target | 5 / hour |
| `external_lookup` | `external_lookup` | actor | 100 / hour |
| `connector_dispatch` | `connector` | actor | 300 / hour |

`soar_rate_limit_counters` stores `(policy_id, scope_key, window_start) -> count` with a unique constraint. The service increments atomically:

```sql
INSERT INTO soar_rate_limit_counters (policy_id, scope_key, window_start, count)
VALUES (:policy_id, :scope_key, :window_start, 1)
ON CONFLICT (policy_id, scope_key, window_start)
DO UPDATE SET count = soar_rate_limit_counters.count + 1
RETURNING count;
```

### 3.14 `soar_webhook_deliveries` (new)

Replay protection and provenance for inbound callbacks and webhooks.

| Column | Notes |
|---|---|
| `source` | `shuffle`, `firewall`, `webhook`, ... |
| `delivery_id` | Provider delivery/event id |
| `request_id` | Our execution/action id |
| `payload_hash` | SHA-256 of raw body |
| `signature_valid` | Must be true to process |
| `status` | `received`, `accepted`, `rejected`, `duplicate`, `processed`, `failed` |
| `execution_id` | FK, nullable |
| `headers` | Redacted header subset |
| `received_at`, `processed_at` | |

A delivery ID already recorded for any source is refused with HTTP 409. `UNIQUE(source, delivery_id)` backs this up.

### 3.15 `soar_execution_events` (new)

Append-only timeline for the inspector: `queued`, `started`, `step_started`, `step_finished`, `approval_requested`, `approved`, `denied`, `callback_received`, `verification_passed`, `completed`, `failed`, `expired`, `paused`. Each row stores a small `data` JSON and actor. Index on `(execution_id, created_at)`.

---

## 4. Status values

### Execution

`queued`, `pending`, `running`, `waiting_approval`, `completed`, `failed`, `denied`, `rejected`, `dry_run`, `expired`, `cancelled`

### Step

`pending`, `running`, `waiting_approval`, `completed`, `failed`, `skipped`, `denied`, `rejected`, `dry_run`, `expired`

### Approval

`pending`, `approved`, `denied`, `expired`, `cancelled`

### Response action

`requested`, `accepted`, `running`, `completed`, `failed`, `denied`, `rejected`, `dry_run`, `expired`

Allowed transitions are enforced by the service with compare-and-set updates (`UPDATE ... WHERE status = :expected`). The database check constraints guarantee only valid values; transition legality is application logic because it depends on provider evidence.

---

## 5. Concurrency and idempotency

| Risk | Mechanism |
|---|---|
| Duplicate alert trigger | `soar_executions.request_id` unique |
| Duplicate outbox work | `soar_outbox.idempotency_key` unique |
| Duplicate step attempt | `UNIQUE(execution_id, step_id, attempt)` |
| Duplicate provider call | `soar_step_runs.idempotency_key` + provider `Idempotency-Key` |
| Two workers claim one job | `FOR UPDATE SKIP LOCKED` + status CAS |
| Approval race | Row lock on execution, then `UPDATE approvals ... WHERE status='pending'` |
| Duplicate callback | `UNIQUE(source, delivery_id)` |
| Audit chain fork | `pg_advisory_xact_lock` around hash append |
| Stuck processing row | `locked_at` timeout reset |
| Block expiry race | `UPDATE ... WHERE status IN ('accepted','running') AND expires_at <= now() RETURNING` |

---

## 6. Data retention and privacy

| Data | Default retention | Notes |
|---|---|---|
| Workflow definitions + versions | Indefinite | Small; needed for reproducibility |
| Executions | 365 days | Configurable |
| Step runs (redacted IO) | 180 days | Redact secrets before insert |
| Response actions | 2 years | Security evidence |
| Audit events | 7 years or WORM export | Never delete via app |
| Outbox completed | 30 days | Purge job |
| Webhook deliveries | 30 days | Replay protection window |
| Rate-limit counters | 7 days | Purge old windows |

Personally identifiable information may appear in alert fields (usernames, hostnames). External lookups send only public IPs. Do not include secrets, credentials, or full packet payloads in `input`/`output`.

---

## 7. Migration operations

```powershell
cd backend
# Verify the current head
python -m alembic heads

# Apply
python -m alembic upgrade head

# Roll back only the SOAR layer
python -m alembic downgrade 4c8a2f6d1b73

# Re-apply
python -m alembic upgrade head
```

Verified on a throwaway PostgreSQL 16 database:

- fresh `upgrade head` from base
- `downgrade 4c8a2f6d1b73`
- `upgrade head` again
- seed rows present
- `UPDATE soar_audit_events` rejected by the trigger

### Notes for existing databases

- If the prototype `soar_workflows` / `soar_executions` tables already exist, the migration adds only missing columns and constraints.
- If they do not exist, the migration creates the base tables first.
- Existing `soar_executions.status` values (`pending`, `running`, `completed`, `failed`) satisfy the new check constraint.
- `soar_settings` is seeded with `global_dry_run = true`. Leave it on until the lab validation in Phase 5 is complete.
- The seeded protected assets are documentation-range examples. Replace them with the real gateway, DNS, domain controller, and analyst IPs before enabling destructive automation.

---

## 8. Least-privilege database roles (recommended)

```sql
-- Runtime role: no DDL, no audit mutation.
GRANT SELECT, INSERT, UPDATE, DELETE
  ON soar_workflows, soar_workflow_versions, soar_executions, soar_step_runs,
     soar_approvals, soar_response_actions, soar_connectors, soar_outbox,
     soar_schedules, soar_protected_assets, soar_settings,
     soar_rate_limit_policies, soar_rate_limit_counters, soar_webhook_deliveries,
     soar_execution_events
  TO soar_app;

GRANT SELECT, INSERT ON soar_audit_events TO soar_app;
REVOKE UPDATE, DELETE, TRUNCATE ON soar_audit_events FROM soar_app;

-- Migration role owns the schema; runtime role cannot run DDL.
```

For stronger separation, run the audit writer as a second role that has only `INSERT`/`SELECT` on `soar_audit_events`, and expose verification through a read-only view.

---

## 9. Open schema questions

1. Should `soar_workflow_versions` also snapshot connector configuration? Current design snapshots only the workflow; connector config is referenced by name and versioned separately if needed.
2. Should `soar_audit_events` be exported to an external WORM store per deployment? Recommended for regulated environments; not part of the first release.
3. Should execution/step payloads use `JSONB` for indexing? Not needed for the first release; the API filters on indexed scalar columns.
