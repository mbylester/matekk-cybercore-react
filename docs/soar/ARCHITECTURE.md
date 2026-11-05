# SOAR Architecture — MATEKK CYBERCORE

Status: **Phase 0 proposal — awaiting approval**
Scope: embeddable SOAR layer for the existing FastAPI / PostgreSQL / React stack.
Last updated: 2026-10-30

---

## 1. Goals, non-goals, and design stance

### Goals

- Turn a detection alert into a durable, auditable workflow with human approval for risky actions.
- Run workflows natively (Mode C), or hand them to Shuffle by webhook (Mode A) or REST API (Mode B), chosen per workflow.
- Keep the existing analyst experience: Entity 360, alert list, cases, SIEM hunt, and the existing Shuffle webhook.
- Never lose an alert-to-workflow hand-off.
- Never let a synthetic alert, a protected asset, or an unapproved request reach a destructive connector.
- Report the **real** lifecycle of every response action, not “sent”.

### Non-goals (for the first release)

- A general-purpose visual programming language.
- Arbitrary code execution. `run_script` is disabled by default and restricted to a signed, admin-managed script directory.
- Replacing Shuffle. Shuffle remains a first-class execution mode.
- Multi-tenant isolation. One SOC/tenant per deployment.
- Case-management replacement. `create_case` writes into the existing `cases` table.

### Design stance

1. **PostgreSQL is the source of truth.** Workflow state, approvals, outbox, and audit are durable rows, not in-memory state.
2. **Deny on error.** Any policy, parsing, connector, or callback error fails closed.
3. **Dry-run is the default.** New workflows, the global setting, and every synthetic alert default to `dry_run=true`.
4. **The UI is advisory.** Every response action is revalidated server-side at enqueue time and again immediately before execution.
5. **A 202 is not a completion.** `accepted` is a state, not a success. Completion requires a verified outcome.

---

## 2. Current system and integration seams

| Existing piece | File | How SOAR uses it |
|---|---|---|
| Alert persistence | `backend/app/repositories/database.py` (`save_alert`, `persist_queue_message`) | Insert a workflow outbox row in the **same transaction** as the alert |
| Alert schema | `backend/app/models/database_models.py` (`DetectionAlert.synthetic`) | Synthetic flag is authoritative and cannot be cleared by a workflow |
| Agents | `agents` table, `touch_agent`, `is_managed_agent_hostname` | Host isolation requires a registered agent |
| Alert indicator provenance | `is_alert_indicator` | IP blocks require the IP to appear in an existing alert |
| AbuseIPDB | `app/services/threat_intel.py` | Reused behind the connector interface; public-IP-only guard stays |
| Existing Shuffle webhook | `app/services/response_actions.py` | Becomes the Mode A connector; keep the URL validation and idempotency header |
| Direct response endpoint | `app/api/routes/integrations.py` `/response-actions` | Kept as a compatibility wrapper that creates an audited execution |
| Prototype SOAR stub | `app/services/soar.py`, `app/api/routes/soar.py`, `frontend/src/pages/Soar.jsx` | Replaced by the engine; the route prefix and page entry point are preserved |
| OIDC | `app/core/oidc.py` | Extended from `analyst/admin` to `viewer/analyst/approver/admin` |
| Redis | `app/queue/redis_stream.py` | Still used for ingestion; **not** used as the authoritative SOAR queue |
| Audit | `audit_logs` | Existing audit remains; SOAR adds an append-only hash-chained table |

### Why not reuse Redis as the SOAR queue?

The existing ingestion queue is good for events, but a workflow must be committed atomically with the alert that triggered it. Using Redis would require a dual write (PostgreSQL commit + Redis publish), which can lose work if the process dies between the two. A **PostgreSQL transactional outbox** gives exactly-once *acceptance* without distributed transactions. Redis remains an optional low-latency wake-up signal; correctness does not depend on it.

---

## 3. Component diagram and trust boundaries

```mermaid
flowchart LR
  subgraph B1["Trust boundary 1 — Analyst browser (untrusted input)"]
    UI["React SOC console<br/>Alerts · Entity 360 · SOAR pages"]
  end

  subgraph B2["Trust boundary 2 — Application (trusted code, untrusted data)"]
    API["FastAPI<br/>/api/soar/*"]
    AUTH["OIDC JWT validation<br/>RBAC: viewer/analyst/approver/admin"]
    ENGINE["Workflow engine<br/>DSL · expressions · branches"]
    POLICY["Safety policy engine<br/>synthetic · targets · allowlist · rate limits"]
    APPROVAL["Approval service<br/>2-person control"]
    OUTBOX[("PostgreSQL outbox<br/>soar_outbox")]
    WORKER["SOAR worker<br/>retry · backoff · idempotency"]
    SCHED["Scheduler + expiry sweeper"]
    AUDIT[("Append-only audit<br/>hash chain")]
  end

  subgraph B3["Trust boundary 3 — Data"]
    PG[("PostgreSQL<br/>workflows · executions · actions · approvals")]
    SECRETS["Secret store<br/>Fernet ciphertext in DB<br/>master key in env/KMS"]
  end

  subgraph B4["Trust boundary 4 — External providers (untrusted responses)"]
    SH["Shuffle<br/>webhook / REST"]
    TI["AbuseIPDB · VirusTotal"]
    MSG["Slack · Email"]
    CASE["Jira · TheHive"]
    FW["Firewall / EDR<br/>Cloudflare · pfSense · FortiGate · Palo Alto"]
  end

  subgraph B5["Trust boundary 5 — Inbound callbacks (untrusted network)"]
    CB["HMAC / bearer callback endpoint"]
  end

  UI -->|"HTTPS + Bearer"| API
  API --> AUTH
  AUTH --> ENGINE
  API --> APPROVAL
  ENGINE --> POLICY
  APPROVAL --> POLICY
  ENGINE -->|"same transaction"| OUTBOX
  OUTBOX --> WORKER
  SCHED --> OUTBOX
  WORKER --> POLICY
  WORKER -->|"approved + verified"| FW
  WORKER --> SH
  WORKER --> TI
  WORKER --> MSG
  WORKER --> CASE
  ENGINE --> PG
  APPROVAL --> PG
  WORKER --> PG
  ENGINE --> AUDIT
  APPROVAL --> AUDIT
  WORKER --> AUDIT
  API --> SECRETS
  CB -->|"verify signature, replay check"| ENGINE
  SH -.->|"result callback"| CB
  FW -.->|"result callback"| CB
```

### Trust-boundary rules

| Boundary | Untrusted input | Required control |
|---|---|---|
| Browser → API | JSON bodies, workflow definitions, reasons, targets | Pydantic validation, server-side policy, RBAC, audit actor from JWT only |
| API → worker | Outbox payloads | Payload hash, schema version, revalidation before destructive steps |
| Worker → external provider | Alert data, indicators | Egress allowlist, public-IP-only lookups, no secrets in URLs, no redirects |
| External provider → callback | HTTP body, headers | HMAC-SHA256 or scoped bearer, 5-minute timestamp window, replay table |
| DB → app | Stored definitions and results | Treat definitions as data, never `eval`; redact secrets on read |
| App → firewall | Target and action | Two-person approval, protected-asset check, time limit, verification |

### Component responsibilities

| Component | Responsibility | Must never do |
|---|---|---|
| API | Validate, authorize, enqueue, read state | Execute a destructive action inline |
| Engine | Interpret DSL, resolve variables, branch, retry | Trust `synthetic=false` from a client |
| Policy engine | Decide allow/deny/dry-run | Be bypassable by a workflow flag |
| Approval service | Collect two distinct human decisions | Let the requester approve their own action |
| Outbox worker | Claim work with `FOR UPDATE SKIP LOCKED`, call connectors, record results | Mark an action complete without a verified outcome |
| Scheduler | Cron triggers, approval expiry, block expiry | Fire a destructive action directly |
| Audit writer | Append hash-chained records | Update or delete an audit row |
| Connector | Speak to one provider, test connection | Log or return credentials |

---

## 4. Execution data flow

### 4.1 Alert → execution

```mermaid
sequenceDiagram
  autonumber
  participant D as Detection engine
  participant DB as PostgreSQL
  participant W as SOAR worker
  participant P as Policy engine
  participant C as Connector

  D->>DB: BEGIN; insert alert; insert soar_outbox(execution.start); COMMIT
  Note over D,DB: One transaction. Alert cannot exist without its outbox row.
  W->>DB: claim outbox row (FOR UPDATE SKIP LOCKED)
  W->>DB: load workflow version + execution
  W->>P: evaluate step
  alt synthetic OR global dry-run OR workflow dry-run
    P-->>W: dry_run=true
    W->>DB: record step/action status=dry_run
  else real destructive action
    P-->>W: require approval
    W->>DB: create 2 approval rows; execution=waiting_approval
  else non-destructive action
    W->>C: call connector with idempotency key
    C-->>W: accepted / result
    W->>DB: record accepted (not completed)
  end
```

### 4.2 Approval → resume

```mermaid
sequenceDiagram
  autonumber
  participant A1 as Approver 1
  participant A2 as Approver 2
  participant API as FastAPI
  participant DB as PostgreSQL
  participant W as Worker

  W->>DB: create approval level 1 and 2 (pending), execution=waiting_approval
  A1->>API: POST /approvals/{id}/approve
  API->>DB: verify role, distinct sub, not expired; mark approved
  A2->>API: POST /approvals/{id2}/approve
  API->>DB: verify distinct from requester AND approver 1
  API->>DB: insert outbox(execution.resume) in same transaction
  W->>DB: claim resume; re-run policy; execute destructive step
  W->>DB: status=accepted; schedule verification / expiry
```

### 4.3 Callback → verification

```mermaid
sequenceDiagram
  autonumber
  participant S as Shuffle / firewall
  participant CB as Callback endpoint
  participant DB as PostgreSQL
  participant V as Verifier

  S->>CB: POST result + HMAC + timestamp + delivery id
  CB->>DB: reject if signature bad, skew >5m, or delivery id seen
  CB->>DB: verify provider_ref matches the action
  CB->>DB: store accepted/running (never trust "completed" blindly)
  CB->>DB: insert outbox(action.verify)
  V->>S: read back block list / host state
  V->>DB: only then status=completed + verified_at
```

### 4.4 Expiry → rollback

Every block gets an `expires_at` (default 24 h, hard maximum `SOAR_MAX_BLOCK_HOURS`). A sweeper claims due actions and enqueues `action.expire`. The worker calls the firewall’s unblock action with idempotency key `expire:<request_id>`, verifies removal, and marks the original action `expired`. A manual unblock creates a new `soar_response_actions` row with `rollback_of_id` pointing at the original.

---

## 5. Workflow DSL

Workflows are stored as JSON (`YAML` accepted at import and normalized to JSON). Every execution pins an immutable `soar_workflow_versions` row, so editing a workflow never changes a running or historical run.

### 5.1 Shape

```json
{
  "schema_version": "1.0",
  "name": "High-severity brute force",
  "mode": "native",
  "trigger": {
    "type": "alert_created",
    "filters": { "min_level": 8, "rule_ids": [1001] }
  },
  "settings": {
    "dry_run": false,
    "max_duration_seconds": 3600,
    "require_approvals": 2
  },
  "steps": [
    {
      "id": "enrich_ip",
      "type": "enrich",
      "connector": "abuseipdb",
      "action": "check_ip",
      "params": { "ip": "$trigger.alert.source_ip" },
      "timeout_seconds": 15,
      "retries": { "max": 3, "backoff": "exponential", "base_seconds": 1 }
    },
    {
      "id": "notify_soc",
      "type": "notify",
      "connector": "slack",
      "action": "post_message",
      "params": {
        "channel": "#soc-alerts",
        "text": "Brute force from $trigger.alert.source_ip (score $steps.enrich_ip.output.confidence)"
      }
    },
    {
      "id": "approve_block",
      "type": "wait_for_approval",
      "params": {
        "action": "block_ip",
        "target": "$trigger.alert.source_ip",
        "reason": "$trigger.alert.description",
        "approvals_required": 2,
        "expires_in": "30m"
      }
    },
    {
      "id": "block",
      "type": "block_ip",
      "connector": "cloudflare",
      "params": {
        "ip": "$trigger.alert.source_ip",
        "duration_hours": 24,
        "reason": "$trigger.alert.description"
      },
      "when": "$steps.approve_block.decision == 'approved'",
      "on_error": "rollback_and_notify"
    },
    {
      "id": "confirm",
      "type": "callback",
      "params": {
        "expect": "block_verified",
        "timeout_seconds": 300
      }
    }
  ],
  "error_handlers": [
    {
      "id": "rollback_and_notify",
      "on": "step_failed",
      "steps": [
        { "id": "unblock", "type": "callback", "params": { "action": "unblock_ip" } },
        { "id": "notify_failure", "type": "notify", "connector": "slack", "action": "post_message" }
      ]
    }
  ]
}
```

### 5.2 Step types

| Type | Purpose | Destructive? | Default behaviour |
|---|---|---|---|
| `enrich` | AbuseIPDB / VirusTotal / internal lookup | No | Public indicators only; skip if disabled |
| `notify` | Slack / email | No | Allowed in dry-run with `[DRY RUN]` prefix |
| `create_case` | Write the existing `cases` table | No | Allowed in dry-run as a simulated result |
| `block_ip` | Firewall block | **Yes** | Approval + 24 h TTL + verification |
| `isolate_host` | EDR/firewall isolation | **Yes** | Approval + protected-agent check |
| `http_request` | Generic HTTP with allowlisted host | Maybe | Deny by default; no redirects |
| `run_script` | Signed, allowlisted script | **Yes** | Disabled unless admin enables the sandbox |
| `wait_for_approval` | Human gate | No (gate) | 2 distinct approvers for destructive actions |
| `callback` | Wait for/emit a signed callback | No | Timeout + verification |

### 5.3 Variables and expressions

No Python `eval`. The native engine resolver supports only:

- `$trigger.*` — the original trigger payload (alert, webhook body, manual input).
- `$exec.*` — execution id, request id, dry_run, synthetic, actor.
- `$steps.<step_id>.output.*` — a completed step’s output; the older
  `$<step_id>.output.*` form remains accepted for saved workflows.
- `$steps.<step_id>.status`, `$steps.<step_id>.decision`.

Allowed operators in `when`: `==`, `!=`, `<`, `<=`, `>`, `>=`, `in`, `not in`, `and`, `or`, `not`, and parentheses. Missing paths resolve to `null`; a type mismatch fails the step closed. String length and step count are capped.

### 5.4 Execution semantics

- Steps run in order unless `on_success` or `on_error` selects a later step.
  Branches only move forward, so workflow loops are rejected.
- A step can define `when`; false means `skipped`. The editor supports common
  comparisons and exposes trigger, execution, and prior-step outputs.
- `on_success` chooses the next step id. `on_error` accepts `fail` (default),
  `continue` (continue with the next ordinary step), or a later step id.
- Nested `error_handlers`, loop nodes, cron scheduling, and branch joins remain
  future engine work.
- `error_handlers` is a list of named groups; each group has `id`, `on` (`step_failed`, `timeout`, `approval_denied`, `callback_timeout`), and its own `steps`.
- Per-step timeout and retry policy; retries use exponential backoff with jitter and a maximum.
- The whole execution has `max_duration_seconds` (default 1 h, hard cap 24 h).
- Every attempt is a `soar_step_runs` row with a unique `(execution_id, step_id, attempt)`.
- Idempotency: `execution.request_id` is unique; `soar_step_runs.idempotency_key` is unique; outbox `idempotency_key` is unique; provider calls carry `Idempotency-Key`.

---

## 6. State models

### 6.1 Response action lifecycle

```mermaid
stateDiagram-v2
  [*] --> requested
  requested --> accepted: provider accepted
  requested --> denied: approval denied
  requested --> rejected: policy rejected
  requested --> dry_run: synthetic / dry-run
  accepted --> running: provider started
  running --> completed: verified final state
  running --> failed: provider/verification failure
  accepted --> failed: provider failure
  requested --> expired: approval/action TTL
  accepted --> expired: block TTL / rollback
  running --> expired: block TTL / rollback
  completed --> [*]
  failed --> [*]
  denied --> [*]
  rejected --> [*]
  dry_run --> [*]
  expired --> [*]
```

Rules:

- `accepted` means “the provider acknowledged”, not “the control changed”.
- `completed` requires a verification result (`verified_at` set) or explicit provider evidence that the target state changed.
- `dry_run` is terminal and never calls a destructive connector.
- `expired` is terminal for the original action; a rollback is a separate action row.

### 6.2 Execution lifecycle

`queued → running → waiting_approval → running → completed | failed | denied | rejected | expired | cancelled`

A `dry_run` execution ends with `dry_run` and is excluded from MTTD/MTTR metrics.

### 6.3 Approval lifecycle

`pending → approved | denied | expired | cancelled`

Two levels are created for destructive actions. Level 2 must be decided by a different human than level 1 and than the requester.

---

## 7. Safety controls (the critical path)

The policy engine runs in two places:

1. **At enqueue** — reject obviously invalid requests before they occupy the queue.
2. **Immediately before every destructive step** — closes the time-of-check/time-of-use gap and revalidates the pinned target and approvals.

Order of checks (all fail closed):

| # | Check | Failure result |
|---|---|---|
| 1 | Global kill switch / pause | `denied`, 409 |
| 2 | Synthetic inheritance | forces `dry_run=true`; cannot be overridden |
| 3 | Global / workflow / step dry-run | forces simulation |
| 4 | Step type allowed by deployment policy | `rejected` |
| 5 | Target canonicalization (IP or hostname) | `rejected`, 422 |
| 6 | Private, loopback, link-local, multicast, reserved, unspecified | `rejected` (non-test) |
| 7 | Documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) | `rejected` unless synthetic/test mode |
| 8 | Protected asset table: gateway, DNS, DC, analyst IP, CIDR, agent | `rejected` |
| 9 | Provenance: IP appears in an alert; host has a registered agent | `rejected` |
| 10 | Reason length ≥ 10 after trimming | `rejected`, 422 |
| 11 | Two distinct approvals still valid and unconsumed | `denied` |
| 12 | Rate limit for action/target/actor | `denied`, 429 |
| 13 | Duration within `SOAR_MAX_BLOCK_HOURS` | `rejected` |
| 14 | Connector enabled and test passed | `rejected`/`failed` |

Additional safeguards:

- **Self-protection:** the firewall management IP, the app server IP, and `SOAR_PROTECTED_CIDRS` are always protected and cannot be removed from the UI.
- **No UI trust:** `synthetic`, `dry_run`, `approved_by`, and `role` are derived from the database/JWT, never from the request body.
- **Approval binding:** the approval stores a `payload_hash` of action + target + reason + execution; changing any of them invalidates the approval.
- **Kill switch:** `soar_settings.automation_paused`; checked at enqueue and before each destructive step. It does not stop already-running read-only enrichment, but does stop all response calls.
- **Rate limits:** atomic `INSERT ... ON CONFLICT DO UPDATE ... RETURNING count` in PostgreSQL; no per-process counters.
- **Secrets:** Fernet ciphertext with a versioned key; redaction filter on logs and audit payloads; API schemas have no secret fields on read.

### Synthetic and protected proof tests (must exist before release)

1. Synthetic alert + approved block step → firewall connector call count is **0**, action status is `dry_run`.
2. Protected IP + approved block step → status `rejected`, connector call count **0**.
3. Client sends `synthetic=false` for a synthetic alert → still `dry_run`.
4. Client changes the target after approval → approval hash mismatch, `denied`.
5. Requester tries to approve their own action → 403.
6. Level 2 approver equals level 1 approver → 403.
7. Private / loopback / documentation IP in non-test mode → `rejected` before any provider call.
8. Replayed callback delivery → duplicate response, no second state transition.
9. Shuffle returns 202 → `accepted`, not `completed`; only verification sets `completed`.
10. Outbox worker crash after claim → message becomes claimable again after the lock timeout; no duplicate execution.

---

## 8. Shuffle interoperability

| Mode | Name | Behaviour | Completion source |
|---|---|---|---|
| A | `shuffle_webhook` | Forward the event to the configured Shuffle webhook with auth header and `Idempotency-Key`; retry queue in the outbox | Callback or poll |
| B | `shuffle_api` | `POST /api/v1/workflows/{id}/execute` with a scoped API key; poll execution status | Poll + callback |
| C | `native` | Run steps in the built-in engine | Local verification |

The mode is a column on `soar_workflows` and is pinned into `soar_workflow_versions`; a running execution uses the mode it started with.

### Guardrail for remote destructive actions

Modes A and B are **orchestration/forwarding** modes. A destructive action in a remote workflow still needs a local approval record before the event is forwarded, and the forwarded payload carries:

- `request_id`, `execution_id`, `workflow_id`, `mode`
- `synthetic`, `dry_run`, `approved_by`, `approval_ids`
- `action_token` (short-lived HMAC over action + target + expiry)
- `callback_url`, `schema_version: "soar.event.v1"`

The Shuffle workflow should call the callback with its real result. A remote provider that returns 202 is recorded as `accepted`. If a remote workflow performs destructive work without a local approval, that is an operational policy violation; Mode C is recommended for actions that must be gated by this system.

### Payload contract (Mode A)

```json
{
  "schema_version": "soar.event.v1",
  "request_id": "9f2c...",
  "execution_id": 1234,
  "workflow_id": 7,
  "mode": "shuffle_webhook",
  "trigger": { "type": "alert_created", "alert_id": 9821 },
  "alert": { "id": 9821, "level": 12, "source_ip": "198.51.100.23", "hostname": "WORKSTATION-07", "synthetic": false },
  "actor": { "sub": "...", "username": "analyst" },
  "reason": "Repeated failed logins from this address",
  "synthetic": false,
  "dry_run": false,
  "approved_by": ["approver-1", "approver-2"],
  "approval_ids": [41, 42],
  "action_token": "v1....",
  "callback_url": "https://soc.example.org/api/soar/callbacks/shuffle",
  "expires_at": "2026-10-31T12:00:00Z"
}
```

The existing `SHUFFLE_WEBHOOK_URL` / `SHUFFLE_WEBHOOK_TOKEN` settings remain valid for Mode A.

---

## 9. API surface

All routes are under `/api/soar` and require OIDC unless noted.

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET/POST | `/workflows` | viewer / analyst+ | List, create |
| GET/PATCH/DELETE | `/workflows/{id}` | viewer / analyst+ / admin | Inspect, edit, archive |
| POST | `/workflows/{id}/validate` | analyst+ | Validate DSL without saving |
| POST | `/workflows/{id}/versions` | analyst+ | Publish an immutable version |
| POST | `/workflows/{id}/run` | analyst+ | Manual trigger |
| GET | `/executions` | viewer | Filter by workflow, status, synthetic, date |
| GET | `/executions/{id}` | viewer | Detail + steps |
| GET | `/executions/{id}/timeline` | viewer | Timeline events |
| POST | `/executions/{id}/rerun` | analyst+ | Re-run failed execution |
| GET | `/approvals` | approver+ | Pending inbox |
| POST | `/approvals/{id}/approve` | approver+ | Approve one level |
| POST | `/approvals/{id}/deny` | approver+ | Deny |
| GET/POST | `/connectors` | admin | List (secrets omitted), create |
| PATCH/DELETE | `/connectors/{id}` | admin | Update / delete |
| POST | `/connectors/{id}/test` | admin | Test connection |
| POST | `/callbacks/{provider}` | signature/bearer | Provider result |
| POST | `/webhooks/{workflow_id}` | signature | Inbound trigger |
| POST | `/controls/pause`, `/controls/resume` | admin | Kill switch |
| GET | `/controls` | viewer | Current safety state |
| GET | `/metrics` | viewer | MTTD/MTTR/success rate, synthetic excluded |
| GET | `/health` | viewer | Outbox lag, worker, approvals, connectors |

Error envelope (backward compatible with the current `{"error": "..."}` shape):

```json
{
  "error": "Target is a protected asset",
  "code": "soar_protected_asset",
  "request_id": "9f2c...",
  "details": { "target": "192.0.2.1" }
}
```

Input rules: `extra="forbid"`, bounded strings, canonical IPs, reason ≥ 10, definition size cap (e.g. 256 KiB), step count cap (e.g. 50), no unknown step types.

---

## 10. UI plan

Replace the stub `frontend/src/pages/Soar.jsx` with a tabbed page:

1. **Workflows** — list, enable/disable, mode badge (A/B/C), last run, success rate.
2. **Editor** — ordered step cards with type-specific fields, branch/error-handler selection, live JSON preview, server validation, version publish. A node canvas is optional; the step editor is the required deliverable.
3. **Executions** — filterable list; timeline view; per-step input/output with secrets redacted; raw debug view; re-run failed.
4. **Approvals inbox** — pending count, requester, action, target, reason, payload hash, expiry, level 1/2 progress, approve/deny with comment.
5. **Connectors** — cards per connector, enabled toggle, test connection, write-only secret fields, “last tested” status.
6. **Controls** — global pause/resume, global dry-run, protected assets, rate limits.

Entity 360 changes:

- Fetch `/api/soar/actions?target=<entity>` and show the real lifecycle chip: `requested`, `accepted`, `running`, `completed`, `failed`, `denied`, `rejected`, `dry_run`, `expired`.
- Show expiry, provider reference, approval state, and a “Verify now” action.
- Replace the current “sent to Shuffle” language with the action status and a link to the execution timeline.
- Keep the existing reason + `EXECUTE` dialog as the first confirmation; it now creates an execution with an approval gate rather than calling Shuffle directly.

---

## 11. Proposed project structure

```text
backend/
  app/
    models/
      database_models.py          # existing + extended workflow/execution columns
      soar_models.py              # new SOAR tables
    soar/
      __init__.py
      config.py                   # env-backed settings + hard caps
      dsl.py                      # Pydantic workflow schema
      expressions.py              # safe $variable resolver
      engine/
        executor.py               # step dispatch, branching, retries
        state.py                  # CAS state transitions
        idempotency.py
      safety/
        policy.py                 # ordered policy pipeline
        targets.py                # IP/host canonicalization + ranges
        protected_assets.py
        approvals.py
        rate_limits.py
        kill_switch.py
        dry_run.py
      connectors/
        base.py                   # Connector protocol + ActionSpec
        registry.py
        secrets.py                # Fernet + key versions + redaction
        abuseipdb.py
        slack.py
        cloudflare.py             # example firewall connector
        shuffle.py                # Mode A + B
        virustotal.py
        jira.py
        generic_http.py
      queue/
        outbox.py                 # enqueue + claim + complete
        worker.py                 # python -m app.soar.worker
        scheduler.py              # cron + expiry sweep
      services/
        workflows.py
        executions.py
        response_actions.py
        callbacks.py
        metrics.py
        audit.py                  # hash chain writer
      api/
        routes.py                 # /api/soar/*
        schemas.py
        deps.py                   # require_viewer/analyst/approver/admin
  migrations/versions/
    b7c4e9a12f30_soar_core.py
  tests/soar/
    test_dsl.py
    test_expressions.py
    test_policy_synthetic.py
    test_policy_targets.py
    test_approvals.py
    test_outbox.py
    test_callbacks.py
    test_connectors.py
    test_api_soar.py

frontend/src/
  pages/soar/
    SoarPage.jsx
    WorkflowsPage.jsx
    WorkflowEditor.jsx
    ExecutionsPage.jsx
    ExecutionTimeline.jsx
    ApprovalsPage.jsx
    ConnectorsPage.jsx
    ControlsPage.jsx
  components/soar/
    StatusChip.jsx
    StepCard.jsx
    ApprovalDialog.jsx
    ActionLifecycle.jsx
  hooks/useSoar.js

examples/workflows/
  high-severity-brute-force.json
  synthetic-full-dry-run.json
  malware-host-isolation.json

docs/soar/
  ARCHITECTURE.md
  SCHEMA.md
  SHUFFLE_SETUP.md
  THREAT_MODEL.md
  DEPLOYMENT.md
```

### Dependencies

| Dependency | Why | Status |
|---|---|---|
| `cryptography` (Fernet) | Encrypt connector secrets at rest | Already installed via `PyJWT[crypto]`; add it explicitly to `pyproject.toml` |
| `croniter` | Cron schedule calculation | Small, well-supported; add in Phase 1 |
| `httpx` | Provider HTTP with timeouts, no redirects | Already used |
| `ruamel.yaml` | YAML import | Already used |
| `pydantic` | DSL and API validation | Already used |
| `pytest` + `httpx` | Tests | Already used |

No workflow-expression library, no Celery, no Kafka, no new database.

---

## 12. Delivery phases and acceptance gates

### Phase 0 — Architecture + schema (this proposal)

- Architecture, trust boundaries, DSL, state models, API plan.
- Alembic migration `b7c4e9a12f30_soar_core.py` verified up/down on PostgreSQL.
- SQLAlchemy models registered with Alembic.
- Three draft workflow definitions in `examples/workflows/` (finalized in Phase 5).
- **Gate:** your approval of this document. The five implementation decisions are confirmed in §15.

### Phase 1 — Engine + durable queue

- DSL validation, expression resolver, execution/step state machine.
- Transactional outbox, worker, retries/backoff, idempotency.
- Alert-created integration in `save_alert` / `persist_queue_message`.
- Unit tests for DSL, expressions, retries, idempotency, outbox recovery.
- **Gate:** alert creates exactly one execution; worker crash loses nothing.

### Phase 2 — Connectors + secrets

- Connector protocol, registry, secret encryption/redaction, test-connection.
- AbuseIPDB, Slack, Cloudflare (firewall), Shuffle A/B, generic HTTP.
- Fake-provider tests; no network in unit tests.
- **Gate:** secrets never appear in logs, API responses, or audit payloads.

### Phase 3 — Safety + approvals + expiry

- Policy pipeline, protected assets, rate limits, kill switch, global dry-run.
- Two-person approval, expiry sweeper, verification, rollback/unblock.
- The ten proof tests in §7.
- **Gate:** synthetic/protected cannot reach a destructive connector under any request shape.

### Phase 4 — API + UI

- All routes, OpenAPI, error envelope, callback endpoint.
- Workflow list/editor, execution timeline, approvals inbox, connectors, controls.
- Entity 360 real-status integration.
- **Gate:** an analyst can complete alert → enrich → approve → block → verify from the UI.

### Phase 5 — Shuffle guide + deployment + threat model

- Finalize the three example workflows already drafted in `examples/workflows/`.
- Shuffle Mode A/B setup guide matching the payload contract.
- Docker Compose worker service, env reference, least-privilege DB roles.
- Final threat model and runbook.
- **Gate:** end-to-end demo with synthetic alert and one real block in a lab.

---

## 13. Threat model (summary)

| Risk | Impact | Mitigation |
|---|---|---|
| SSRF via generic HTTP / callback URL | Access to internal services or cloud metadata | HTTPS-only, host allowlist, deny link-local/metadata, no redirects, egress proxy |
| Secret leakage in logs/API | Credential compromise | Fernet at rest, write-only schemas, redaction filter, never log headers/body of auth calls |
| Workflow injection via alert fields | Arbitrary action parameters | Treat fields as data, safe resolver (no `eval`), length caps, target revalidation |
| Forged/replayed callback | False completion or duplicate action | HMAC + timestamp + delivery-id uniqueness, provider-ref match, idempotent transitions |
| Approval bypass / collusion | Unauthorized destructive action | Requester cannot approve, two distinct approvers, payload hash binding, server-side recheck |
| TOCTOU target change | Approve benign target, execute another | Pin target + payload hash; revalidate immediately before connector call |
| Duplicate execution | Double block or double isolate | Unique request/step/outbox keys, provider idempotency headers, state CAS |
| Queue loss | Missed response | Transactional outbox, `SKIP LOCKED`, retries, dead-letter state, lag alert |
| Worker crash mid-call | Unknown provider state | `accepted/running` remains; verification/read-back before `completed` |
| Rogue `run_script` | Code execution on worker | Disabled by default, signed allowlist, no shell, no network, CPU/memory/time limits, separate sandbox |
| Compromised Shuffle | Malicious callbacks or remote actions | Scoped token, outbound-only webhook, verify callbacks, verify final state, no trust in 202 |
| Internal indicator exfiltration | Leak of internal network data | Public-IP-only external lookups, connector-level guard, egress logs |
| Audit tampering | Loss of accountability | Append-only trigger, hash chain, separate DB role, periodic WORM export |
| Firewall lockout | SOC loses management access | Protected management IPs, test connection, dry-run, two approvals, TTL, rollback |
| Rate-limit bypass with multiple workers | Control-plane overload | Atomic PostgreSQL counters, not per-process |
| Workflow loops / runaway cost | DoS, alert fatigue | Max steps, max duration, branch depth cap, rate limits, concurrency caps |
| Supply-chain compromise | Backdoor | Pin versions, minimal dependencies, lockfile review |

Full STRIDE table and residual risks will be delivered in `docs/soar/THREAT_MODEL.md` in Phase 5.

---

## 14. Deployment and configuration (preview)

New environment variables:

```dotenv
# Master key for connector secrets. Base64 32-byte Fernet key.
SOAR_SECRET_KEY=
# Optional previous key for rotation (comma-separated key_id:key).
SOAR_SECRET_KEYS=
# Global defaults. Keep dry-run on until the lab is validated.
SOAR_GLOBAL_DRY_RUN=true
SOAR_AUTOMATION_ENABLED=true
# Callback / webhook verification.
SOAR_CALLBACK_BASE_URL=https://soc.example.org
SOAR_WEBHOOK_HMAC_SECRET=
SOAR_CALLBACK_MAX_SKEW_SECONDS=300
# Hard safety caps.
SOAR_MAX_BLOCK_HOURS=24
SOAR_APPROVAL_TTL_MINUTES=30
SOAR_MAX_STEPS=50
SOAR_MAX_DEFINITION_BYTES=262144
SOAR_MAX_EXECUTION_SECONDS=3600
# Worker.
SOAR_WORKER_POLL_SECONDS=2
SOAR_WORKER_CONCURRENCY=2
SOAR_OUTBOX_LOCK_SECONDS=60
# Protected infrastructure (comma-separated CIDRs/IPs/hostnames).
SOAR_PROTECTED_CIDRS=
SOAR_PROTECTED_HOSTNAMES=
# Connector egress allowlist for generic HTTP.
SOAR_HTTP_ALLOWED_HOSTS=
```

Docker Compose (Phase 5) adds:

```yaml
soar-worker:
  build: ./backend
  command: ["python", "-m", "app.soar.worker"]
  env_file: ./backend/.env
  depends_on:
    postgres:
      condition: service_healthy
  restart: unless-stopped
```

The API, worker, and scheduler share the same image and database. Migrations run once as a release job (`alembic upgrade head`), never from every worker.

Runbook essentials:

- Pause automation: `POST /api/soar/controls/pause` (admin) — immediate, audited.
- Drain queue: stop workers, inspect `soar_outbox` where `status != 'completed'`.
- Recover a stuck action: inspect `soar_step_runs`, callback deliveries, then `POST /api/soar/executions/{id}/rerun`.
- Expire a block early: create a rollback action; verify the firewall state.

---

## 15. Confirmed decisions (2026-10-30)

These choices are now fixed for the implementation phases.

1. **Firewall connector:** **Cloudflare** first (REST, scoped API token, easy to reverse, no SSH). The connector interface stays vendor-neutral; pfSense/FortiGate/Palo Alto can be added later.
2. **Durable queue:** **PostgreSQL transactional outbox**. Redis remains for ingestion only; no dual write on the response path.
3. **Identity:** **extend the existing Keycloak realm** with `viewer`, `analyst`, `approver`, and `admin`. OIDC remains the only authentication path; no local break-glass account in the first release.
4. **Approval policy:** **two distinct humans**. The requester cannot approve; level 2 must differ from level 1; approvals expire after 30 minutes; blocks default to 24 hours with automatic rollback. The database check constraint and the service both enforce the requester/approver separation.
5. **Legacy path:** **wrap `/response-actions` as a compatibility endpoint** that creates an audited execution and approval gate. All new UI traffic uses `/api/soar`; there is one safety model and one audit trail.

---

## 16. What “done” looks like

- An alert creates exactly one execution, even under worker crashes and retries.
- A high-severity brute-force alert enriches, notifies, waits for two approvers, blocks for 24 hours, verifies the block, and records the full timeline.
- A synthetic alert runs the same workflow with every destructive step simulated and `dry_run` recorded.
- A protected IP or host is rejected even if the UI says it is approved.
- Entity 360 shows `accepted`, `running`, `completed`, `failed`, or `expired` — never a misleading “sent”.
- Shuffle can be used in Mode A or B without weakening the local approval and audit trail.
- The audit table cannot be updated or deleted by the application role.
