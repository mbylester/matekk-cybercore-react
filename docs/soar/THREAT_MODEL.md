# SOAR threat model

## Assets and trust boundaries

- **Assets:** analyst and provider credentials, detection data, workflow
  definitions, approval decisions, protected hosts/IPs, audit history, and
  firewall state.
- **Browser to API:** all user actions use OIDC; server-side authorization,
  request validation, target checks, and audit logging are authoritative.
- **API to database:** PostgreSQL persists workflows, the outbox, approvals,
  response actions, callback deliveries, protected assets, and hash-chained
  audit events.
- **API to Shuffle/connectors:** outbound calls use server-side credentials,
  bounded timeouts, no redirects, and the transactional outbox for retryable
  workflow dispatch.
- **Shuffle/provider to API:** callbacks and external webhook triggers are
  accepted only with HMAC signatures, recent timestamps, and unused delivery IDs.

## Threats and controls

| Threat | Impact | Current controls | Remaining limitation |
|---|---|---|---|
| Forged or replayed callback | False execution status or duplicate work | HMAC-SHA256 over the timestamp, delivery ID and raw body; 5-minute window; repeated delivery IDs refused across all signed routes; status transition checks; audit hash chain | The signature does not name the target route, so rows in `soar_webhook_deliveries` must be kept for at least 10 minutes; anyone holding the secret can sign new requests |
| Shuffle URL misconfiguration / SSRF | Backend makes requests to unintended hosts | HTTPS required off loopback, embedded credentials and redirects rejected | Environment configuration remains trusted; egress firewalling is still needed |
| Shuffle or connector credential leakage | Provider account compromise | Server-only env values; connector credentials encrypted in PostgreSQL; secrets omitted from responses/results | Operators must secure env files and logs |
| Synthetic event triggers a real response | Unintended block or isolation | Synthetic flag is authoritative for persisted alerts; external forwarding is suppressed in dry-run | Signed webhook senders must correctly mark synthetic payloads |
| Private or protected target is acted on | Network outage or self-lockout | Server revalidates IP/agent targets, protected asset list, caller IP, alert existence, rates, pause state, and approvals | Protected asset list must be maintained by administrators |
| Remote Shuffle workflow performs a destructive action | Remote firewall/EDR change bypasses local action lifecycle | Every live forward requires distinct CyberCore approval bound to the local definition, remote ID, and execution input; local declared `block_ip`/`isolate_host` remains rejected | Shuffle's remote graph is not introspected and can change after approval; keep remote workflows non-destructive and restrict remote editing |
| External HTTP request times out after provider accepted it | Duplicate or unknown remote execution | Outbox idempotency key and bounded retries; accepted is kept distinct from completed | Provider must honor idempotency; uncertain deliveries need operator review |
| Approval forgery or requester approves own action | Unauthorized response | OIDC roles, requester/approver subject separation, payload hash binding, expiry, immutable audit | Current approval model is one distinct approver; two-level approval is not implemented |
| Database/audit tampering | Loss of evidence | Hash-chained audit events and PostgreSQL immutability trigger | Production needs restricted database roles and external/WORM audit export |
| Worker outage or retry exhaustion | Missed automation | Transactional outbox, bounded retry/backoff, dead-letter status | Alerting and a staffed dead-letter runbook are deployment responsibilities |
| Runaway or unsafe script execution | Worker compromise | `run_script` is disabled; generic HTTP is disabled in this release | Sandbox and egress policy are required before enabling either |

## Operational rules

1. Keep global dry-run enabled until provider credentials, target protection,
   callback signing, and notification paths have been reviewed.
2. Use native mode for destructive response actions so CyberCore can validate
   the target, collect approval, and own rollback/expiry state.
3. Treat `accepted` as a provider acknowledgement only. Require a signed callback
   or verification before calling an action complete.
4. Keep Shuffle webhook and API workflows non-destructive and restrict who can
   edit them. CyberCore requires local approval before forwarding, but cannot
   inspect remote app graphs or detect changes to those graphs after approval.
5. Monitor failed/dead outbox messages, callback errors, approval expiry, and
   response-action expiry rollback results.
