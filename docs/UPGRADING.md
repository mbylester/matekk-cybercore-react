# Upgrading

## Required local Compose credentials

The Compose files no longer supply built-in credentials. Before starting the
base stack, copy `.env.example` to the ignored repository-root `.env` and set
unique values for:

- `POSTGRES_USER` and `POSTGRES_PASSWORD`
- `EVIDENCE_S3_ACCESS_KEY` and `EVIDENCE_S3_SECRET_KEY`
- `EVIDENCE_S3_BOOTSTRAP_ACCESS_KEY` and
  `EVIDENCE_S3_BOOTSTRAP_SECRET_KEY`
- `METRICS_TOKEN`

The optional monitoring overlay additionally requires
`GRAFANA_ADMIN_PASSWORD`. The optional lab compose file requires
`LAB_POSTGRES_USER`, `LAB_POSTGRES_PASSWORD`, `LAB_SIEM_KEY`, and the evidence
and metrics credentials above. The Phase 6 replay compose file requires
`PHASE6_DB_USER`, `PHASE6_DB_PASSWORD`, and `CYBERCORE_REPLAY_API_KEY`.
Only set credentials for optional services you actually enable.

Use URL-safe values for database usernames and passwords embedded in
`DATABASE_URL`. Do not reuse credentials across services. For a host-run API,
set the evidence app identity in `backend/.env` as well. `/metrics` returns
HTTP 503 and logs a warning if `METRICS_TOKEN` is unset; it has no loopback
exception.

Compose generates the SeaweedFS S3 configuration into a named volume from the
four required evidence credentials. If rotating those keys, update the ignored
`.env` and recreate the config-init and SeaweedFS services so the mounted
configuration is regenerated and loaded.

These configuration changes do not require a database migration. No migration
was created or applied as part of this credential-hardening work, and the
development database was not modified.

Previously committed development defaults remain in Git history. If this
repository has been shared or made public, rotate any historical credentials
that may have been used and review access logs; removing a value from the
current tree does not invalidate it.

## Signed SOAR callbacks and webhooks

Requests to `/api/soar/callbacks/*` and `/api/soar/webhooks/{workflow_id}` must
now send `X-SOAR-Timestamp` and sign the timestamp and delivery ID with the body.
Requests signed the old way, over the body only, are refused with HTTP 401. There
is no transition period: update every sender when the API is deployed, and check
that their clocks are synchronized. `SOAR_CALLBACK_SECRET` does not change.

A repeated delivery ID now returns HTTP 409 instead of a success response. See
[Signing requests to CyberCore](soar/SHUFFLE_INTEGRATION.md#signing-requests-to-cybercore)
for the format and an example.

## Visitor addresses behind a proxy

The API now takes the visitor address from the right of `X-Forwarded-For`,
skipping addresses in `TRUSTED_PROXY_CIDRS`, and the UI container replaces the
header instead of appending to it.

If you run your own proxy in front of the UI container, copy the `/api/` location
from [`deploy/nginx/central-agent.conf.example`](../deploy/nginx/central-agent.conf.example)
before updating. Without it, all users share one address, so one user's failed
logins lock everyone out. The Compose `secure-edge` profile needs no change.

## Existing PostgreSQL volumes

`POSTGRES_USER` and `POSTGRES_PASSWORD` initialize a new PostgreSQL data
directory; changing those environment values does not change the credentials
stored in an existing `pgdata` volume. In an isolated verification stack, the
original password continued to authenticate after recreating the container
with a different password, while the changed password was rejected.

For an existing deployment, either keep the original `POSTGRES_USER` and
`POSTGRES_PASSWORD` values, or deliberately rotate the database role password:
connect using the current credentials, run
`ALTER ROLE "<existing-role>" WITH PASSWORD '<new-password>';` with the actual
role and a safely SQL-quoted password, then update `POSTGRES_PASSWORD` and the
dependent `DATABASE_URL` settings and recreate the dependent services. If the
role name also changes, rename the role deliberately before updating those
settings. Recreating the data volume is an alternative only when its data is
backed up and intentionally disposable; it destroys the database contents.
Credential rotation is a separate, deliberate operation, not an ordinary
Compose environment update.

## Administration write coordination

Admin role and enabled-state writes are serialized around their Keycloak
read/modify operations using a PostgreSQL row lock, shared by API processes
that use the same database. A process-local lock also serializes threads when
using SQLite, where `SELECT FOR UPDATE` is not effective. This does not form a
distributed transaction with Keycloak: role changes made outside this API
(for example, in the Keycloak console or by another service) do not take the
database lock and can race the last-admin check.

The admin API limit is 120 requests per client per 60-second window per API
process. It is not a deployment-wide limit; multiple workers each maintain
their own counter.
