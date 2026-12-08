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
