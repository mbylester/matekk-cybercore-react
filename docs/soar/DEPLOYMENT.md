# SOAR deployment notes

## Development stack

The repository Compose file provides PostgreSQL, Redis, Keycloak, OpenSearch,
and SeaweedFS. It also builds and runs the FastAPI backend and React frontend;
`backend/Dockerfile` and the frontend Dockerfile are checked in. Evidence routes
use the S3-compatible storage adapter when configured; credentials, bucket
policy, backup, and restore behavior still require deployment validation.

Use either the Compose application services or a host-run API process with the
same `backend/.env` configuration, not both on the same database and ports.
For host operation, set the PostgreSQL URL to the Compose host port:

```dotenv
DATABASE_URL=postgresql+psycopg://matekk:matekk@127.0.0.1:5433/cybercore
OIDC_ISSUER_URL=http://localhost:8081/realms/cybercore
OIDC_AUDIENCE=cybercore-api
SOAR_ENCRYPTION_KEY=<persistent Fernet key>
SOAR_CALLBACK_SECRET=<long random secret>
SOAR_PUBLIC_API_BASE_URL=https://<address-reachable-by-shuffle>
```

Apply database migrations once before starting a host-run API:

```powershell
Set-Location backend
python -m alembic upgrade heads
python -m uvicorn app.main:app --reload
```

The app lifespan starts the SOAR outbox worker and block-expiry loop. Do not
start multiple API processes in local development unless you intend to run
multiple workers; the PostgreSQL outbox uses row locks to coordinate them.

## Secret handling

- Keep `SOAR_ENCRYPTION_KEY`, `SOAR_CALLBACK_SECRET`, Shuffle tokens, and
  `DATABASE_URL` in a secret manager or a git-ignored local env file.
- Keep the same Fernet key for the lifetime of stored connector credentials;
  rotating it requires an explicit re-encryption procedure.
- Use HTTPS for non-loopback Shuffle URLs and for the public callback URL.
- Expose only the API routes needed by the SOC and trusted providers. The
  incoming webhook and callbacks use HMAC headers instead of OIDC.
- Configure an explicit backup and recovery policy for PostgreSQL, and monitor
  outbox rows reaching the `dead` state.

## Production deployment boundary

The checked-in Compose stack includes a backend Dockerfile and API/frontend
services for development, but it is not a complete production release pipeline.
A production rollout still needs a pinned and published backend image, a
separate release migration job, TLS termination, network egress controls,
managed secret storage, PostgreSQL backups, log shipping, and health
monitoring. Do not treat the local Compose passwords or development Keycloak
setup as production defaults.
