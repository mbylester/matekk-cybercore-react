# Running CyberCore locally

This guide starts the repository's base Docker Compose stack on loopback.
Docker Compose reads required credentials from the ignored repository-root
`.env`; the API and migration service also load `backend/.env`.

## Prepare local settings

Keep the existing ignored env files; do not overwrite them if they already
exist. If a file is missing, copy its example and fill in the required local
values:

```powershell
if (-not (Test-Path .env)) {
    Copy-Item .env.example .env
}
if (-not (Test-Path backend/.env)) {
    Copy-Item backend/.env.example backend/.env
}
```

Set unique local values for `POSTGRES_USER`, `POSTGRES_PASSWORD`,
`EVIDENCE_S3_ACCESS_KEY`, `EVIDENCE_S3_SECRET_KEY`,
`EVIDENCE_S3_BOOTSTRAP_ACCESS_KEY`, `EVIDENCE_S3_BOOTSTRAP_SECRET_KEY`, and
`METRICS_TOKEN` in `.env`. Use URL-safe characters in the PostgreSQL
credentials. Keep these files untracked and do not paste their values into
logs, issues, or chat.

The base stack binds its published ports to loopback by default. Review
`API_BIND_ADDRESS` before changing it; do not expose development services to a
network unless that is intentional.

## Start the stack

From the repository root:

```powershell
docker compose config --quiet
docker compose up -d --build
docker compose ps
```

Compose runs the database migration and SeaweedFS configuration/bucket
initialization before the API becomes ready. The API listens at the configured `API_PORT` (`8001` in `.env.example`, or
`8000` if unset), the frontend at `FRONTEND_PORT` (default `5173`), and
SeaweedFS's S3 API at `SEAWEED_HOST_PORT` (default `8333`).

Check readiness and open the UI:

```powershell
Invoke-RestMethod http://127.0.0.1:8001/health
Invoke-RestMethod http://127.0.0.1:8001/api/ready
```

These URLs use the example `API_PORT=8001` and default frontend port. If
`API_PORT` or `FRONTEND_PORT` is changed in `.env`, use those published ports
instead.

To include the optional local Keycloak development service, configure
`.env.keycloak` from its example if needed, then run:

```powershell
docker compose --profile identity up -d keycloak
```

## Logs and shutdown

```powershell
docker compose logs --tail 100 api
docker compose logs --tail 100 evidence-s3-config-init evidence-bucket-init
docker compose down
```

`docker compose down` stops and removes the Compose containers and network but
preserves named data volumes. Do not use `docker compose down --volumes` as a
routine shutdown; that permanently deletes the local database and other
persisted service data.

PostgreSQL stores its initialized role credentials in the existing `pgdata`
volume. Changing `POSTGRES_PASSWORD` in `.env` does not rotate the password of
an already-initialized database. Continue using the current database
credential, or deliberately rotate the PostgreSQL role with `ALTER ROLE` while
connected using a valid administrator credential. Recreating the data volume
is a separate destructive reset, not a password-rotation shortcut.
