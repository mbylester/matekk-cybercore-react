# SOAR connector phase

## Built-in connectors

| Type | Actions | Credentials | Configuration |
|---|---|---|---|
| `abuseipdb` | `lookup_ip` | `api_key` | none |
| `slack` | `send_message` | `bot_token` | optional default `channel` |
| `cloudflare_firewall` | `block_ip`, `unblock_ip`, `verify_ip` | `api_token` | `account_id`, `list_id` |

Each plugin declares its credentials, configuration fields, action parameters,
and connection test. Connector definitions are exposed at
`GET /api/soar/connectors/catalog`. Saved instances are listed at
`GET /api/soar/connectors`; administrators create or update instances with
`PUT /api/soar/connectors/{name}` and test them with
`POST /api/soar/connectors/{name}/test`.

Set `SOAR_ENCRYPTION_KEY` to a persistent Fernet key before writing credentials.
Generate it once with `cryptography.fernet.Fernet.generate_key()` and store it in
the deployment secret manager. Keep the same key across restarts and backups;
changing it without re-encrypting credentials makes saved secrets unavailable.
For local Windows development, generate a key from the repository root with
`..\\.venv\\Scripts\\python.exe -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`,
copy the output into `SOAR_ENCRYPTION_KEY` in `backend\\.env`, and restart
FastAPI. The value must be exactly the generated URL-safe base64 key, without
extra quotes or a placeholder. If the process environment also defines
`SOAR_ENCRYPTION_KEY`, update that value too because environment variables take
precedence over `backend\\.env`.
Connector credentials are encrypted before database storage and are never
included in connector list or write responses. Only an admin can write or test
credentials; analysts can inspect the action catalog and saved non-secret
configuration.

AbuseIPDB and Cloudflare plugins reject private, loopback, reserved, and
documentation IP addresses before making a provider request. The Cloudflare
plugin uses account IP lists. A successful list mutation returns `accepted`
with the provider operation ID because Cloudflare applies list changes
asynchronously; it does not claim completion before a later verification.
Cloudflare documents [token verification](https://developers.cloudflare.com/api/resources/user/subresources/tokens/methods/verify/),
[creating list items](https://developers.cloudflare.com/api/resources/rules/subresources/lists/subresources/items/methods/create/),
and [deleting list items](https://developers.cloudflare.com/api/resources/rules/subresources/lists/subresources/items/methods/delete/).

The native engine maps `enrich` to AbuseIPDB `lookup_ip` and `notify` to Slack
`send_message`. `block_ip` uses the Cloudflare firewall connector after local
target checks and a separate approver's decision. `isolate_host` currently
fails closed because no agent isolation connector is configured. Direct
connector execution is not exposed as a public API.

Shuffle webhook and REST API modes are described in
[`SHUFFLE_INTEGRATION.md`](SHUFFLE_INTEGRATION.md). Remote forwarding is
outbox-backed and callbacks update the local execution state; destructive steps
must use native mode.
