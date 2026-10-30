# Local Keycloak setup

The Compose stack includes a development-only Keycloak instance. It binds to
`127.0.0.1:8081` and imports the checked-in `cybercore` realm on first startup.
The realm configures a public OIDC client for the Vite app, PKCE-compatible
authorization code flow, the `analyst` and `admin` realm roles, and the
`cybercore-api` token audience.

## Start it

From the repository root, create a local-only bootstrap admin password file.
This PowerShell example creates a random 32-byte hexadecimal password and
keeps it in the git-ignored `.env.keycloak` file:

```powershell
$rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
$bytes = New-Object byte[] 32
$rng.GetBytes($bytes)
$password = ([BitConverter]::ToString($bytes) -replace "-", "").ToLowerInvariant()
$rng.Dispose()
Set-Content -Path ".env.keycloak" -Value @(
    "KC_BOOTSTRAP_ADMIN_USERNAME=admin"
    "KC_BOOTSTRAP_ADMIN_PASSWORD=$password"
) -Encoding ascii
docker compose --profile identity up -d keycloak
```

Open the administration console at <http://localhost:8081/admin/> and sign in
with username `admin` and the password stored in `.env.keycloak`. Do not share
or commit this file.

The realm is available at
<http://localhost:8081/realms/cybercore/.well-known/openid-configuration>.
Its client ID is `cybercore-web`; the registered development redirect URI is
`http://localhost:5173/*` (also `http://127.0.0.1:5173/*`), and the matching
web origins are registered.
There is deliberately no browser client secret. Create local test users in the
Admin Console with a username, email, first name, and last name; set a
non-temporary password and assign the `analyst` or `admin` realm role.

The React app uses the authorization-code flow with PKCE S256 and redirects to
Keycloak for sign-in. Its default configuration targets `localhost:8081`; it
can be overridden with `VITE_KEYCLOAK_URL`, `VITE_KEYCLOAK_REALM`, and
`VITE_KEYCLOAK_CLIENT_ID` in the frontend environment.

The backend validates RS256 access tokens against the realm's JWKS and checks
the exact issuer, expiry, and `cybercore-api` audience. Dashboard and detection
read/write endpoints require an `analyst` or `admin` realm role. Health/readiness
remain public; event ingestion still uses `SIEM_KEY`, and retained normalized
event reads still use `EVENT_READ_KEY`.

Configure the backend's `backend\.env` before starting it:

```dotenv
OIDC_ISSUER_URL=http://localhost:8081/realms/cybercore
OIDC_AUDIENCE=cybercore-api
```

Restart FastAPI after changing these values. The React app should be opened at `http://localhost:5173` or
`http://127.0.0.1:5173` so its redirect URI and origin match the imported
client configuration.

## Important limitations

- `start-dev`, the local admin credential, and the HTTP endpoints are for
  localhost development only. Do not expose this service to a network.
- The realm import is applied when the realm does not already exist. Changes
  made in the Admin Console are persisted in the `keycloakdata` volume; edits
  to the import JSON do not overwrite an existing realm.
- Analyst authentication and backend role validation are wired for this
  prototype. Identity-attributed audit history, fine-grained role permissions,
  and production hardening remain outstanding.
- Keycloak uses its own persistent Compose volume. Back up or deliberately
  remove that volume only when you intend to reset the local identity data.
