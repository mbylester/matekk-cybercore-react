# Local Keycloak setup

The Compose stack includes a development-only Keycloak instance. It binds to
`127.0.0.1:8081` and imports the checked-in `cybercore` realm on first startup.
The realm configures a public OIDC client for the Vite app, PKCE-compatible
authorization code flow, the `viewer`, `analyst`, `approver`, and `admin` realm
roles, and the `cybercore-api` token audience.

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
web origins are registered. Port 5174 is also allowed for Vite when 5173 is
already in use.
There is deliberately no browser client secret. Create local test users in the
Admin Console with a username, email, first name, and last name; set a
non-temporary password and assign a realm role. Use `viewer` for read-only
SOAR safety and response-action views, `analyst` for analyst operations,
`approver` for approval decisions, and `admin` for safety controls, protected
asset changes, and identity administration. Admins also pass approver checks.

The React app uses the authorization-code flow with PKCE S256 and redirects to
Keycloak for sign-in. Its default configuration targets `localhost:8081`; it
can be overridden with `VITE_KEYCLOAK_URL`, `VITE_KEYCLOAK_REALM`, and
`VITE_KEYCLOAK_CLIENT_ID` in the frontend environment.

The backend validates RS256 access tokens against the realm's JWKS and checks
the exact issuer, expiry, and `cybercore-api` audience. Dashboard and detection
read/write endpoints require an `analyst` or `admin` realm role. SOAR approval
decisions require `approver` or `admin`; destructive response actions pass
server-side target checks and human approval. Health/readiness remain public;
event ingestion still uses `SIEM_KEY`, and retained normalized event reads still
use `EVENT_READ_KEY`.

Configure the backend's `backend\.env` before starting it:

```dotenv
OIDC_ISSUER_URL=http://localhost:8081/realms/cybercore
OIDC_AUDIENCE=cybercore-api
```

Restart FastAPI after changing these values. Open the React app at
`http://localhost:5173` or `http://127.0.0.1:5173`. If Vite selects port 5174
because 5173 is occupied, use `http://localhost:5174` or
`http://127.0.0.1:5174`; these redirect URIs and origins are allowed too.

## Important limitations

- `start-dev`, the local admin credential, and the HTTP endpoints are for
  localhost development only. Do not expose this service to a network.
- The realm import is applied when the realm does not already exist. Changes
  made in the Admin Console are persisted in the `keycloakdata` volume; edits
  to the import JSON do not overwrite an existing realm.
- If Keycloak was already initialized, add any newly needed Vite origin to the
  active `cybercore-web` client in Admin Console → realm `cybercore` → Clients
  → `cybercore-web` → **Valid redirect URIs** and **Web origins**. The checked-in
  realm file only seeds a new Keycloak volume.
- The realm import also does not add roles to an already initialized realm. For
  an existing `cybercore` realm, create the `viewer` and `approver` realm roles
  in Admin Console → **Realm roles**, then assign them to the intended users.
- Analyst authentication, role checks, and identity-attributed SOAR audit
  history are wired for this prototype. Production hardening remains
  outstanding.
- Keycloak uses its own persistent Compose volume. Back up or deliberately
  remove that volume only when you intend to reset the local identity data.
