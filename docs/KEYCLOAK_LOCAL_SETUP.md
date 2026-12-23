# Local Keycloak setup

The Compose stack includes a development-only Keycloak instance. It binds to
`127.0.0.1:8081` and imports the checked-in `cybercore` realm on first startup.
The realm configures a public OIDC client for the Vite app, PKCE-compatible
authorization code flow, the `viewer`, `analyst`, `approver`, and `admin` realm
roles, and the `cybercore-api` token audience.

## Start it

From the repository root, create a local-only password file. This PowerShell
example creates three random 32-byte hexadecimal passwords and keeps them in
the git-ignored `.env.keycloak` file:

```powershell
$rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
function New-Password {
    $bytes = New-Object byte[] 32
    $rng.GetBytes($bytes)
    ([BitConverter]::ToString($bytes) -replace "-", "").ToLowerInvariant()
}
Set-Content -Path ".env.keycloak" -Value @(
    "KC_BOOTSTRAP_ADMIN_USERNAME=admin"
    "KC_BOOTSTRAP_ADMIN_PASSWORD=$(New-Password)"
    "CYBERCORE_ADMIN_INITIAL_PASSWORD=$(New-Password)"
    "CYBERCORE_ANALYST_INITIAL_PASSWORD=$(New-Password)"
) -Encoding ascii
$rng.Dispose()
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

Only `admin` sees every agent. Every other role sees the agents, events, alerts
and incidents of the agents it owns, so a user who owns no agent sees none. An
admin sets the owner when enrolling an agent, and can change it later under
Detection Center, in the agent's details. That needs the Keycloak directory
service account described below, because the new owner must be an enabled user. The change also moves the agent's
existing alerts, and reaches open live alert streams within a few seconds.

The realm import creates two `cybercore` users, `admin` and `analyst`. Their
first passwords come from `CYBERCORE_ADMIN_INITIAL_PASSWORD` and
`CYBERCORE_ANALYST_INITIAL_PASSWORD`, and Keycloak asks for a new one at first
sign-in. Keycloak refuses to start while either value is missing. This also
applies when the realm was imported earlier, so add both lines to an existing
`.env.keycloak` before you upgrade. `analyst` holds only the `analyst` role.

## Update a realm that was already imported

Earlier versions of the realm file contained fixed passwords for `admin` and
`analyst`, and gave `analyst` the `admin` role. Changing the file does not
change a realm that Keycloak has already imported. Those passwords are still
in the Git history, so replace them on every deployment that used the file.

`kcadm.sh` prompts for each password, so none ends up in your shell history.
Sign in with the master-realm administrator from `.env.keycloak`:

```powershell
docker compose --profile identity exec keycloak bash
```

Then run these commands in the container:

```bash
kc() { /opt/keycloak/bin/kcadm.sh "$@" --config /tmp/kcadm.config; }
kc config credentials --server http://localhost:8080/identity --realm master --user admin

# Remove the admin role from analyst, then check that only analyst is left.
kc remove-roles -r cybercore --uusername analyst --rolename admin
kc get-roles -r cybercore --uusername analyst

# Replace both published passwords. Each user picks a new one at next sign-in.
kc set-password -r cybercore --username admin --temporary
kc set-password -r cybercore --username analyst --temporary

# End every open session in the realm, then remove the saved console login.
kc create realms/cybercore/logout-all
rm /tmp/kcadm.config
```

`get-roles` may also list `default-roles-cybercore`, which is normal. Access
tokens that were already issued stay valid until they expire (5 minutes by
default). Before you remove the role, make sure another user you can sign in
as has `admin`. If you use the lab stack in `backend/lab`, drop `/identity`
from the server URL. Do not delete the `keycloakdata` volume to force a new
import, because that also deletes every other user and setting.

## Recover the Admin Console

The master-realm console administrator is separate from users in the
`cybercore` application realm. If the console rejects the admin password after
Keycloak has already initialized, changing the bootstrap environment does not
reset the password in the persistent `keycloakdata` volume. Recover access
without deleting that volume:

```powershell
docker compose stop keycloak
docker compose run --rm --no-deps keycloak bootstrap-admin user --no-prompt `
    --username cybercore-recovery --password:env KC_BOOTSTRAP_ADMIN_PASSWORD
docker compose --profile identity up -d keycloak
```

Sign in to the Admin Console with username `cybercore-recovery` and the
password in `.env.keycloak`. In the `master` realm, reset the existing `admin`
user's password to that value and make it non-temporary. Then delete the
`cybercore-recovery` user. This does not create or reset a `cybercore` app
account. Keep `.env.keycloak` private and do not remove the Keycloak volume.

The React app uses the authorization-code flow with PKCE S256 and redirects to
Keycloak for sign-in; there is no default analyst account. Its default
configuration targets `localhost:8081` so the token issuer matches
`OIDC_ISSUER_URL`, even when the app is opened at `127.0.0.1`. It can be
overridden with `VITE_KEYCLOAK_URL`, `VITE_KEYCLOAK_REALM`, and
`VITE_KEYCLOAK_CLIENT_ID` in the frontend environment. Demo authentication is
opt-in with `VITE_AUTH_MODE=demo` and must only be used with a backend
explicitly configured with `DEMO_AUTH=true` in an isolated local environment.
Backend demo authentication is disabled by default and cannot be enabled when
`DETECTION_ENVIRONMENT=prod`. The demo
identity is intentionally neutral by default; set
`VITE_DEMO_USERNAME=demo-user` and `VITE_DEMO_ROLES=analyst,admin` (or
matching backend `DEMO_AUTH_USERNAME` and `DEMO_AUTH_ROLES`) only when a local
prototype needs a privileged default user.

The backend validates RS256 access tokens against the realm's JWKS and checks
the exact issuer, expiry, and `cybercore-api` audience. Dashboard and detection
read endpoints require any CyberCore realm role, including `viewer`; write
endpoints require `analyst` or `admin`. The web app lets every CyberCore role sign
in and shows a read-only notice to accounts that cannot write. SOAR approval
decisions require `approver` or `admin`; destructive response actions pass
server-side target checks and human approval. Health/readiness remain public;
event ingestion still uses `SIEM_KEY`, and retained normalized event reads still
use `EVENT_READ_KEY`.

Configure the backend's `backend\.env` before starting it:

```dotenv
OIDC_ISSUER_URL=http://localhost:8081/realms/cybercore
OIDC_AUDIENCE=cybercore-api
```

### Enable live analyst and team assignment

The case-assignment roster can use enabled Keycloak users holding the `analyst`
or `admin` realm role, and Keycloak groups as teams. Create a confidential client
in the `cybercore` realm, enable **Service accounts roles**, and create its
client secret. In the client's service-account role mapping, select the
`realm-management` client and grant `query-users`, `view-users`, `query-groups`,
and `view-groups`. Use a dedicated client with only these read permissions.

Add the following to `backend\.env` (never to frontend environment variables):

```dotenv
KEYCLOAK_DIRECTORY_CLIENT_ID=cybercore-directory
KEYCLOAK_DIRECTORY_CLIENT_SECRET=<service-account-client-secret>
KEYCLOAK_DIRECTORY_REALM=cybercore
KEYCLOAK_DIRECTORY_ROLE_NAMES=analyst,admin
KEYCLOAK_DIRECTORY_TEAM_GROUP_PREFIX=
```

The host-run backend derives the Admin API URL from `OIDC_ISSUER_URL`. Docker
Compose uses the internal `http://keycloak:8080` address; for another IdP URL,
set `KEYCLOAK_DIRECTORY_ADMIN_BASE_URL` in the repository-root `.env` used by
Compose (or in `backend\.env` for a host-run backend) to the IdP server base
URL. Create Keycloak groups for teams you want to assign. Optionally set
`KEYCLOAK_DIRECTORY_TEAM_GROUP_PREFIX` (for example `/CyberCore/Teams`) to limit
which group paths appear as assignment teams. Group names are used as team
labels, so keep them unique and no longer than 64 characters. Restart FastAPI
after configuring the service account. Directory results are cached for 30
seconds; failures are reported rather than silently reverting to the activity
roster. If the service account is not configured, the existing local activity
roster remains in use.

Restart FastAPI after changing these values. Open the React app at
`http://localhost:5173` or `http://127.0.0.1:5173`. If Vite selects port 5174
because 5173 is occupied, use `http://localhost:5174` or
`http://127.0.0.1:5174`; these redirect URIs and origins are allowed too.

## Important limitations

- `start-dev`, the local admin credential, and the HTTP endpoints are for
  localhost development only. Do not expose this service to a network.
- If `http://localhost:8081` returns an empty response but
  `https://localhost:8081` responds, Keycloak may still be running with an
  older HTTPS configuration. From the repository root, recreate it using the
  current localhost-only Compose configuration:

  ```powershell
  docker compose --profile identity up -d --force-recreate keycloak
  ```

  This recreates only the container and preserves the `keycloakdata` volume.
- The realm import is applied when the realm does not already exist. Changes
  made in the Admin Console are persisted in the `keycloakdata` volume; edits
  to the import JSON do not overwrite an existing realm.
- If Keycloak was already initialized, add any newly needed Vite origin to the
  active `cybercore-web` client in Admin Console → realm `cybercore` → Clients
  → `cybercore-web` → **Valid redirect URIs** and **Web origins**. The checked-in
  realm file only seeds a new Keycloak volume.
- The realm import also does not add roles to an already initialized realm.
  Compare the active realm with `keycloak/realms/cybercore-realm.json` and add
  any missing `viewer`, `analyst`, `approver`, or `admin` roles in Admin
  Console → **Realm roles**. Assign roles to the intended users separately.
- Analyst authentication, role checks, and identity-attributed SOAR audit
  history are wired for this prototype. Production hardening remains
  outstanding.
- Keycloak uses its own persistent Compose volume. Back up or deliberately
  remove that volume only when you intend to reset the local identity data.
