# Agent network and security deployment

## Network placement

Keep the API bound to loopback and put a TLS reverse proxy on the central
server's private LAN, VPN, or Tailscale interface. The Compose default is
`API_BIND_ADDRESS=127.0.0.1`, `API_PORT=8000`; PostgreSQL and Redis are also
published on loopback only. Do not forward these ports from a public router.

The repository now includes an optional Compose TLS edge. Configure the
following in the ignored repository-root `.env` using real private addresses,
subnets, and DNS names, then put the PKI files listed in
[`deploy/pki/README.md`](../deploy/pki/README.md) in place:

```dotenv
SECURE_EDGE_BIND_ADDRESS=10.20.0.10
SECURE_EDGE_PORT=443
CENTRAL_SERVER_NAME=siem.internal.example
AGENT_ALLOWED_CIDR=10.20.10.0/24
USER_ALLOWED_CIDR=10.20.20.0/24
```

Set `KEYCLOAK_PUBLIC_URL` and `VITE_KEYCLOAK_URL` to the same HTTPS base with
`/identity` appended. The web client redirect allowlist in
`keycloak/realms/cybercore-realm.json` must contain each HTTPS UI origin.
Start the listener and identity provider with
`docker compose --profile secure-edge --profile identity up -d`. It
publishes HTTPS only on `SECURE_EDGE_BIND_ADDRESS`, proxies users to the UI,
proxies `/identity/` to Keycloak, and proxies application requests to the API. Event ingest and heartbeat
require a client certificate from the dedicated agent CA and an agent subnet
source address. All other UI/API routes require a user subnet source address
and still use OIDC. The ordinary Compose deployment keeps the secure edge
disabled and keeps the API and UI host ports on loopback.

Install the public root CA certificate on each browser device so it trusts the
HTTPS UI. On Windows, run `certutil -user -addstore -f Root
matekk-agent-ca.crt`; on Linux, install it under `/usr/local/share/ca-certificates`
and run `sudo update-ca-certificates`. Never distribute the CA private key.

For example, the Windows installer uses `-SiemHost siem.internal.example
-SiemPort 443 -SiemCaCert <path> -SiemClientCert <path> -SiemClientKey <path>`.
The Linux installer takes those certificate paths after the port argument.
Do not copy the example CIDRs as-is; set them to networks actually routed to
the central host. The secure edge is intentionally not in the default Compose
profile.

On Windows Docker Desktop, the reverse proxy may see Docker's bridge gateway
as the TCP peer instead of the remote VM's address. In that case, keep the
edge bound to the central machine's private Wi-Fi/VPN address and enforce
source subnets in Windows Firewall/VPN ACLs; do not treat the proxy container's
gateway-only `allow` entries as a remote subnet firewall. Agent paths still
require mTLS and the enrolled per-agent token, and user requests still require
OIDC.

After an agent is enrolled, issue a distinct mTLS client certificate for its
returned ID with `python deploy/Issue-AgentCertificate.py <agent_id>`. Copy
only that agent's `.crt` and `.key`, plus the public CA certificate, to the VM.
Never copy the CA private key to an agent. Keep each agent private key
restricted to its service account and pass its certificate paths to the
installer.

For an Nginx instance managed outside Compose, adapt
[`deploy/nginx/central-agent.conf.example`](../deploy/nginx/central-agent.conf.example):

- Replace `10.20.0.10` with the central private interface address.
- Replace the agent and user networks with the actual VM and analyst/admin
  LAN or VPN ranges. Restrict TCP/443 to those ranges in the host firewall and
  VPN ACLs. Do not add a public NAT rule.
- The proxy sends agent traffic to `127.0.0.1:8000`; agent VMs never connect to
  the raw API port. `/api/events/fluent-bit` and `/api/agents/heartbeat` require
  a client certificate from the dedicated agent CA. Browser traffic is
  server-authenticated TLS plus OIDC and is limited to the user network.
- Keep the `/api/` location, which sends user requests straight to the API, and
  keep `X-Forwarded-For $remote_addr`. Login lockouts depend on both.
- Do not publish the raw API port beyond loopback on Docker Desktop. Docker can
  show remote callers as its bridge gateway, which the default
  `TRUSTED_PROXY_CIDRS` trusts, so they could make up `X-Forwarded-For`.
- Keep the UI and Keycloak reachable only from the user network. Keep database,
  Redis, metrics, and management ports private.

After issuing the server certificate and agent client certificates, the agent
config uses HTTPS with certificate verification when `SIEM_PORT=443`.
Fluent Bit can additionally present a client certificate and use a private CA;
the Windows and Linux installers accept these paths:

```powershell
.\collector\Install-Agent-Windows.ps1 -EnrollmentResponsePath .\agent.json `
  -SiemHost siem.internal.example -SiemPort 443 `
  -SiemCaCert C:\ProgramData\Matekk\PKI\agent-ca.crt `
  -SiemClientCert C:\ProgramData\Matekk\PKI\vm01.crt `
  -SiemClientKey C:\ProgramData\Matekk\PKI\vm01.key
```

```bash
sudo ./collector/Install-Agent-Linux.sh agent.json siem.internal.example 443 \
  /etc/matekk-agent/pki/agent-ca.crt \
  /etc/matekk-agent/pki/vm01.crt \
  /etc/matekk-agent/pki/vm01.key
```

Issue a distinct client certificate to each VM, protect its private key with
root/administrator-only file permissions, and revoke it in the CA when the VM
is retired. Agent mTLS protects the transport; `X-Agent-Key` remains required
to bind the request to the enrolled registry entry.

## Secrets and enrollment

- Enrollment returns a random per-agent key once. The database stores only its
  hash. Download the enrollment JSON to a protected location and install only
  the matching file on each VM.
- After all collectors use enrolled keys, set `ALLOW_LEGACY_AGENT_KEY=false`
  and restart the API. The Compose deployment defaults this to false. This
  disables shared `SIEM_KEY` authentication for agent ingest while leaving the
  key available for explicitly configured bootstrap/admin integrations.
- Rotate a VM credential through the agent admin API when it may be exposed;
  update that VM's protected enrollment config and restart its collector.
  Disable retired or compromised agents. Never put database credentials or
  `SIEM_KEY` in collector configs.
- Keep `.env`, `backend/.env`, proxy private keys, client private keys, and
  downloaded enrollment JSON files out of source control and restrict their
  filesystem access.

## Audit trail

Admin API requests to enroll one or many agents, rotate an agent key, or disable
an agent create audit records. Audit details identify the acting OIDC subject,
agent ID, hostname, and owner; they never contain enrollment keys or private
certificates. Review these records through the existing audit view/API.

## Verify before connecting VMs

1. Confirm the public interface has no listener or NAT for API, database, or
   Redis ports. Confirm the proxy is bound only to the private interface.
2. From an agent subnet, verify TCP/443 succeeds and TCP/8000 fails.
3. Verify ingest without a client certificate is rejected, then verify a
   valid per-agent certificate and key deliver heartbeat and event requests.
4. Verify an unowned or disabled agent key is rejected and rotate/revoke checks
   appear in the audit log.
5. Verify a browser on the user subnet reaches the TLS UI and must complete
   OIDC authentication.
