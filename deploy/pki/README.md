# TLS and mTLS certificates

Place these administrator-provisioned files in this directory before starting
the optional `secure-edge` Compose profile:

- `siem-server.crt`: server certificate with `CENTRAL_SERVER_NAME` in its SAN.
- `siem-server.key`: matching server private key.
- `agent-client-ca.crt`: CA certificate used to verify agent client certs.

Keep private keys out of source control. Restrict access to this directory and
issue a distinct client certificate per agent. The Compose service mounts this
directory read-only. The edge profile intentionally cannot start until all
three required files exist.
