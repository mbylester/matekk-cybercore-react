#!/usr/bin/env bash
# Install an enrolled Fluent Bit agent and heartbeat as systemd services.
# Usage: sudo ./collector/Install-Agent-Linux.sh enrollment.json central.example.test [8001 [ca.crt [client.crt client.key]]]
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repository_root="$(cd -- "$script_dir/.." && pwd)"
enrollment_file="${1:?Pass the JSON response returned by POST /api/agents/enroll}"
siem_host="${2:?Pass the central server DNS name or IP}"
siem_port="${3:-8001}"
siem_ca_cert="${4:-}"
siem_client_cert="${5:-}"
siem_client_key="${6:-}"
[[ -r "$enrollment_file" ]] || { echo "Cannot read enrollment response: $enrollment_file" >&2; exit 2; }
[[ "$siem_port" =~ ^[0-9]{1,5}$ ]] && (( siem_port >= 1 && siem_port <= 65535 )) || { echo 'Invalid SIEM port.' >&2; exit 2; }
[[ "$EUID" -eq 0 ]] || { echo 'Run with sudo so the service and protected credential file can be installed.' >&2; exit 2; }
if [[ -n "$siem_client_cert" && -z "$siem_client_key" ]] || [[ -z "$siem_client_cert" && -n "$siem_client_key" ]]; then
  echo 'Provide both client certificate and client key for mTLS.' >&2
  exit 2
fi
for cert_file in "$siem_ca_cert" "$siem_client_cert" "$siem_client_key"; do
  [[ -z "$cert_file" || -r "$cert_file" ]] || { echo "Cannot read certificate file: $cert_file" >&2; exit 2; }
done

fluent_bit_bin="$(command -v fluent-bit || true)"
[[ -n "$fluent_bit_bin" ]] || { echo 'Install Fluent Bit before running this script.' >&2; exit 2; }
fluent_bit_version="$($fluent_bit_bin --version 2>/dev/null | sed -n '1p' | tr -cd '[:alnum:]._- ')"
python3 - "$enrollment_file" "$siem_host" "$siem_port" "$repository_root" "$fluent_bit_bin" "$fluent_bit_version" "$siem_ca_cert" "$siem_client_cert" "$siem_client_key" <<'PY'
import json, os, re, sys
path, host, port, root, binary, version, ca_cert, client_cert, client_key = sys.argv[1:]
with open(path, encoding="utf-8") as stream:
    data = json.load(stream)
agent_id, key, hostname = (str(data.get(field, "")) for field in ("agent_id", "enrollment_key", "hostname"))
if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", agent_id) or not key or not hostname:
    raise SystemExit("Enrollment response must contain a valid agent_id, hostname, and enrollment_key.")
if not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", hostname):
    raise SystemExit("Enrollment response contains an invalid hostname.")
if not re.fullmatch(r"[A-Za-z0-9_-]{20,200}", key):
    raise SystemExit("Enrollment response contains an invalid enrollment key.")
if any(any(c in value for c in "\r\n\x00\"'$`;&|<>()") for value in (host, root, binary)):
    raise SystemExit("Host or local path contains characters not supported by the environment template.")
scheme = "https" if port == "443" else "http"
tls = "on" if port == "443" else "off"
storage = f"/var/lib/matekk-agent/{agent_id}"
env_path = "/etc/matekk-agent/agent.env"
os.makedirs(os.path.dirname(env_path), mode=0o700, exist_ok=True)
os.makedirs(storage, mode=0o750, exist_ok=True)
values = {
    "SIEM_HOST": host, "SIEM_PORT": port, "SIEM_SCHEME": scheme,
    "SIEM_TLS": tls, "SIEM_TLS_VERIFY": "on",
    "SIEM_CA_CERT": ca_cert, "SIEM_CLIENT_CERT": client_cert, "SIEM_CLIENT_KEY": client_key,
    "AGENT_ID": agent_id, "AGENT_KEY": key, "AGENT_HOSTNAME": hostname,
    "HOSTNAME": hostname, "AGENT_STORAGE_DIR": storage,
    "MATEKK_ROOT": root, "FLUENT_BIT_BIN": binary,
    "FLUENT_BIT_VERSION": version or "fluent-bit", "HEARTBEAT_INTERVAL_SECONDS": "30",
}
with open(env_path, "w", encoding="utf-8") as stream:
    for name, value in values.items():
        stream.write(f"{name}={value}\n")
os.chmod(env_path, 0o600)
PY
while IFS='=' read -r name value; do
  case "$name" in SIEM_HOST|SIEM_PORT|SIEM_SCHEME|SIEM_TLS|SIEM_TLS_VERIFY|SIEM_CA_CERT|SIEM_CLIENT_CERT|SIEM_CLIENT_KEY|AGENT_ID|AGENT_KEY|AGENT_HOSTNAME|HOSTNAME|AGENT_STORAGE_DIR|MATEKK_ROOT|FLUENT_BIT_BIN|FLUENT_BIT_VERSION|HEARTBEAT_INTERVAL_SECONDS) export "$name=$value" ;; esac
done < /etc/matekk-agent/agent.env

heartbeat_script_dir="/usr/local/lib/matekk-agent"
install -d -m 0755 "$heartbeat_script_dir"
install -m 0644 "$script_dir/agent_heartbeat.py" "$heartbeat_script_dir/agent_heartbeat.py"
cat > /etc/systemd/system/matekk-agent.service <<EOF
[Unit]
Description=MATEKK CyberCore Fluent Bit Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/matekk-agent/agent.env
WorkingDirectory="$repository_root"
ExecStart="$FLUENT_BIT_BIN" -c "$script_dir/fluent-bit-linux.yaml"
Restart=always
RestartSec=5
NoNewPrivileges=true
ProtectSystem=full
ReadWritePaths="$AGENT_STORAGE_DIR"

[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/matekk-agent-heartbeat.service <<EOF
[Unit]
Description=MATEKK CyberCore Agent Heartbeat
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/matekk-agent/agent.env
ExecStart=/usr/bin/python3 $heartbeat_script_dir/agent_heartbeat.py
Restart=always
RestartSec=30
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now matekk-agent.service matekk-agent-heartbeat.service
systemctl --no-pager --full status matekk-agent.service matekk-agent-heartbeat.service
