#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
INSTALL_DIR="/opt/cybercore"
ENV_DIR="/etc/cybercore"
ENV_FILE="$ENV_DIR/collectors.env"

if [[ $EUID -ne 0 ]]; then
  echo "Run with sudo: sudo bash $0" >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR" "$ENV_DIR"
ln -sfn "$REPO_DIR/collector" "$INSTALL_DIR/collector"

if [[ ! -f "$ENV_FILE" ]]; then
  cp "$REPO_DIR/collector/systemd/cybercore-collectors.env.example" "$ENV_FILE"
  chmod 600 "$ENV_FILE"
  echo "Created $ENV_FILE — edit SIEM_KEY and CYBERCORE_INGEST_URL before starting if needed."
fi

for unit in "$REPO_DIR"/collector/systemd/cybercore-*.service; do
  cp "$unit" /etc/systemd/system/
done

systemctl daemon-reload

CORE_SERVICES=(
  cybercore-pcap-tls-waf.service
  cybercore-yara.service
  cybercore-netdev-snmp.service
  cybercore-firmware-dlp.service
  cybercore-canary.service
  cybercore-cloud-saas.service
)

for svc in "${CORE_SERVICES[@]}"; do
  systemctl enable --now "$svc"
done

echo "Installed and started CyberCore collector services:"
systemctl --no-pager --plain status "${CORE_SERVICES[@]}" || true
