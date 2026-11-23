#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run this script with sudo: sudo $0" >&2
  exit 1
fi

if ! command -v apt-get >/dev/null 2>&1; then
  echo "This setup script supports Debian-derived systems with apt-get." >&2
  exit 1
fi

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
rules_source="${repo_root}/collector/audit/50-cybercore.rules"
rules_target="/etc/audit/rules.d/50-cybercore.rules"

if [[ ! -r "${rules_source}" ]]; then
  echo "Audit rules file is missing or unreadable: ${rules_source}" >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get install -y auditd

install -d -o root -g adm -m 0750 /var/log/audit
install -d -o root -g root -m 0750 /etc/audit/rules.d
install -o root -g root -m 0640 "${rules_source}" "${rules_target}"

systemctl enable --now auditd
augenrules --load
auditctl -s

echo
echo "Auditd and the CyberCore rules are active."
echo "Warning: process-execution auditing is high-volume and can record command arguments."
echo "Restart the repository collector with:"
echo "  docker compose --profile identity --profile monitoring --profile collector up -d"
