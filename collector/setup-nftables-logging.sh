#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run this script with sudo: sudo $0" >&2
  exit 1
fi

if ! command -v nft >/dev/null 2>&1; then
  echo "nft is required. Install nftables with your system package manager first." >&2
  exit 1
fi

apply_rules() {
  local existing_table=""
  if existing_table="$(nft list table inet cybercore_scan 2>/dev/null)"; then
    if ! grep -Fq 'comment "Managed by CyberCore scan telemetry"' <<<"${existing_table}"; then
      echo "Refusing to replace existing inet cybercore_scan table without the CyberCore ownership marker." >&2
      return 1
    fi
  fi

  {
    if [[ -n "${existing_table}" ]]; then
      echo "delete table inet cybercore_scan"
    fi
    cat <<'NFT'
add table inet cybercore_scan { comment "Managed by CyberCore scan telemetry"; }
add chain inet cybercore_scan inbound { type filter hook input priority -150; policy accept; }
add rule inet cybercore_scan inbound iifname != "lo" meta l4proto { tcp, udp } ct state new limit rate 10/minute burst 20 packets log prefix "CYBERCORE_SCAN " level info
NFT
  } | nft -f -
}

if [[ "${1:-}" == "--apply" ]]; then
  apply_rules
  exit
elif [[ "$#" -gt 0 ]]; then
  echo "Usage: $0 [--apply]" >&2
  exit 2
fi

install -d -o root -g root -m 0755 /usr/local/sbin
install -o root -g root -m 0755 "$0" /usr/local/sbin/cybercore-nftables-logging
install -d -o root -g root -m 0755 /etc/systemd/system
cat >/etc/systemd/system/cybercore-nftables-logging.service <<'UNIT'
[Unit]
Description=CyberCore rate-limited, log-only scan telemetry
After=nftables.service
PartOf=nftables.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/cybercore-nftables-logging --apply
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable cybercore-nftables-logging.service
systemctl restart cybercore-nftables-logging.service

echo
echo "CyberCore nftables scan telemetry is installed and active."
echo "It logs new inbound TCP/UDP connections at up to 10/minute (20-packet burst)."
echo "It does not change the verdicts of existing firewall chains."
echo "To remove it: sudo systemctl disable --now cybercore-nftables-logging.service"
echo "Then remove only the managed table with: sudo nft delete table inet cybercore_scan"
