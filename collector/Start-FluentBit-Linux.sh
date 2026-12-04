#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run this collector as root so it can read system logs." >&2
  exit 1
fi

: "${SIEM_HOST:=127.0.0.1}"
: "${SIEM_PORT:=8000}"
: "${FLUENT_BIT_BIN:=fluent-bit}"
: "${SIEM_KEY:?Set SIEM_KEY to the same key used by the API.}"
export SIEM_HOST SIEM_PORT
export HOSTNAME="${HOSTNAME:-$(hostname)}"
HOST_IP="$(ip -4 route get "$SIEM_HOST" 2>/dev/null | awk '{for (i = 1; i <= NF; i++) if ($i == "src") {print $(i + 1); exit}}')"
if [[ -z "$HOST_IP" || "$HOST_IP" == 127.* ]]; then
  HOST_IP="$(ip -o -4 addr show scope global 2>/dev/null | awk 'NR == 1 {split($4, a, "/"); print a[1]}')"
fi
export HOST_IP

install -d -m 0750 /var/lib/fluent-bit/storage
exec "${FLUENT_BIT_BIN}" -c "${script_dir}/fluent-bit-linux.yaml"
