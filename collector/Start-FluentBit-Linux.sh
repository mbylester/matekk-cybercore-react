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

install -d -m 0750 /var/lib/fluent-bit/storage
exec "${FLUENT_BIT_BIN}" -c "${script_dir}/fluent-bit-linux.yaml"
