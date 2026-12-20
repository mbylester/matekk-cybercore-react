#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run this collector as root so it can read system logs." >&2
  exit 1
fi

: "${AGENT_ENV_FILE:=/etc/matekk-agent/agent.env}"
if [[ -r "$AGENT_ENV_FILE" ]]; then
  set -a
  # This is a root-owned environment file written by the agent installer.
  source "$AGENT_ENV_FILE"
  set +a
elif [[ -r "${script_dir}/agent.env" ]]; then
  set -a
  source "${script_dir}/agent.env"
  set +a
fi
: "${SIEM_HOST:?Set SIEM_HOST to the central MATEKK server.}"
: "${SIEM_PORT:=8001}"
: "${FLUENT_BIT_BIN:=fluent-bit}"
: "${AGENT_KEY:?Set AGENT_KEY to this agent's enrollment key.}"
: "${AGENT_ID:?Set AGENT_ID in this agent's environment file.}"
: "${AGENT_HOSTNAME:=${HOSTNAME:-$(hostname)}}"
: "${SIEM_TLS:=off}"
: "${SIEM_TLS_VERIFY:=on}"
: "${AGENT_STORAGE_DIR:=/var/lib/matekk-agent/${AGENT_ID}}"
export SIEM_HOST SIEM_PORT AGENT_KEY AGENT_ID AGENT_HOSTNAME HOSTNAME="$AGENT_HOSTNAME" SIEM_TLS SIEM_TLS_VERIFY AGENT_STORAGE_DIR
HOST_IP="$(ip -4 route get "$SIEM_HOST" 2>/dev/null | awk '{for (i = 1; i <= NF; i++) if ($i == "src") {print $(i + 1); exit}}')"
if [[ -z "$HOST_IP" || "$HOST_IP" == 127.* ]]; then
  HOST_IP="$(ip -o -4 addr show scope global 2>/dev/null | awk 'NR == 1 {split($4, a, "/"); print a[1]}')"
fi
export HOST_IP

install -d -m 0750 "$AGENT_STORAGE_DIR/storage"
exec "${FLUENT_BIT_BIN}" -c "${script_dir}/fluent-bit-linux.yaml"
