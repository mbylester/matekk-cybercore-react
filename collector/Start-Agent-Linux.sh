#!/usr/bin/env bash
set -euo pipefail

action="${1:-start}"
case "$action" in
  start|stop|restart|status) ;;
  *) echo 'Usage: Start-Agent-Linux.sh [start|stop|restart|status]' >&2; exit 2 ;;
esac
if [[ "$EUID" -ne 0 ]]; then
  exec sudo -- "$0" "$action"
fi
systemctl "$action" matekk-agent.service matekk-agent-heartbeat.service
systemctl --no-pager --full status matekk-agent.service matekk-agent-heartbeat.service || true
