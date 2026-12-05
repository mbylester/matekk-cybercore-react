#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ENV_FILE="$REPO_DIR/backend/.env"

NEW_SIEM_KEY="$(openssl rand -hex 32)"
NEW_READ_KEY="$(openssl rand -hex 32)"

touch "$ENV_FILE"
grep -vE '^(SIEM_KEY|EVENT_READ_KEY|TRUST_PROXY_HEADERS)=' "$ENV_FILE" > "${ENV_FILE}.tmp" || true
{
  cat "${ENV_FILE}.tmp"
  echo "SIEM_KEY=$NEW_SIEM_KEY"
  echo "EVENT_READ_KEY=$NEW_READ_KEY"
  echo "TRUST_PROXY_HEADERS=true"
} > "$ENV_FILE"
rm -f "${ENV_FILE}.tmp"
chmod 600 "$ENV_FILE"

echo "Rotated SIEM_KEY and EVENT_READ_KEY in $ENV_FILE (TRUST_PROXY_HEADERS=true)."
echo "Update /etc/cybercore/collectors.env with:"
echo "  SIEM_KEY=$NEW_SIEM_KEY"
