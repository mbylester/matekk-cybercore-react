#!/bin/bash
# Start Keycloak only when the initial CyberCore passwords are set.
#
# The realm import replaces ${CYBERCORE_*_INITIAL_PASSWORD} with environment
# values. If a variable is unset, Keycloak keeps the placeholder text itself as
# a working password, so refuse to start instead. Values are never printed.
set -eu

check_password() {
  local name="$1"
  local value="${!name:-}"
  if [ "${#value}" -lt 14 ]; then
    echo "$name must be set to at least 14 characters in .env.keycloak" >&2
    exit 1
  fi
  # The value is pasted into JSON, and Keycloak expands ${...} inside it.
  local LC_ALL=C
  case "$value" in
    *[!\ -~]* | *\"* | *\\* | *\$*)
      echo "$name must be printable ASCII without \", \\ or \$" >&2
      exit 1
      ;;
  esac
}

for argument in "$@"; do
  if [ "$argument" = "--import-realm" ]; then
    check_password CYBERCORE_ADMIN_INITIAL_PASSWORD
    check_password CYBERCORE_ANALYST_INITIAL_PASSWORD
  fi
done

exec "${KEYCLOAK_HOME:-/opt/keycloak}/bin/kc.sh" "$@"
