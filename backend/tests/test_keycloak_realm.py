"""The checked-in realm holds no passwords, and Keycloak needs them at startup."""
import json
import os
import re
import subprocess
from pathlib import Path

import pytest

KEYCLOAK = Path(__file__).resolve().parents[2] / "keycloak"
START_SCRIPT = KEYCLOAK / "start-keycloak.sh"
GOOD = {
    "CYBERCORE_ADMIN_INITIAL_PASSWORD": "admin-initial-value-1",
    "CYBERCORE_ANALYST_INITIAL_PASSWORD": "analyst-initial-value-1",
}


needs_bash = pytest.mark.skipif(os.name == "nt", reason="runs a Linux container script")


def _users():
    for path in (KEYCLOAK / "realms").glob("*.json"):
        yield from json.loads(path.read_text(encoding="utf-8")).get("users", [])


def test_realm_passwords_are_deployment_placeholders():
    credentials = [item for user in _users() for item in user.get("credentials", [])]
    assert len(credentials) == 2
    for item in credentials:
        # Compare to a bool so a failure never prints the value.
        is_placeholder = bool(
            re.fullmatch(r"\$\{CYBERCORE_[A-Z]+_INITIAL_PASSWORD\}", item["value"])
        )
        assert is_placeholder, "realm file contains a literal password"


def test_imported_users_must_change_their_first_password():
    # Keycloak ignores "temporary" on imported passwords; the action is enforced.
    for user in _users():
        assert user["requiredActions"] == ["UPDATE_PASSWORD"]


def test_analyst_account_is_not_an_admin():
    analyst = next(user for user in _users() if user["username"] == "analyst")
    assert analyst["realmRoles"] == ["analyst"]


def _start(tmp_path, env, *args):
    binary = tmp_path / "bin" / "kc.sh"
    binary.parent.mkdir()
    binary.write_text('#!/bin/bash\necho "started $*"\n', encoding="utf-8")
    binary.chmod(0o755)
    return subprocess.run(
        ["/bin/bash", str(START_SCRIPT), *args],
        env={"PATH": "/usr/bin:/bin", "KEYCLOAK_HOME": str(tmp_path), **env},
        capture_output=True,
        text=True,
    )


@needs_bash
def test_keycloak_starts_when_passwords_are_set(tmp_path):
    result = _start(tmp_path, GOOD, "start-dev", "--import-realm")
    assert result.returncode == 0, result.stderr
    assert result.stdout == "started start-dev --import-realm\n"


@needs_bash
@pytest.mark.parametrize("name", sorted(GOOD))
@pytest.mark.parametrize(
    "value", [None, "", "short", 'has-a-"-quote-in-it', "back\\slash-in-value",
              "dollar-${HOME}-value", "non-ascii-é-value-1", "new\nline-in-the-value"]
)
def test_keycloak_refuses_missing_or_unsafe_passwords(tmp_path, name, value):
    env = {key: item for key, item in GOOD.items() if key != name}
    if value is not None:
        env[name] = value
    result = _start(tmp_path, env, "start-dev", "--import-realm")
    assert result.returncode == 1
    assert name in result.stderr
    assert "started" not in result.stdout
    if value:
        assert value not in result.stderr


@needs_bash
def test_admin_recovery_command_needs_no_initial_passwords(tmp_path):
    result = _start(tmp_path, {}, "bootstrap-admin", "user")
    assert result.stdout == "started bootstrap-admin user\n"
