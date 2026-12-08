import pytest

from app.api.routes.router import list_detection_rule_state
from app.repositories import rule_repository
from app.rules.rule_lifecycle import default_enabled, rule_status, rule_statuses


def test_rule_lifecycle_defaults_are_environment_aware():
    statuses = rule_statuses()
    assert {6196, 6201, 6202, 6203} <= set(statuses)
    experimental = next(rule_id for rule_id, status in statuses.items() if status == "experimental")
    testing = next(rule_id for rule_id, status in statuses.items() if status == "testing")
    stable = next(rule_id for rule_id, status in statuses.items() if status == "stable")

    assert default_enabled(experimental, "dev") is True
    assert default_enabled(experimental, "test") is False
    assert default_enabled(experimental, "prod") is False
    assert default_enabled(testing, "test") is True
    assert default_enabled(testing, "prod") is False
    assert default_enabled(stable, "prod") is True
    assert default_enabled(2**31 - 1, "prod") is False
    assert rule_status(2**31 - 1) == "unknown"


@pytest.mark.parametrize(
    ("environment", "expected"),
    [("dev", True), ("test", False), ("prod", False)],
)
def test_explicit_state_overrides_lifecycle_default(monkeypatch, environment, expected):
    experimental = next(rule_id for rule_id, status in rule_statuses().items() if status == "experimental")
    monkeypatch.setattr(
        rule_repository,
        "get_states",
        lambda _environment: {str(experimental): {"enabled": expected}},
    )

    assert rule_repository.is_enabled(experimental, environment) is expected
    assert rule_repository.lifecycle_state(experimental, environment) == {
        "status": "experimental",
        "default_enabled": environment == "dev",
        "overridden": True,
        "enabled": expected,
    }


def test_unknown_rule_fails_closed_without_an_explicit_override(monkeypatch):
    monkeypatch.setattr(rule_repository, "get_states", lambda _environment: {})

    assert rule_repository.is_enabled(2**31 - 1, "dev") is False


def test_rules_state_api_reports_lifecycle_defaults(monkeypatch):
    monkeypatch.setattr(rule_repository, "get_states", lambda _environment: {})
    rows = {row["rule_id"]: row for row in list_detection_rule_state("prod")}
    testing = next(rule_id for rule_id, status in rule_statuses().items() if status == "testing")

    assert rows[testing]["status"] == "testing"
    assert rows[testing]["default_enabled"] is False
    assert rows[testing]["enabled"] is False
    assert rows[testing]["overridden"] is False
    assert rows[9301]["status"] == "stable"
    assert rows[9301]["enabled"] is True
