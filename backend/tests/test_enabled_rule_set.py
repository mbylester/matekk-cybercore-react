"""The engine, readiness and metrics share one cached set of enabled rules."""
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import app.main as main
from app.models.database_models import DetectionRuleState, DetectionRuleStateHistory
from app.models.detection import Batch, LogEvent
from app.repositories import database, rule_repository
from app.rules.rule import CORRELATION, RULES
from app.services import detection_engine, operational_metrics

client = TestClient(main.app)
ACTOR = {"sub": "test-admin", "preferred_username": "test-admin"}
SSH_FAILED, SSH_INVALID_USER, SSH_BRUTE_FORCE, THREAT_INTEL = 1001, 1002, 1100, 9301
# Not stable, so a separate process sees it as off by default in prod.
SUDO_COMMAND = 2001


@pytest.fixture(autouse=True)
def prod_rules(monkeypatch):
    def clear():
        with database.SessionLocal() as session:
            session.query(DetectionRuleState).delete()
            session.query(DetectionRuleStateHistory).delete()
            session.commit()
        rule_repository._cache.clear()

    monkeypatch.setenv("DETECTION_ENVIRONMENT", "prod")
    # Start from one default rule, whichever rules the catalog marks as stable.
    monkeypatch.setattr(
        rule_repository, "default_enabled", lambda rule_id, _environment: rule_id == THREAT_INTEL
    )
    clear()
    yield
    clear()


def _set(rule_id, enabled, environment="prod"):
    rule_repository.set_state(rule_id, environment, enabled, {}, "enabled rule set test", ACTOR)


def _analyze(count=1):
    for index in range(count):
        event = LogEvent(
            source="log", platform="linux", channel="linux-auth", ts=1_800_000_000 + index,
            log="sshd[1]: Failed password for root from 203.0.113.7 port 22 ssh2",
        )
        detection_engine.analyze(
            Batch(agent_id="a", hostname="h", events=[event]), event,
            alert_sink=lambda *_args: None,
        )


def test_enabled_set_applies_database_overrides_to_lifecycle_defaults():
    assert rule_repository.enabled_rule_ids() == {THREAT_INTEL}
    _set(SSH_FAILED, True)
    _set(THREAT_INTEL, False)
    assert rule_repository.enabled_rule_ids() == {SSH_FAILED}


def test_only_rules_the_engine_can_run_are_counted():
    assert operational_metrics.enabled_rules("prod") == [str(THREAT_INTEL)]
    # Brute force counts the SSH failure rules' matches, so it is idle without them.
    _set(SSH_BRUTE_FORCE, True)
    assert operational_metrics.enabled_rules("prod") == [str(THREAT_INTEL)]
    _set(SSH_FAILED, True)
    assert operational_metrics.enabled_rules("prod") == [
        str(SSH_FAILED), str(SSH_BRUTE_FORCE), str(THREAT_INTEL)
    ]


def test_sequence_rule_is_counted_only_when_every_stage_is_enabled():
    _set(9201, True)
    _set(4101, True)
    _set(4102, True)
    assert "9201" not in operational_metrics.enabled_rules("prod")
    _set(4305, True)
    assert "9201" in operational_metrics.enabled_rules("prod")


@pytest.fixture
def healthy_prod(monkeypatch):
    monkeypatch.setattr(main, "APP_ENV", "prod")
    monkeypatch.setattr(main, "_health_details", lambda: {"ready": True})


def test_prod_is_not_ready_when_every_rule_is_disabled(healthy_prod):
    assert client.get("/ready").status_code == 200
    _set(THREAT_INTEL, False)
    response = client.get("/ready")
    assert response.status_code == 503
    assert response.json() == {"ready": False, "active_rules": 0}


def test_scraping_metrics_does_not_change_the_readiness_count(healthy_prod, monkeypatch):
    monkeypatch.setattr(main, "METRICS_TOKEN", "metrics-test-token")
    headers = {"Authorization": "Bearer metrics-test-token"}
    assert client.get("/metrics", headers=headers).status_code == 200
    _set(THREAT_INTEL, False)
    assert client.get("/ready").status_code == 503


def test_prod_reports_not_ready_when_rule_state_cannot_be_read(healthy_prod, monkeypatch):
    def unavailable(_environment):
        raise ConnectionError("database down")

    monkeypatch.setattr(main, "_health_details", lambda: {"ready": False})
    monkeypatch.setattr(database, "get_detection_rule_states", unavailable)
    response = client.get("/ready")
    assert response.status_code == 503
    assert response.json() == {"ready": False}


def test_engine_reads_the_cached_set_instead_of_checking_every_rule(monkeypatch):
    _set(SSH_FAILED, True)
    _set(SSH_BRUTE_FORCE, True)
    checks, reads = [], []
    is_enabled = rule_repository.is_enabled
    read_states = database.get_detection_rule_states
    monkeypatch.setattr(
        rule_repository, "is_enabled",
        lambda *args: checks.append(args) or is_enabled(*args),
    )
    monkeypatch.setattr(
        database, "get_detection_rule_states",
        lambda environment: reads.append(environment) or read_states(environment),
    )
    monkeypatch.setattr(rule_repository.time, "monotonic", lambda: 1000.0)
    _analyze(count=20)
    assert checks == []
    assert reads == ["prod"]


def test_engine_only_visits_enabled_rules(monkeypatch):
    _set(SSH_FAILED, True)
    active = detection_engine._active_rules(rule_repository.enabled_rule_ids())
    assert [rule["id"] for rule in active] == [SSH_FAILED]
    assert detection_engine._active_rules(rule_repository.enabled_rule_ids()) is active


def test_state_change_takes_effect_on_the_next_event_in_the_same_process():
    fired = []
    event = LogEvent(
        source="log", platform="linux", channel="linux-auth", ts=1_800_000_000,
        log="sshd[1]: Failed password for root from 203.0.113.7 port 22 ssh2",
    )
    batch = Batch(agent_id="a", hostname="h", events=[event])

    def run():
        detection_engine.analyze(batch, event, alert_sink=lambda *args: fired.append(args[3]))

    run()
    _set(SSH_FAILED, True)
    run()
    _set(SSH_FAILED, False)
    run()
    assert fired == [SSH_FAILED]


def test_separate_worker_process_picks_up_a_state_change():
    """The API and the event worker share only the database."""
    script = textwrap.dedent("""
        import sys, time
        from app.repositories import rule_repository
        from app.services import detection_engine
        rule_repository._CACHE_SECONDS = 0.2
        def active():
            enabled = rule_repository.enabled_rule_ids()
            return any(rule["id"] == 2001 for rule in detection_engine._active_rules(enabled))
        print("before", active(), flush=True)
        sys.stdin.readline()
        deadline = time.monotonic() + 10
        while not active() and time.monotonic() < deadline:
            time.sleep(0.05)
        print("after", active(), flush=True)
    """)
    worker = subprocess.Popen(
        [sys.executable, "-c", script],
        # Keep this process's working directory: DATABASE_URL may be a relative path.
        env={
            **os.environ,
            "DETECTION_ENVIRONMENT": "prod",
            "PYTHONPATH": str(Path(__file__).resolve().parents[1]),
        },
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    )
    try:
        assert worker.stdout.readline().split() == ["before", "False"]
        _set(SUDO_COMMAND, True)
        output, _ = worker.communicate("go\n", timeout=30)
        assert output.split() == ["after", "True"]
    finally:
        worker.kill()


def test_every_correlation_group_has_a_source_rule():
    groups = {rule.get("group") for rule in RULES}
    assert set(CORRELATION) - {"windows_logon"} <= groups
