"""Each scheduler job, plus its locking, supervision and preview."""
import asyncio
import inspect
import os
import re
import signal
import subprocess
import sys
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import main, scheduler
from app.api.routes import reports
from app.models.database_models import (
    Agent, Base, DetectionAlert, IngestedEvent, SoarExecution,
)
from app.models.soar_models import SoarOutbox, SoarResponseAction, SoarSettings, SoarStepRun
from app.repositories import database
from app.services import connectors, safety, soar

BACKEND = Path(__file__).resolve().parents[1]


class _Stop(Exception):
    pass


@pytest.fixture
def store(monkeypatch):
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(database, "SessionLocal", factory)
    monkeypatch.setattr(database, "engine", engine)
    yield factory
    engine.dispose()


@pytest.fixture
def jobs(monkeypatch):
    recorded = []
    monkeypatch.setattr(
        scheduler, "record_job", lambda queue, outcome, count=1: recorded.append((queue, outcome))
    )
    return recorded


def _run_once(monkeypatch, loop):
    """Run one pass of a job loop and return how long it would then sleep."""
    slept = []

    async def stop_at_sleep(seconds):
        slept.append(seconds)
        raise _Stop

    monkeypatch.setattr(scheduler.asyncio, "sleep", stop_at_sleep)
    with pytest.raises(_Stop):
        asyncio.run(loop())
    return slept[0]


def _busy_lock(monkeypatch):
    @contextmanager
    def busy(_job_key):
        yield False

    monkeypatch.setattr(database, "background_job_lock", busy)


def test_scheduler_has_every_function_main_expects():
    expected = set(re.findall(r"_scheduler\.(\w+)\(\)", inspect.getsource(main.lifespan)))
    assert len(expected) == 10
    assert expected == {loop.__name__ for loop in scheduler.JOB_LOOPS}
    assert len(set(scheduler.JOB_LOCK_KEYS.values())) == len(scheduler.JOB_LOCK_KEYS) == 10


# --- partitions


def test_partition_maintenance_runs_daily(monkeypatch, store, jobs):
    monkeypatch.setattr(database, "ensure_ingested_event_partitions", lambda: 1)
    monkeypatch.setattr(database, "missing_ingested_event_partitions", lambda: [])
    delay = _run_once(monkeypatch, scheduler._event_partition_maintenance_loop)
    assert delay == 24 * 60 * 60
    assert jobs == [("event_partition_maintenance", "success")]


@pytest.mark.parametrize("creation_fails", [False, True])
def test_missing_partitions_warn_and_retry_soon(monkeypatch, store, jobs, caplog, creation_fails):
    def create():
        if creation_fails:
            raise RuntimeError("no permission")
        return 0

    monkeypatch.setattr(database, "ensure_ingested_event_partitions", create)
    monkeypatch.setattr(
        database, "missing_ingested_event_partitions", lambda: ["2026-12-26", "2026-12-27"]
    )
    delay = _run_once(monkeypatch, scheduler._event_partition_maintenance_loop)
    assert delay == scheduler.PARTITION_RETRY_SECONDS
    assert "missing for 2026-12-26, 2026-12-27" in caplog.text
    assert jobs == [("event_partition_maintenance", "failure")]


def test_metrics_report_missing_partitions(monkeypatch):
    from fastapi.testclient import TestClient

    monkeypatch.setattr(main, "METRICS_TOKEN", "metrics-test")
    monkeypatch.setattr(main, "_health_details", lambda: {})
    monkeypatch.setattr(main, "REDIS_EVENT_QUEUE_ENABLED", False)
    monkeypatch.setattr(
        database, "missing_ingested_event_partitions", lambda days_ahead: ["2026-12-26"]
    )
    body = TestClient(main.app).get(
        "/metrics", headers={"Authorization": "Bearer metrics-test"}
    ).text
    assert "matekk_event_partitions_missing 1.0" in body
    alerts = (BACKEND / "monitoring/prometheus/alerts.yml").read_text()
    assert "matekk_event_partitions_missing > 0" in alerts


# --- retention


def test_retention_deletes_ordinary_logs_after_seven_days(monkeypatch, store, jobs):
    now = datetime.now(timezone.utc)
    with store() as session:
        session.add(Agent(agent_id="a", hostname="a"))
        session.flush()
        for days in (6, 8):
            session.add(IngestedEvent(
                agent_id="a", hostname="a", event_time=now, source_type="log",
                normalized_event={"days": days}, received_at=now - timedelta(days=days),
            ))
        session.commit()
    assert _run_once(monkeypatch, scheduler._event_retention_loop) == 60
    with store() as session:
        assert [row.normalized_event["days"] for row in session.scalars(select(IngestedEvent))] == [6]
    assert jobs == [("retention", "success")]


def test_retention_failure_is_recorded_and_retried(monkeypatch, store, jobs):
    def fail(*_args):
        raise RuntimeError("database down")

    monkeypatch.setattr(database, "cleanup_ingested_events", fail)
    assert _run_once(monkeypatch, scheduler._event_retention_loop) == 60
    assert jobs == [("retention", "failure")]


@pytest.mark.parametrize("queue_enabled", [True, False])
def test_evidence_retention_is_scheduled_once_a_day(monkeypatch, store, jobs, queue_enabled):
    calls, published, keys = [], [], set()

    class Client:
        def set(self, key, _value, nx, ex):
            return None if key in keys else (keys.add(key) or True)

    class Queue:
        client = Client()

        def publish(self, payload):
            published.append(payload)

    monkeypatch.setattr(scheduler, "REDIS_EVENT_QUEUE_ENABLED", queue_enabled)
    monkeypatch.setattr(scheduler, "get_event_queue", lambda **_kwargs: Queue())
    monkeypatch.setattr(scheduler, "cleanup_expired_reports", lambda: calls.append("clean"))
    monkeypatch.setattr(scheduler, "run_due_report_schedules", lambda: calls.append("reports"))
    monkeypatch.setattr(scheduler, "purge_expired_evidence", lambda: calls.append("purge"))
    delay = _run_once(monkeypatch, scheduler._evidence_retention_scheduler)
    if queue_enabled:
        _run_once(monkeypatch, scheduler._evidence_retention_scheduler)
        assert delay == 60
        assert calls == ["clean", "reports"] * 2
        assert published == [{"job_type": "purge_expired_evidence"}]
    else:
        assert delay == 24 * 60 * 60
        assert calls == ["clean", "reports", "purge"]


# --- SOAR


def _approved_workflow(store, monkeypatch, provider_result, on_error="fail"):
    """Queue a block-then-notify workflow and approve its block."""
    sent = []

    async def fake_connector(name, action, params):
        sent.append((name, action, params))
        return provider_result if action == "block_ip" else {"status": "completed"}

    monkeypatch.setattr(connectors, "execute_action", fake_connector)
    with store() as session:
        session.add(SoarSettings(id=1, automation_paused=False, global_dry_run=False))
        session.add(Agent(agent_id="a", hostname="a"))
        session.flush()
        session.add(DetectionAlert(
            agent_id="a", hostname="a", rule_id=1, level=10, description="Attack",
            source_ip="8.8.8.8",
        ))
        session.add(safety.SoarConnector(
            name="cf", connector_type="cloudflare_firewall", enabled=True, config={}
        ))
        session.commit()
    workflow = database.create_soar_workflow("Block and tell", None, {
        "trigger": {"type": "manual"},
        "steps": [
            {"id": "block", "type": "block_ip", "on_error": on_error, "params": {
                "target": "8.8.8.8", "reason": "Contain confirmed threat", "confirmation": "EXECUTE"}},
            {"id": "tell", "type": "notify", "params": {"text": "Block: $steps.block.output.status"}},
        ],
    }, dry_run_default=False)
    execution = database.enqueue_soar_execution(
        workflow["id"], {"_actor": {"sub": "analyst"}}, "resume-test"
    )
    return execution["id"], sent


def _status(store, execution_id):
    with store() as session:
        return session.get(SoarExecution, execution_id).status


@pytest.mark.parametrize(
    ("provider_result", "on_error", "final_status", "message"),
    [
        ({"status": "accepted", "operation_id": "op-1"}, "fail", "completed", "Block: completed"),
        ({"status": "failed", "error": "provider_down"}, "fail", "failed", None),
        ({"status": "failed", "error": "provider_down"}, "continue", "failed", "Block: failed"),
    ],
)
def test_approved_workflow_continues_through_the_three_soar_jobs(
    monkeypatch, store, provider_result, on_error, final_status, message
):
    execution_id, sent = _approved_workflow(store, monkeypatch, provider_result, on_error)

    _run_soar(monkeypatch, scheduler._soar_worker_loop)
    assert _status(store, execution_id) == "waiting_approval"

    # Nothing may move before a person approves.
    _run_once(monkeypatch, scheduler._soar_resume_worker_loop)
    _run_soar(monkeypatch, scheduler._soar_response_worker_loop)
    assert _status(store, execution_id) == "waiting_approval"
    assert sent == []

    request_id = safety.list_pending_approvals()[0]["request_id"]
    safety.decide_approval(request_id, {"sub": "approver"}, True)
    _run_once(monkeypatch, scheduler._soar_resume_worker_loop)
    assert _status(store, execution_id) == "waiting_approval"  # approved, not yet done

    # The workflow job leaves response actions to the response job.
    _run_soar(monkeypatch, scheduler._soar_worker_loop)
    assert sent == []
    _run_soar(monkeypatch, scheduler._soar_response_worker_loop)
    assert [call[1] for call in sent] == ["block_ip"]

    _run_once(monkeypatch, scheduler._soar_resume_worker_loop)
    _run_once(monkeypatch, scheduler._soar_resume_worker_loop)
    with store() as session:
        resumes = session.scalars(
            select(SoarOutbox).where(SoarOutbox.topic == "workflow.resume")
        ).all()
        assert len(resumes) == 1
    _run_soar(monkeypatch, scheduler._soar_worker_loop)

    assert _status(store, execution_id) == final_status
    assert [call[2]["text"] for call in sent[1:]] == ([message] if message else [])
    with store() as session:
        steps = session.scalars(select(SoarStepRun).order_by(SoarStepRun.id)).all()
        assert [(step.step_id, step.attempt) for step in steps][:2] == [("block", 1), ("block", 2)]


def _run_soar(monkeypatch, loop):
    """Process every waiting message, stopping at the first idle sleep."""
    assert _run_once(monkeypatch, loop) == 1


def test_expired_block_queues_its_rollback(monkeypatch, store, jobs):
    past = datetime.now(timezone.utc) - timedelta(minutes=1)
    with store() as session:
        session.add(SoarSettings(id=1, automation_paused=False, global_dry_run=False))
        session.add(SoarResponseAction(
            request_id="old-block", action="block_ip", target="8.8.8.8", target_type="ip",
            reason="Contain confirmed threat", status="completed", dry_run=False,
            payload_hash="0" * 64, requested_by_sub="a", requested_by_username="a",
            expires_at=past,
        ))
        session.commit()
    assert _run_once(monkeypatch, scheduler._soar_expiry_loop) == 30
    with store() as session:
        actions = {row.action: row.status for row in session.scalars(select(SoarResponseAction))}
        assert actions == {"block_ip": "expired", "unblock_ip": "accepted"}
        assert session.scalar(select(SoarOutbox.topic)) == "response.execute"
    assert jobs == [("response_expiry", "success")]


# --- SLA, saved searches, source health


def test_sla_notifications_are_broadcast(monkeypatch, store):
    sent = []

    async def broadcast(event, data):
        sent.append((event, data["text"], data["recipient_sub"]))

    monkeypatch.setattr(scheduler, "broadcast", broadcast)
    monkeypatch.setattr(database, "run_case_sla_escalations", lambda: [{
        "severity": "high", "message": "Case 7 is overdue", "notificationKey": "k",
        "recipientSub": "u1", "recipientTeam": None, "createdAt": "now",
    }])
    delay = _run_once(monkeypatch, scheduler._case_sla_escalation_loop)
    assert delay == scheduler.SLA_ESCALATION_SCAN_SECONDS
    assert sent == [("feed", "Case 7 is overdue", "u1")]


def test_saved_searches_run_with_their_owners_agents(monkeypatch, store):
    with store() as session:
        session.add(Agent(agent_id="mine", hostname="m", owner_user_id="analyst"))
        session.add(Agent(agent_id="other", hostname="o", owner_user_id="someone"))
        session.commit()
    monkeypatch.setattr(scheduler, "get_keycloak_assignment_directory", lambda: {"users": [
        {"sub": "analyst", "enabled": True, "roles": ["analyst"]},
        {"sub": "boss", "enabled": True, "roles": ["admin"]},
        {"sub": "gone", "enabled": False, "roles": ["admin"]},
    ]})
    monkeypatch.setattr(database, "claim_due_saved_searches", lambda: [
        {"id": owner, "owner_sub": owner, "query": {"text": "powershell"}, "schedule": {}}
        for owner in ("analyst", "boss", "gone")
    ])
    visible, completed, paused = [], [], []

    def search(_request, timeout_seconds):
        with database.SessionLocal() as session:
            visible.append(sorted(session.scalars(select(Agent.agent_id))))
        return {"total": len(visible[-1])}

    monkeypatch.setattr(scheduler, "execute_search", search)
    monkeypatch.setattr(database, "complete_scheduled_search",
                        lambda _id, owner, **result: completed.append((owner, result)))
    monkeypatch.setattr(database, "update_saved_search",
                        lambda owner, _id, change, _actor: paused.append((owner, change)))
    assert _run_once(monkeypatch, scheduler._saved_search_scheduler_loop) == 30
    assert visible == [["mine"], ["mine", "other"]]
    assert completed == [("analyst", {"result_count": 1}), ("boss", {"result_count": 2})]
    assert paused[0][0] == "gone"
    assert paused[0][1]["schedule"]["pause_reason"] == "owner_disabled"


def test_saved_searches_pause_without_a_user_directory(monkeypatch, store, caplog):
    monkeypatch.setattr(scheduler, "get_keycloak_assignment_directory", lambda: None)
    monkeypatch.setattr(database, "claim_due_saved_searches", lambda: pytest.fail("must not claim"))
    assert _run_once(monkeypatch, scheduler._saved_search_scheduler_loop) == 30
    assert "Scheduled searches are paused" in caplog.text


@pytest.mark.parametrize(("role", "agents"), [("analyst", ["mine"]), ("admin", ["mine", "other"])])
def test_scheduled_reports_only_read_the_owners_agents(monkeypatch, store, role, agents):
    now = datetime.now(timezone.utc)
    with store() as session:
        session.add(Agent(agent_id="mine", hostname="m", owner_user_id="owner"))
        session.add(Agent(agent_id="other", hostname="o", owner_user_id="someone"))
        session.add(reports.ReportSchedule(
            owner_sub="owner", owner_username="owner", report_type="alerts", format="csv",
            title="Daily", filters={}, frequency="daily", timezone_name="UTC", run_hour=2,
            run_minute=0, enabled=True, next_run=now - timedelta(minutes=1),
        ))
        session.commit()
    monkeypatch.setattr(reports, "SessionLocal", store)
    monkeypatch.setattr(reports, "get_keycloak_assignment_directory", lambda: {
        "users": [{"sub": "owner", "enabled": True, "roles": [role]}]})
    visible = []

    def export(*_args):
        with store() as session:
            visible.extend(sorted(session.scalars(select(Agent.agent_id))))

    monkeypatch.setattr(reports, "export_report", export)
    assert reports.run_due_report_schedules() == 1
    assert visible == agents


def test_source_health_changes_are_logged(monkeypatch, store, jobs, caplog):
    monkeypatch.setattr(scheduler, "run_source_health_check", lambda: [{
        "event_type": "degraded", "source_id": "sysmon", "status": "stale",
        "previous_status": "healthy",
    }])
    assert _run_once(monkeypatch, scheduler._source_health_monitor_loop) == 60
    assert "source=sysmon status=stale previous_status=healthy" in caplog.text
    assert jobs == [("source_health", "success")]


# --- locking, preview and the process itself


def test_jobs_are_skipped_while_another_process_runs_them(monkeypatch, store, jobs):
    _busy_lock(monkeypatch)
    for name in ("ensure_ingested_event_partitions", "cleanup_ingested_events",
                 "claim_soar_outbox", "enqueue_ready_soar_resumes",
                 "run_case_sla_escalations", "claim_due_saved_searches"):
        monkeypatch.setattr(database, name, lambda *_a, **_k: pytest.fail("job must not run"))
    for name in ("cleanup_expired_reports", "expire_due_blocks", "run_source_health_check"):
        monkeypatch.setattr(scheduler, name, lambda *_a, **_k: pytest.fail("job must not run"))
    monkeypatch.setattr(
        scheduler, "get_keycloak_assignment_directory", lambda: {"users": []}
    )
    for loop in scheduler.JOB_LOOPS:
        _run_once(monkeypatch, loop)
    assert jobs == []


def test_preview_counts_without_changing_anything(store):
    now = datetime.now(timezone.utc)
    with store() as session:
        session.add(Agent(agent_id="a", hostname="a"))
        session.flush()
        for days in (1, 8, 40):
            session.add(IngestedEvent(
                agent_id="a", hostname="a", event_time=now, source_type="log",
                normalized_event={}, received_at=now - timedelta(days=days),
            ))
        session.add(SoarOutbox(
            topic="response.execute", idempotency_key="k", payload={}, status="pending"
        ))
        session.commit()
    counts = scheduler.preview()
    assert counts["ordinary logs older than 7 days"] == 2
    assert counts["all logs older than 30 days"] == 1
    assert counts["SOAR response actions waiting to run"] == 1
    assert counts["SOAR workflows waiting to run"] == 0
    with store() as session:
        assert len(session.scalars(select(IngestedEvent)).all()) == 3


def test_scheduler_process_stays_up_and_stops_cleanly(tmp_path):
    heartbeat = tmp_path / "heartbeat"
    env = {
        **os.environ, "PYTHONPATH": str(BACKEND),
        "DATABASE_URL": f"sqlite:///{(tmp_path / 'empty.sqlite').as_posix()}",
        "REDIS_EVENT_QUEUE_ENABLED": "false",
        "SCHEDULER_HEARTBEAT_PATH": str(heartbeat),
    }
    # The database has no tables, so jobs fail. The process must survive that.
    process = subprocess.Popen(
        [sys.executable, "-m", "app.scheduler"], env=env, cwd=tmp_path,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    try:
        deadline = time.monotonic() + 60
        while not heartbeat.exists() and process.poll() is None and time.monotonic() < deadline:
            time.sleep(0.2)
        assert heartbeat.exists()
        time.sleep(3)
        assert process.poll() is None
        process.send_signal(signal.SIGTERM)
        output, _ = process.communicate(timeout=30)
    finally:
        process.kill()
    assert process.returncode == 0, output
    assert "Scheduler started with 10 jobs" in output
    assert "Ingested-event retention cleanup failed" in output


def test_compose_scheduler_can_reach_what_its_jobs_need():
    compose = yaml.safe_load((BACKEND.parent / "docker-compose.yml").read_text())
    service, api = compose["services"]["scheduler"], compose["services"]["api"]
    assert service["command"] == ["python", "-m", "app.scheduler"]
    assert "scheduler-heartbeat" in service["healthcheck"]["test"][-1]
    # Reports are files: cleaning up without the shared folder would orphan them.
    for name in ("REPORT_OUTPUT_DIR", "KEYCLOAK_DIRECTORY_ADMIN_BASE_URL"):
        assert service["environment"][name] == api["environment"][name]
    volume = "reportdata:/var/lib/cybercore/generated-reports"
    assert volume in service["volumes"] and volume in api["volumes"]
