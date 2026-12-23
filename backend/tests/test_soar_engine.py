import asyncio
import hashlib
import hmac
import json
import os
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from fastapi.testclient import TestClient

from app.models import Agent, Base, DetectionAlert, SoarExecution, SoarResponseAction, SoarSettings, SoarWorkflow
from app.main import app
from app.repositories import database
from app.services import safety, soar
from test_ingest_outages import POSTGRES_BIN, PostgresServer


def _setup_safety_database(monkeypatch, *, global_dry_run):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(safety.database, "SessionLocal", session_factory)
    with session_factory() as session:
        session.add(Agent(agent_id="test-agent", hostname="test-host"))
        session.add(DetectionAlert(id=1, agent_id="test-agent", hostname="test-host", rule_id=1,
            level=10, description="Test alert", source_ip="198.51.100.7", log="Test event"))
        session.add(DetectionAlert(id=2, agent_id="test-agent", hostname="test-host", rule_id=1,
            level=10, description="Test alert", source_ip="8.8.8.8", log="Test event"))
        session.add(SoarSettings(id=1, automation_paused=False, global_dry_run=global_dry_run))
        session.commit()
    return engine


def test_validate_workflow_normalizes_ordered_steps_and_rejects_unknown_types():
    normalized = soar.validate_workflow({"trigger": {"type": "manual"}, "steps": [
        {"name": "lookup", "type": "enrich", "params": {"indicator": "$exec.ip"}},
    ]})
    assert normalized["steps"][0]["id"] == "lookup"
    assert normalized["steps"][0]["timeout_seconds"] == 30

    with pytest.raises(HTTPException):
        soar.validate_workflow({"steps": [{"id": "x", "type": "arbitrary_code"}]})


def test_resolve_step_references_and_condition_operators():
    context = {"exec": {"ip": "198.51.100.7"}, "enrich": {"output": {"score": 90}}}
    assert soar.resolve({"ip": "$exec.ip", "score": "$enrich.output.score"}, context) == {
        "ip": "198.51.100.7", "score": 90,
    }
    assert soar._condition({"gte": ["$enrich.output.score", 80]}, context)
    assert not soar._condition({"eq": ["$exec.ip", "203.0.113.9"]}, context)


def test_workflow_conditions_data_mapping_and_forward_branch(monkeypatch):
    engine = _setup_safety_database(monkeypatch, global_dry_run=False)
    calls = []
    monkeypatch.setattr(soar.database, "create_soar_execution", lambda *_args, **_kwargs: {"id": 94})
    monkeypatch.setattr(soar.database, "update_soar_execution", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(soar, "_record_step", lambda *_args, **_kwargs: None)

    async def fake_action(action, _context):
        calls.append((action["id"], action["params"]))
        if action["id"] == "lookup":
            return {"status": "completed", "confidence": 91}
        return {"status": "completed"}

    monkeypatch.setattr(soar, "execute_action", fake_action)
    workflow = {"id": 9, "mode": "native", "dry_run_default": False, "definition": {"steps": [
        {"id": "lookup", "type": "enrich", "params": {"ip": "$exec.ip"}},
        {"id": "route_high", "type": "notify", "params": {"text": "score=$steps.lookup.output.confidence"},
         "when": {"gte": ["$steps.lookup.output.confidence", 80]}, "on_success": "finish"},
        {"id": "low_path", "type": "create_case", "params": {"title": "Low reputation"}},
        {"id": "finish", "type": "notify", "params": {"text": "Done for $trigger.ip"}},
    ]}}
    result = asyncio.run(soar.execute_workflow(workflow, {"ip": "8.8.8.8"}))
    assert result["status"] == "completed"
    assert [step["step_id"] for step in result["results"]] == ["lookup", "route_high", "finish"]
    assert calls[1] == ("route_high", {"text": "score=91"})
    assert calls[2] == ("finish", {"text": "Done for 8.8.8.8"})
    engine.dispose()


def test_workflow_rejects_backward_branch_to_prevent_loops():
    with pytest.raises(HTTPException) as error:
        soar.validate_workflow({"steps": [
            {"id": "first", "type": "notify", "on_success": "second"},
            {"id": "second", "type": "notify", "on_error": "first"},
        ]})
    assert error.value.status_code == 422


def test_alert_created_trigger_is_queued_atomically_and_synthetic_stays_dry_run(monkeypatch):
    engine = _setup_safety_database(monkeypatch, global_dry_run=False)
    monkeypatch.setattr(database, "ALERT_CREATED_WORKFLOWS_ENABLED", True)
    workflow = database.create_soar_workflow("Alert trigger test", None,
        {"trigger": {"type": "alert_created"}, "steps": [
            {"id": "notify", "type": "notify", "params": {"text": "Alert $trigger.alert_id"}}
        ]}, enabled=True, mode="native", dry_run_default=False)
    database.save_alert("test-agent", "test-host", 1_800_000_000, 44, 8,
        "Synthetic workflow trigger", "8.8.8.8", "safe test event", synthetic=True,
        threat_intel_matches=[{"type": "ip", "value": "8.8.8.8",
                               "source": "test-feed", "confidence": 91}])
    with database.SessionLocal() as session:
        executions = session.query(SoarExecution).filter_by(workflow_id=workflow["id"]).all()
        assert len(executions) == 1
        assert executions[0].trigger_type == "alert_created"
        assert executions[0].synthetic is True
        assert executions[0].dry_run is True
        assert executions[0].input["trigger"]["alert"]["level"] == 8
        assert executions[0].input["trigger"]["alert"]["threat_intel_confidence"] == 91
        assert executions[0].input["trigger"]["alert"]["threat_intel_matches"][0][
            "source"
        ] == "test-feed"
        execution_id = executions[0].id
    assert asyncio.run(soar.process_one_queued_workflow("test-worker")) is True
    with database.SessionLocal() as session:
        execution = session.get(SoarExecution, execution_id)
        assert execution.status == "dry_run"
    engine.dispose()


def test_alert_created_workflows_are_disabled_by_default_for_alert_only_ingestion(monkeypatch):
    engine = _setup_safety_database(monkeypatch, global_dry_run=False)
    monkeypatch.setattr(database, "ALERT_CREATED_WORKFLOWS_ENABLED", False)
    workflow = database.create_soar_workflow(
        "Alert-only test",
        None,
        {
            "trigger": {"type": "alert_created"},
            "steps": [{"id": "notify", "type": "notify", "params": {"text": "Alert"}}],
        },
        enabled=True,
        mode="native",
        dry_run_default=False,
    )

    database.save_alert(
        "test-agent",
        "test-host",
        1_800_000_000,
        44,
        8,
        "Live event alert",
        "198.51.100.7",
        "safe test event",
        synthetic=False,
    )

    with database.SessionLocal() as session:
        executions = session.query(SoarExecution).filter_by(workflow_id=workflow["id"]).all()
        assert executions == []
        assert session.query(DetectionAlert).filter_by(rule_id=44).count() == 1
    engine.dispose()


def test_workflow_edit_keeps_queued_execution_on_its_original_version(monkeypatch):
    engine = _setup_safety_database(monkeypatch, global_dry_run=True)
    first_definition = {"trigger": {"type": "manual"}, "steps": [
        {"id": "first", "type": "callback", "params": {}}
    ]}
    workflow = database.create_soar_workflow("Version test", None, first_definition)
    queued = database.enqueue_soar_execution(workflow["id"], {}, "versioned-run-1")
    second_definition = {"trigger": {"type": "manual"}, "steps": [
        {"id": "second", "type": "callback", "params": {}}
    ]}
    updated = database.update_soar_workflow(workflow["id"], "Version test", None, second_definition)
    assert updated["definition_version"] == 2
    snapshot = database.get_soar_workflow_for_execution(workflow["id"], queued["id"])
    assert snapshot["definition"] == first_definition
    assert snapshot["definition_version"] == 1
    engine.dispose()


def test_synthetic_execution_never_invokes_destructive_action(monkeypatch):
    engine = _setup_safety_database(monkeypatch, global_dry_run=True)
    monkeypatch.setattr(soar.database, "create_soar_execution", lambda *_args, **_kwargs: {"id": 51})
    monkeypatch.setattr(soar.database, "update_soar_execution", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(soar, "_record_step", lambda *_args, **_kwargs: None)

    async def forbidden(*_args, **_kwargs):
        raise AssertionError("destructive action handler must never run")

    monkeypatch.setattr(soar, "execute_action", forbidden)
    result = asyncio.run(soar.execute_workflow({"id": 2, "mode": "native", "dry_run_default": False,
        "definition": {"steps": [{"id": "block", "type": "block_ip", "params": {"target": "198.51.100.7"}}]}},
        {"synthetic": True, "ip": "198.51.100.7"}))
    assert result["status"] == "dry_run", result
    assert result["results"][0]["status"] == "dry_run"
    engine.dispose()


def test_response_action_is_gated_even_when_workflow_is_not_dry_run(monkeypatch):
    engine = _setup_safety_database(monkeypatch, global_dry_run=False)
    monkeypatch.setattr(soar.database, "create_soar_execution", lambda *_args, **_kwargs: {"id": 52})
    monkeypatch.setattr(soar.database, "update_soar_execution", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(soar, "_record_step", lambda *_args, **_kwargs: None)

    async def forbidden(*_args, **_kwargs):
        raise AssertionError("block action must wait for safety/approval implementation")

    monkeypatch.setattr(soar, "execute_action", forbidden)
    result = asyncio.run(soar.execute_workflow({"id": 2, "mode": "native", "dry_run_default": False,
        "definition": {"steps": [{"id": "block", "type": "block_ip", "params": {
            "target": "8.8.8.8", "reason": "Contain this test threat", "confirmation": "EXECUTE"}}]}},
        {"dry_run": False}))
    assert result["status"] == "waiting_approval", result
    assert result["results"][0]["status"] == "waiting_approval"
    engine.dispose()


def test_host_isolation_fails_closed_until_a_provider_is_configured(monkeypatch):
    engine = _setup_safety_database(monkeypatch, global_dry_run=False)
    monkeypatch.setattr(soar.database, "create_soar_execution", lambda *_args, **_kwargs: {"id": 53})
    monkeypatch.setattr(soar.database, "update_soar_execution", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(soar, "_record_step", lambda *_args, **_kwargs: None)
    result = asyncio.run(soar.execute_workflow({"id": 2, "mode": "native", "dry_run_default": False,
        "definition": {"steps": [{"id": "isolate", "type": "isolate_host", "params": {
            "target": "test-host", "reason": "Isolate confirmed compromised host", "confirmation": "EXECUTE"}}]}},
        {"reason": "Isolate confirmed compromised host", "confirmation": "EXECUTE"}))
    assert result["status"] == "failed"
    assert result["results"][0]["error"] == "isolation_connector_not_configured"
    assert safety.list_pending_approvals() == []
    engine.dispose()


def test_live_shuffle_requires_distinct_approver_before_dispatch(monkeypatch):
    engine = _setup_safety_database(monkeypatch, global_dry_run=False)
    workflow = {"id": 7, "mode": "shuffle_api", "shuffle_workflow_id": "remote-42",
                "definition": {"steps": [{"id": "lookup", "type": "enrich"}]}}
    context = {"_request_id": "manual-42", "reason": "Investigate confirmed test incident",
               "_actor": {"sub": "analyst-1", "username": "analyst"}}
    with safety.database.SessionLocal() as session:
        session.add(SoarWorkflow(id=7, name="Shuffle test", definition=workflow["definition"],
            mode="shuffle_api", shuffle_workflow_id="remote-42", dry_run_default=False))
        session.add(SoarExecution(id=42, workflow_id=7, request_id="manual-42", status="waiting_approval",
            input=context, dry_run=False, synthetic=False, trigger_type="manual"))
        session.commit()

    result = safety.ensure_shuffle_execution_approval(42, workflow, context, context["_actor"])
    assert result["status"] == "pending"
    with pytest.raises(HTTPException) as error:
        safety.decide_approval(result["request_id"], {"sub": "analyst-1", "username": "analyst"}, True)
    assert error.value.status_code == 403
    decision = safety.decide_approval(result["request_id"], {"sub": "approver-1", "username": "approver"}, True)
    assert decision["approval_status"] == "approved"
    with safety.database.SessionLocal() as session:
        execution = session.get(SoarExecution, 42)
        assert execution.status == "queued"
        assert execution.input == context
        assert session.scalar(select(safety.SoarOutbox).where(
            safety.SoarOutbox.idempotency_key == "workflow.execute:shuffle-approved:42")) is not None
    engine.dispose()


def test_native_workflow_api_dry_run_end_to_end(monkeypatch):
    engine = _setup_safety_database(monkeypatch, global_dry_run=True)
    client = TestClient(app)
    created = client.post("/api/soar/workflows", json={"name": "API dry-run check", "mode": "native",
        "dry_run_default": False, "definition": {"trigger": {"type": "manual"}, "steps": [
            {"id": "notify_ops", "type": "notify", "params": {"text": "Test $exec.ip"}}
        ]}})
    assert created.status_code == 201, created.text
    queued = client.post(f"/api/soar/workflows/{created.json()['id']}/execute",
        headers={"Idempotency-Key": "api-dry-run-e2e"}, json={"ip": "8.8.8.8"})
    assert queued.status_code == 200, queued.text
    assert queued.json()["status"] == "queued"

    assert asyncio.run(soar.process_one_queued_workflow("test-worker")) is True
    execution = client.get(f"/api/soar/executions/{queued.json()['id']}")
    assert execution.status_code == 200, execution.text
    assert execution.json()["status"] == "dry_run"
    assert execution.json()["result"]["results"][0]["status"] == "dry_run"
    engine.dispose()


def test_native_response_action_api_waits_for_approver(monkeypatch):
    engine = _setup_safety_database(monkeypatch, global_dry_run=False)
    client = TestClient(app)
    created = client.post("/api/soar/workflows", json={"name": "API approval check", "mode": "native",
        "dry_run_default": False, "definition": {"trigger": {"type": "manual"}, "steps": [
            {"id": "block_test_ip", "type": "block_ip", "params": {
                "target": "8.8.8.8", "reason": "Contain confirmed test threat", "confirmation": "EXECUTE"}}
        ]}})
    assert created.status_code == 201, created.text
    queued = client.post(f"/api/soar/workflows/{created.json()['id']}/execute",
        headers={"Idempotency-Key": "api-approval-e2e"}, json={
            "reason": "Contain confirmed test threat", "confirmation": "EXECUTE"})
    assert queued.status_code == 200, queued.text
    assert asyncio.run(soar.process_one_queued_workflow("test-worker")) is True
    execution = client.get(f"/api/soar/executions/{queued.json()['id']}").json()
    assert execution["status"] == "waiting_approval"
    assert execution["result"]["results"][0]["status"] == "waiting_approval"
    approval = safety.list_pending_approvals()[0]
    decision = safety.decide_approval(approval["request_id"],
        {"sub": "test-approver", "username": "approver"}, True)
    assert decision["approval_status"] == "approved"
    assert safety.list_pending_approvals() == []
    engine.dispose()


def test_shuffle_dry_run_never_calls_remote_service(monkeypatch):
    engine = _setup_safety_database(monkeypatch, global_dry_run=True)
    client = TestClient(app)
    created = client.post("/api/soar/workflows", json={"name": "Shuffle dry-run check", "mode": "shuffle_api",
        "shuffle_workflow_id": "remote-test-1", "dry_run_default": False,
        "definition": {"trigger": {"type": "manual"}, "steps": []}})
    assert created.status_code == 201, created.text
    queued = client.post(f"/api/soar/workflows/{created.json()['id']}/execute",
        headers={"Idempotency-Key": "shuffle-dry-run-e2e"}, json={
            "reason": "Confirm safe Shuffle dry run", "confirmation": "EXECUTE"})
    assert queued.status_code == 200, queued.text

    async def forbidden_client(*_args, **_kwargs):
        raise AssertionError("dry-run must not call Shuffle")

    monkeypatch.setattr(soar.httpx, "AsyncClient", forbidden_client)
    assert asyncio.run(soar.process_one_queued_workflow("test-worker")) is True
    execution = client.get(f"/api/soar/executions/{queued.json()['id']}").json()
    assert execution["status"] == "dry_run"
    engine.dispose()


CALLBACK_SECRET = "test-callback-secret-with-at-least-32-bytes"


def _signed(raw, delivery_id, *, age=0, secret=CALLBACK_SECRET):
    timestamp = str(int(time.time()) - age)
    signed = f"{timestamp}\n{delivery_id}\n".encode() + raw
    return {"X-SOAR-Timestamp": timestamp, "X-SOAR-Delivery-ID": delivery_id,
        "X-SOAR-Signature": "sha256=" + hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest(),
        "Content-Type": "application/json"}


@pytest.fixture
def signed_routes(monkeypatch):
    """One accepted Shuffle run (86), one response action, and two webhook workflows."""
    engine = _setup_safety_database(monkeypatch, global_dry_run=False)
    monkeypatch.setattr(safety, "SOAR_CALLBACK_SECRET", CALLBACK_SECRET)
    with safety.database.SessionLocal() as session:
        session.add(SoarExecution(id=86, workflow_id=None, request_id="shuffle-callback-86",
            status="accepted", mode="shuffle_api", dry_run=False, synthetic=False, trigger_type="manual"))
        session.add(SoarResponseAction(request_id="action-1", action="block_ip", target="8.8.8.8",
            target_type="ip", reason="Contain test threat", status="accepted", dry_run=False,
            payload_hash="0" * 64, requested_by_sub="test", requested_by_username="test"))
        session.commit()
    client = TestClient(app)
    for name in ("Webhook one", "Webhook two"):
        created = client.post("/api/soar/workflows", json={"name": name, "mode": "native",
            "definition": {"trigger": {"type": "webhook"}, "steps": []}})
        assert created.status_code == 201, created.text
    yield client
    engine.dispose()


def _webhook_runs():
    with safety.database.SessionLocal() as session:
        return session.scalar(select(func.count()).select_from(SoarExecution)
            .where(SoarExecution.trigger_type == "webhook"))


SIGNED_REQUESTS = [
    ("/api/soar/callbacks/shuffle", b'{"request_id":"shuffle-callback-86","status":"completed"}', 200),
    ("/api/soar/callbacks/response-actions", b'{"request_id":"action-1","status":"completed"}', 200),
    ("/api/soar/webhooks/1", b'{"event":"test"}', 202),
]


@pytest.mark.parametrize(("path", "raw", "accepted"), SIGNED_REQUESTS)
def test_replayed_webhook_is_refused(signed_routes, path, raw, accepted):
    headers = _signed(raw, "delivery-1")
    first = signed_routes.post(path, content=raw, headers=headers)
    replay = signed_routes.post(path, content=raw, headers=headers)
    assert first.status_code == accepted, first.text
    assert replay.status_code == 409, replay.text
    assert _webhook_runs() == (1 if "webhooks" in path else 0)


@pytest.mark.parametrize(("path", "raw", "accepted"), SIGNED_REQUESTS)
def test_old_or_future_webhook_is_refused(signed_routes, path, raw, accepted):
    for age in (301, -310):
        refused = signed_routes.post(path, content=raw, headers=_signed(raw, "delivery-1", age=age))
        assert refused.status_code == 401, refused.text
    # A refused request does not use up its delivery ID.
    recent = signed_routes.post(path, content=raw, headers=_signed(raw, "delivery-1", age=280))
    assert recent.status_code == accepted, recent.text


@pytest.mark.parametrize(("path", "raw", "accepted"), SIGNED_REQUESTS)
def test_signature_covers_timestamp_and_delivery_id(signed_routes, path, raw, accepted):
    signed = _signed(raw, "delivery-1", age=60)
    body_only = "sha256=" + hmac.new(CALLBACK_SECRET.encode(), raw, hashlib.sha256).hexdigest()
    for change in (
        {"X-SOAR-Delivery-ID": "delivery-2"},
        {"X-SOAR-Timestamp": str(int(time.time()))},
        {"X-SOAR-Timestamp": "not-a-number"},
        {"X-SOAR-Signature": "sha256=invalid"},
        {"X-SOAR-Signature": body_only},
    ):
        response = signed_routes.post(path, content=raw, headers={**signed, **change})
        assert response.status_code == 401, (change, response.text)
    for missing in ("X-SOAR-Timestamp", "X-SOAR-Delivery-ID", "X-SOAR-Signature"):
        headers = {name: value for name, value in signed.items() if name != missing}
        assert signed_routes.post(path, content=raw, headers=headers).status_code == 401, missing
    assert signed_routes.post(path, content=raw, headers=signed).status_code == accepted


def test_webhook_cannot_be_replayed_to_another_route(signed_routes):
    raw = b'{"request_id":"shuffle-callback-86","status":"completed"}'
    headers = _signed(raw, "delivery-1")
    assert signed_routes.post("/api/soar/webhooks/1", content=raw, headers=headers).status_code == 202
    for path in ("/api/soar/webhooks/2", "/api/v1/soar/webhooks/1", "/api/soar/callbacks/shuffle"):
        assert signed_routes.post(path, content=raw, headers=headers).status_code == 409, path
    assert _webhook_runs() == 1


def test_webhook_can_be_retried_after_a_failure(signed_routes, monkeypatch):
    """The delivery ID is only used up when the request is saved."""
    raw = b'{"request_id":"shuffle-callback-86","status":"completed"}'
    headers = _signed(raw, "delivery-1")
    client = TestClient(app, raise_server_exceptions=False)
    with monkeypatch.context() as broken:
        broken.setattr(safety, "_audit", lambda *_a, **_k: 1 / 0)
        assert client.post("/api/soar/callbacks/shuffle", content=raw, headers=headers).status_code == 500
    assert client.post("/api/soar/callbacks/shuffle", content=raw, headers=headers).status_code == 200


@pytest.mark.skipif(os.name == "nt" or not POSTGRES_BIN, reason="PostgreSQL programs are required")
def test_simultaneous_copies_of_a_webhook_run_once_on_postgresql(monkeypatch):
    """Copies that arrive together, on two routes, must not both be accepted."""
    with tempfile.TemporaryDirectory() as directory:
        server = PostgresServer(Path(directory))
        server.start()
        engine = create_engine(server.url, pool_size=8)
        try:
            Base.metadata.create_all(engine)
            monkeypatch.setattr(database, "SessionLocal", sessionmaker(bind=engine, expire_on_commit=False))
            monkeypatch.setattr(safety, "SOAR_CALLBACK_SECRET", CALLBACK_SECRET)
            with database.SessionLocal() as session:
                session.add_all(SoarWorkflow(name=name, mode="native", enabled=True,
                    definition={"trigger": {"type": "webhook"}, "steps": []}) for name in ("one", "two"))
                session.commit()
            client = TestClient(app, raise_server_exceptions=False)
            raw = b'{"event":"test"}'
            headers = _signed(raw, "delivery-1")
            with ThreadPoolExecutor(8) as pool:
                statuses = list(pool.map(lambda copy: client.post(
                    f"/api/soar/webhooks/{copy % 2 + 1}", content=raw, headers=headers).status_code, range(8)))
            assert sorted(statuses) == [202] + [409] * 7
            assert _webhook_runs() == 1
        finally:
            engine.dispose()
            server.stop()


def test_shuffle_callback_requires_signature_and_rejects_replay(monkeypatch):
    engine = _setup_safety_database(monkeypatch, global_dry_run=False)
    secret = "test-callback-secret-with-at-least-32-bytes"
    monkeypatch.setattr(safety, "SOAR_CALLBACK_SECRET", secret)
    with safety.database.SessionLocal() as session:
        session.add(SoarExecution(id=86, workflow_id=None, request_id="shuffle-callback-86",
            status="accepted", mode="shuffle_api", dry_run=False, synthetic=False, trigger_type="manual"))
        session.commit()
    raw = json.dumps({"request_id": "shuffle-callback-86", "status": "completed",
        "external_execution_id": "remote-exec-86"}, separators=(",", ":")).encode()
    client = TestClient(app)
    headers = _signed(raw, "callback-delivery-86", secret=secret)
    first = client.post("/api/soar/callbacks/shuffle", content=raw, headers=headers)
    replay = client.post("/api/soar/callbacks/shuffle", content=raw, headers=headers)
    assert first.status_code == 200, first.text
    assert first.json()["status"] == "completed"
    assert replay.status_code == 409, replay.text
    invalid = client.post("/api/soar/callbacks/shuffle", content=raw,
        headers={**headers, "X-SOAR-Delivery-ID": "bad-signature", "X-SOAR-Signature": "sha256=invalid"})
    assert invalid.status_code == 401
    engine.dispose()

