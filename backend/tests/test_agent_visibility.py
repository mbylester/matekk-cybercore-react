"""Admins see every agent; everyone else sees only the agents they own."""
import asyncio
import time
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from app.api.routes import dashboard
from app.core import identity_directory, oidc
from app.core.oidc import require_viewer
from app.main import app
from app.models.database_models import Agent, DetectionAlert, DetectionIncident, EntityRiskState
from app.repositories import database, rule_repository

client = TestClient(app)
OWNER_ONLY_ROLES = ["analyst", "approver", "viewer", "agent-owner"]
AUTH = {"Authorization": "Bearer test-token"}


def _clear():
    with database.SessionLocal() as session:
        session.query(DetectionAlert).delete()
        session.query(Agent).delete()
        session.commit()


@pytest.fixture
def two_agents():
    _clear()
    with database.SessionLocal() as session:
        session.add_all([
            Agent(agent_id="mine", hostname="my-host", owner_user_id="user-1"),
            Agent(agent_id="theirs", hostname="their-host", owner_user_id="user-2"),
        ])
        session.flush()
        for agent_id, hostname in (("mine", "my-host"), ("theirs", "their-host")):
            session.add(DetectionAlert(
                agent_id=agent_id, hostname=hostname, rule_id=1100, level=10,
                description="SSH brute force", source_ip="203.0.113.7", log="x",
            ))
        session.commit()
    yield
    _clear()


@pytest.fixture
def sign_in(monkeypatch):
    def as_roles(*roles, sub="user-1"):
        claims = {"sub": sub, "realm_access": {"roles": list(roles)}}
        monkeypatch.setattr(oidc, "_demo_auth_enabled", lambda: False)
        monkeypatch.setattr(oidc, "verify_access_token", lambda _token: claims)
        monkeypatch.setattr("app.main.verify_access_token", lambda _token: claims)
        app.dependency_overrides.pop(require_viewer, None)
        return claims

    return as_roles


def _alert_hosts():
    response = client.get("/api/alerts", headers=AUTH)
    assert response.status_code == 200
    return {alert["hostname"] for alert in response.json()}


def _agent_ids():
    response = client.get("/api/detection/agents", headers=AUTH)
    assert response.status_code == 200
    return {agent["agent_id"] for agent in response.json()}


def test_admin_sees_alerts_and_agents_enrolled_by_someone_else(two_agents, sign_in):
    sign_in("admin")
    assert _alert_hosts() == {"my-host", "their-host"}
    assert _agent_ids() == {"mine", "theirs"}


@pytest.mark.parametrize("role", OWNER_ONLY_ROLES)
def test_other_roles_see_only_their_own_agents(two_agents, sign_in, role):
    sign_in(role)
    assert _alert_hosts() == {"my-host"}
    assert _agent_ids() == {"mine"}


def test_analyst_who_is_also_an_admin_sees_every_agent(two_agents, sign_in):
    sign_in("analyst", "admin")
    assert _agent_ids() == {"mine", "theirs"}


def _stream_after_new_alerts(monkeypatch, *, broadcast_update=False, before_alerts=None, wait_for=None):
    """Read /api/stream as a client while alerts land on both agents."""
    monkeypatch.setattr(dashboard, "_STREAM_POLL_SECONDS", 0.05, raising=False)

    def add_alerts():
        with database.SessionLocal() as session:
            rows = [
                DetectionAlert(agent_id=a, hostname=h, rule_id=1100, level=10,
                               description="SSH brute force", source_ip="203.0.113.8", log="x")
                for a, h in (("mine", "my-host"), ("theirs", "their-host"))
            ]
            session.add_all(rows)
            session.commit()
            return [str(row.id) for row in rows]

    async def run():
        chunks = []
        done = asyncio.Event()
        scope = {
            "type": "http", "method": "GET", "path": "/api/stream", "raw_path": b"/api/stream",
            "query_string": b"", "headers": [(b"authorization", b"Bearer test-token")],
            "http_version": "1.1", "scheme": "http", "server": ("t", 80), "client": ("t", 1),
            "root_path": "", "asgi": {"version": "3.0"},
        }
        requested = False

        async def receive():
            nonlocal requested
            if not requested:
                requested = True
                return {"type": "http.request", "body": b"", "more_body": False}
            await done.wait()
            return {"type": "http.disconnect"}

        async def send(message):
            if message["type"] == "http.response.start":
                assert message["status"] == 200
            chunks.append(message.get("body", b"").decode())

        task = asyncio.create_task(app(scope, receive, send))
        try:
            async with asyncio.timeout(10):
                while "event: hello" not in "".join(chunks):
                    await asyncio.sleep(0.01)
            if before_alerts:
                await asyncio.to_thread(before_alerts)
            ids = await asyncio.to_thread(add_alerts)
            if broadcast_update:
                for alert_id, host in zip(ids, ("my-host", "their-host")):
                    await dashboard.broadcast("alert-update", {"id": alert_id, "hostname": host})
            marker = wait_for or ("event: alert-update" if broadcast_update else "event: alert-created")
            async with asyncio.timeout(10):
                while marker not in "".join(chunks):
                    await asyncio.sleep(0.01)
            await asyncio.sleep(0.3)
        finally:
            done.set()
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        return "".join(chunks)

    return asyncio.run(run())


def test_stream_sends_admin_alerts_from_every_agent(two_agents, sign_in, monkeypatch):
    sign_in("admin")
    body = _stream_after_new_alerts(monkeypatch)
    assert "my-host" in body
    assert "their-host" in body


@pytest.mark.parametrize("role", OWNER_ONLY_ROLES)
def test_stream_sends_other_roles_only_their_own_new_alerts(two_agents, sign_in, monkeypatch, role):
    sign_in(role)
    body = _stream_after_new_alerts(monkeypatch)
    assert "my-host" in body
    assert "their-host" not in body


def test_stream_hides_other_agents_alert_updates_from_analyst(two_agents, sign_in, monkeypatch):
    sign_in("analyst")
    body = _stream_after_new_alerts(monkeypatch, broadcast_update=True)
    updates = body.split("event: alert-update")[1:]
    assert any("my-host" in item for item in updates)
    assert not any("their-host" in item for item in updates)


def test_ssh_brute_force_in_prod_reaches_the_agents_owner_and_admins_only(
    two_agents, sign_in, monkeypatch
):
    """40 failed logins from Fluent Bit, on an agent another user enrolled."""
    monkeypatch.setenv("DETECTION_ENVIRONMENT", "prod")
    monkeypatch.setattr(
        rule_repository, "get_states",
        lambda _environment=None: {"1001": {"enabled": True}, "1100": {"enabled": True}},
    )
    database.create_agent("web-1", "web1", "user-2", "enrolled-agent-token")
    now = time.time()
    records = [
        {
            "timestamp": now - 40 + index,
            "log_file": "/var/log/auth.log",
            "log": f"Dec 23 10:00:{index:02d} web1 sshd[{900 + index}]: Failed password "
                   "for root from 203.0.113.7 port 4000 ssh2",
            "source": "log", "source_type": "syslog",
            "platform": "linux", "channel": "linux-auth",
        }
        for index in range(40)
    ]
    ingested = client.post(
        "/api/events/fluent-bit", json=records, headers={"X-Agent-Key": "enrolled-agent-token"}
    )
    assert ingested.status_code == 200
    assert ingested.json()["accepted"] == 40

    def brute_force_alerts():
        alerts = client.get("/api/alerts", headers=AUTH).json()
        return [a for a in alerts if a["rule_id"] == 1100 and a["hostname"] == "web1"]

    sign_in("admin")
    assert brute_force_alerts()[0]["source_ip"] == "203.0.113.7"
    sign_in("analyst", sub="user-2")
    assert brute_force_alerts()
    sign_in("analyst")
    assert brute_force_alerts() == []


@pytest.fixture
def two_incidents(two_agents):
    def clear():
        with database.SessionLocal() as session:
            session.query(DetectionIncident).delete()
            session.query(EntityRiskState).delete()
            session.commit()

    clear()
    with database.SessionLocal() as session:
        now = datetime.now(timezone.utc)
        for alert in session.query(DetectionAlert).all():
            incident = DetectionIncident(
                incident_key=alert.hostname, hostname=alert.hostname, title=alert.hostname,
                level=10, risk_score=50, started_at=now, last_seen=now,
                event_timeline=[], event_fingerprints=[], entities={}, mitre_techniques=[],
            )
            session.add(incident)
            session.flush()
            alert.incident_id = incident.id
            session.add(EntityRiskState(
                entity_type="host", entity_value=alert.hostname, risk_score=50, last_seen=now
            ))
        session.commit()
    yield
    with database.SessionLocal() as session:
        session.query(DetectionAlert).update({"incident_id": None})
        session.commit()
    clear()


@pytest.mark.parametrize(
    ("role", "expected"),
    [("admin", {"my-host", "their-host"}), ("analyst", {"my-host"}), ("viewer", {"my-host"})],
)
def test_incidents_and_entity_risk_follow_agent_ownership(two_incidents, sign_in, role, expected):
    sign_in(role)
    incidents = client.get("/api/incidents", headers=AUTH).json()
    assert {incident["hostname"] for incident in incidents} == expected
    for incident in incidents:
        assert client.get(f"/api/incidents/{incident['id']}", headers=AUTH).status_code == 200
    risks = client.get("/api/incidents/entity-risk", headers=AUTH).json()
    assert {risk["entity_value"] for risk in risks} == expected


def _change_owner(agent_id, owner):
    return client.put(
        f"/api/agents/{agent_id}/owner", json={"owner_user_id": owner}, headers=AUTH
    )


@pytest.fixture
def directory(monkeypatch):
    """The Keycloak user list, already loaded from the realm."""
    content = {"users": [
        {"sub": "user-1", "username": "ana", "enabled": True},
        {"sub": "user-2", "username": "ben", "enabled": True},
        {"sub": "left", "username": "old", "enabled": False},
    ]}
    monkeypatch.setattr(identity_directory, "get_keycloak_assignment_directory", lambda: content)
    return content


def test_changing_the_owner_moves_the_agent_and_its_alerts(two_agents, sign_in, directory):
    sign_in("admin", sub="boss")
    response = _change_owner("theirs", " user-1 ")
    assert response.status_code == 200
    assert response.json() == {"agent_id": "theirs", "owner_user_id": "user-1"}

    sign_in("analyst", sub="user-1")
    assert _agent_ids() == {"mine", "theirs"}
    assert _alert_hosts() == {"my-host", "their-host"}
    sign_in("analyst", sub="user-2")
    assert _agent_ids() == set()
    assert _alert_hosts() == set()


def test_owner_change_is_audited_with_old_and_new_owner(
    two_agents, sign_in, directory, monkeypatch
):
    recorded = []
    monkeypatch.setattr(database, "record_audit_event", lambda *args: recorded.append(args))
    sign_in("admin", sub="boss")
    assert _change_owner("theirs", "user-1").status_code == 200
    (_, target, action, actor, details), = recorded
    assert (target, action, actor["sub"]) == ("theirs", "agent_owner_changed", "boss")
    assert details == {
        "outcome": "success", "previous_owner_user_id": "user-2", "owner_user_id": "user-1",
    }


@pytest.mark.parametrize("role", OWNER_ONLY_ROLES)
def test_only_admins_can_change_the_owner(two_agents, sign_in, role):
    sign_in(role)
    assert _change_owner("mine", "user-2").status_code == 403
    assert _agent_ids() == {"mine"}


def test_changing_the_owner_rejects_unknown_agents_and_blank_owners(two_agents, sign_in, directory):
    sign_in("admin")
    assert _change_owner("missing", "user-1").status_code == 404
    assert _change_owner("theirs", "   ").status_code == 422


@pytest.mark.parametrize("new_owner, visible", [("user-1", True), ("user-2", False)])
def test_open_stream_follows_an_owner_change(two_agents, sign_in, monkeypatch, new_owner, visible):
    """The stream stays connected, so it must not keep the ownership it opened with."""
    agent_id, host = ("theirs", "their-host") if visible else ("mine", "my-host")
    sign_in("analyst")
    body = _stream_after_new_alerts(
        monkeypatch, broadcast_update=True,
        before_alerts=lambda: database.set_agent_owner(agent_id, new_owner),
        wait_for=": keep-alive",
    )
    assert (host in body) is visible


@pytest.mark.parametrize("owner, code", [
    ("user-11", "unknown_owner"), ("ana", "unknown_owner"), ("left", "owner_disabled"),
])
def test_an_owner_who_cannot_sign_in_is_rejected(two_agents, sign_in, directory, owner, code):
    sign_in("admin", sub="user-2")
    response = _change_owner("theirs", owner)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == code
    sign_in("viewer", sub="user-2")
    assert _agent_ids() == {"theirs"}


def test_owner_is_not_changed_when_the_user_list_is_not_set_up(two_agents, sign_in, monkeypatch):
    monkeypatch.setattr(identity_directory, "get_keycloak_assignment_directory", lambda: None)
    sign_in("admin", sub="user-2")
    response = _change_owner("theirs", "user-1")
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "directory_not_configured"
    sign_in("viewer", sub="user-2")
    assert _agent_ids() == {"theirs"}


def test_a_user_created_after_the_list_was_cached_can_be_the_owner(two_agents, sign_in, monkeypatch):
    lists = [{"users": []}, {"users": [{"sub": "user-3", "username": "new", "enabled": True}]}]
    cleared = []
    monkeypatch.setattr(
        identity_directory, "get_keycloak_assignment_directory", lambda: lists[len(cleared)]
    )
    monkeypatch.setattr(identity_directory, "_clear_directory_cache", lambda: cleared.append(1))
    sign_in("admin")
    assert _change_owner("theirs", "user-3").status_code == 200
    assert cleared == [1]
