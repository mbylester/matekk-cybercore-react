"""Team roles see every agent; agent-owner sees only its own."""
import asyncio
import time

import pytest
from fastapi.testclient import TestClient

from app.api.routes import dashboard
from app.core import oidc
from app.core.oidc import require_viewer
from app.main import app
from app.models.database_models import Agent, DetectionAlert
from app.repositories import database, rule_repository

client = TestClient(app)
TEAM_ROLES = ["admin", "analyst", "approver", "viewer"]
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
    def as_roles(*roles):
        claims = {"sub": "user-1", "realm_access": {"roles": list(roles)}}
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


@pytest.mark.parametrize("role", TEAM_ROLES)
def test_team_roles_see_alerts_and_agents_enrolled_by_someone_else(two_agents, sign_in, role):
    sign_in(role)
    assert _alert_hosts() == {"my-host", "their-host"}
    assert _agent_ids() == {"mine", "theirs"}


def test_agent_owner_sees_only_its_own_agents(two_agents, sign_in):
    sign_in("agent-owner")
    assert _alert_hosts() == {"my-host"}
    assert _agent_ids() == {"mine"}


def test_agent_owner_who_is_also_an_analyst_gets_the_team_view(two_agents, sign_in):
    sign_in("agent-owner", "analyst")
    assert _agent_ids() == {"mine", "theirs"}


def _stream_after_new_alerts(monkeypatch, *, broadcast_update=False):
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
            ids = await asyncio.to_thread(add_alerts)
            if broadcast_update:
                for alert_id, host in zip(ids, ("my-host", "their-host")):
                    await dashboard.broadcast("alert-update", {"id": alert_id, "hostname": host})
            marker = "event: alert-update" if broadcast_update else "event: alert-created"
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


@pytest.mark.parametrize("role", TEAM_ROLES)
def test_stream_sends_team_roles_alerts_from_every_agent(two_agents, sign_in, monkeypatch, role):
    sign_in(role)
    body = _stream_after_new_alerts(monkeypatch)
    assert "my-host" in body
    assert "their-host" in body


def test_stream_sends_agent_owner_only_its_own_new_alerts(two_agents, sign_in, monkeypatch):
    sign_in("agent-owner")
    body = _stream_after_new_alerts(monkeypatch)
    assert "my-host" in body
    assert "their-host" not in body


def test_stream_hides_other_agents_alert_updates_from_agent_owner(two_agents, sign_in, monkeypatch):
    sign_in("agent-owner")
    body = _stream_after_new_alerts(monkeypatch, broadcast_update=True)
    updates = body.split("event: alert-update")[1:]
    assert any("my-host" in item for item in updates)
    assert not any("their-host" in item for item in updates)


def test_ssh_brute_force_in_prod_reaches_an_analyst_who_does_not_own_the_agent(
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

    sign_in("analyst")
    alerts = client.get("/api/alerts", headers=AUTH).json()
    brute_force = [a for a in alerts if a["rule_id"] == 1100 and a["hostname"] == "web1"]
    assert brute_force
    assert brute_force[0]["source_ip"] == "203.0.113.7"

    sign_in("agent-owner")
    alerts = client.get("/api/alerts", headers=AUTH).json()
    assert not [a for a in alerts if a["hostname"] == "web1"]
