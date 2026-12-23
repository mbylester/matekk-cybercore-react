"""/api/stream: one shared read of changed alerts, sent only to users who may see them."""
import asyncio
import json

import pytest
from sqlalchemy import event

from app.api.routes import dashboard
from app.core import oidc
from app.core.oidc import require_viewer
from app.main import app
from app.models.database_models import Agent, DetectionAlert
from app.repositories import database

NOW = 1_800_000_000


def _clear():
    with database.SessionLocal() as session:
        session.query(DetectionAlert).delete()
        session.query(Agent).delete()
        session.commit()


@pytest.fixture(autouse=True)
def stream_setup(monkeypatch):
    """Two agents with different owners, tokens shaped `role:user`, and a fast poll."""

    def claims(token):
        role, sub = token.split(":")
        return {"sub": sub, "realm_access": {"roles": [role]}}

    monkeypatch.setattr(oidc, "_demo_auth_enabled", lambda: False)
    monkeypatch.setattr(oidc, "verify_access_token", claims)
    monkeypatch.setattr("app.main.verify_access_token", claims)
    monkeypatch.setattr(dashboard, "_STREAM_POLL_SECONDS", 0.05, raising=False)
    app.dependency_overrides.pop(require_viewer, None)
    _clear()
    with database.SessionLocal() as session:
        session.add_all([
            Agent(agent_id="mine", hostname="my-host", owner_user_id="user-1"),
            Agent(agent_id="theirs", hostname="their-host", owner_user_id="user-2"),
        ])
        session.commit()
    yield
    _clear()


def _alert(agent="mine", *, ts=NOW, rule_id=1001, source_ip="203.0.113.7"):
    database.save_alert(
        agent, "my-host" if agent == "mine" else "their-host", ts, rule_id, 5,
        "SSH authentication failed", source_ip, "x",
    )


class Tab:
    """One browser tab reading the stream straight from the ASGI app."""

    def __init__(self, token="admin:boss"):
        self.token = token
        self.body = ""
        self._closed = asyncio.Event()

    async def _receive(self):
        if not self.__dict__.setdefault("_requested", False):
            self._requested = True
            return {"type": "http.request", "body": b"", "more_body": False}
        await self._closed.wait()
        return {"type": "http.disconnect"}

    async def _send(self, message):
        self.body += message.get("body", b"").decode()

    async def __aenter__(self):
        scope = {
            "type": "http", "method": "GET", "path": "/api/stream", "raw_path": b"/api/stream",
            "query_string": b"", "http_version": "1.1", "scheme": "http",
            "headers": [(b"authorization", f"Bearer {self.token}".encode())],
            "server": ("t", 80), "client": ("t", 1), "root_path": "", "asgi": {"version": "3.0"},
        }
        self._task = asyncio.create_task(app(scope, self._receive, self._send))
        await self.until(lambda: "event: hello" in self.body)
        return self

    async def __aexit__(self, *_exc):
        self._closed.set()
        self._task.cancel()
        await asyncio.gather(self._task, return_exceptions=True)

    async def until(self, check, timeout=10):
        async with asyncio.timeout(timeout):
            while not check():
                await asyncio.sleep(0.01)

    def events(self, name):
        return [
            json.loads(frame.split("data: ", 1)[1])
            for frame in self.body.split("\n\n")
            if frame.startswith(f"event: {name}\n")
        ]


def test_a_repeat_firing_sends_an_update_with_the_new_count():
    async def run():
        _alert()
        async with Tab() as tab:
            _alert(ts=NOW + 1)
            await tab.until(lambda: tab.events("alert-update"))
            assert [item["occurrence_count"] for item in tab.events("alert-update")] == [2]
            assert tab.events("alert-created") == []

    asyncio.run(run())


def test_every_alert_of_a_large_burst_reaches_the_tab():
    async def run():
        async with Tab() as tab:
            with database.SessionLocal() as session:
                session.add_all(
                    DetectionAlert(agent_id="mine", hostname="my-host", rule_id=1001, level=5,
                                   description="x", source_ip=f"10.0.{n // 250}.{n % 250}", log="x")
                    for n in range(1200)
                )
                session.commit()
            await tab.until(lambda: "event: alert-created" in tab.body)
            await asyncio.sleep(0.5)
            assert len({item["id"] for item in tab.events("alert-created")}) == 1200
            assert len(tab.events("alert-created")) == 1200

    asyncio.run(run())


def test_open_tabs_share_one_read_and_an_idle_read_loads_no_alerts():
    loaded, queries = [], []

    async def activity(tabs):
        async with asyncio.timeout(30):
            opened = [await Tab(f"analyst:user-{n % 2 + 1}").__aenter__() for n in range(tabs)]
            loaded.clear(), queries.clear()
            await asyncio.sleep(0.6)
            seen = len(queries)
            for tab in opened:
                await tab.__aexit__()
        return seen

    def count_query(_conn, _cursor, statement, *_rest):
        if "alerts" in statement or "agents" in statement:
            queries.append(statement)

    def count_load(_target, _context):
        loaded.append(1)

    _alert()
    event.listen(database.engine, "before_cursor_execute", count_query)
    event.listen(DetectionAlert, "load", count_load)
    try:
        one = asyncio.run(activity(1))
        assert 0 < one
        eight = asyncio.run(activity(8))
    finally:
        event.remove(database.engine, "before_cursor_execute", count_query)
        event.remove(DetectionAlert, "load", count_load)
    assert loaded == []
    assert eight <= one * 1.5


def test_a_busy_activity_feed_does_not_hold_back_alerts(monkeypatch):
    async def run():
        async with Tab() as tab:
            async def chatter():
                while True:
                    await dashboard.broadcast("feed", {"text": "busy"})
                    await asyncio.sleep(0.02)

            noise = asyncio.create_task(chatter())
            try:
                _alert()
                await tab.until(lambda: tab.events("alert-created"), timeout=4)
            finally:
                noise.cancel()

    asyncio.run(run())


def test_a_shared_read_started_by_an_analyst_still_serves_an_admin():
    async def run():
        async with Tab("analyst:user-1") as analyst, Tab("admin:boss") as admin:
            _alert("mine")
            _alert("theirs")
            await admin.until(lambda: len(admin.events("alert-created")) == 2)
            await analyst.until(lambda: analyst.events("alert-created"))
            await asyncio.sleep(0.2)
            assert {item["hostname"] for item in analyst.events("alert-created")} == {"my-host"}

    asyncio.run(run())


def test_count_updates_follow_the_agents_current_owner():
    async def run():
        _alert("theirs")
        async with Tab("analyst:user-1") as new_owner, Tab("analyst:user-2") as old_owner:
            _alert("theirs", ts=NOW + 1)
            await old_owner.until(lambda: old_owner.events("alert-update"))
            assert new_owner.events("alert-update") == []

            database.set_agent_owner("theirs", "user-1")
            _alert("theirs", ts=NOW + 2)
            await new_owner.until(lambda: new_owner.events("alert-update"))
            await asyncio.sleep(0.2)
            assert [i["occurrence_count"] for i in new_owner.events("alert-update")] == [3]
            assert [i["occurrence_count"] for i in old_owner.events("alert-update")] == [2]

    asyncio.run(run())


def test_alerts_saved_while_a_read_fails_arrive_afterwards(monkeypatch):
    async def run():
        async with Tab() as tab:
            session_factory = database.SessionLocal
            failures = []

            def refuse():
                failures.append(1)
                raise ConnectionError("database down")

            monkeypatch.setattr(database, "SessionLocal", refuse)
            await tab.until(lambda: failures)
            monkeypatch.setattr(database, "SessionLocal", session_factory)
            _alert()
            await tab.until(lambda: tab.events("alert-created"))

    asyncio.run(run())
