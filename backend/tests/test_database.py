from types import SimpleNamespace

from sqlalchemy.exc import IntegrityError

from app.repositories import database


def test_touch_agent_recovers_from_concurrent_insert(monkeypatch):
    existing_agent = SimpleNamespace()

    class Session:
        def __init__(self):
            self.get_calls = 0
            self.commit_calls = 0
            self.rollback_calls = 0

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, traceback):
            return False

        def get(self, model, agent_id):
            self.get_calls += 1
            return None if self.get_calls == 1 else existing_agent

        def add(self, agent):
            pass

        def commit(self):
            self.commit_calls += 1
            if self.commit_calls == 1:
                raise IntegrityError("insert agent", {}, Exception("duplicate key"))

        def rollback(self):
            self.rollback_calls += 1

    session = Session()
    monkeypatch.setattr(database, "SessionLocal", lambda: session)

    database.touch_agent("agent-1", "host-1")

    assert session.rollback_calls == 1
    assert session.commit_calls == 2
    assert existing_agent.hostname == "host-1"
    assert existing_agent.last_seen is not None
