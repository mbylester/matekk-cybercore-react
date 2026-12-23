import os
import shutil
import tempfile
from pathlib import Path

import pytest
from fastapi import Depends

_test_database_dir: str | None = None
_database_url = os.environ.get("DATABASE_URL", "").strip()
if not _database_url:
    _test_database_dir = tempfile.mkdtemp(prefix="cybercore-pytest-")
    _database_url = f"sqlite:///{(Path(_test_database_dir) / 'test.sqlite').as_posix()}"
    os.environ["DATABASE_URL"] = _database_url
elif not _database_url.startswith("sqlite:") and os.environ.get(
    "CYBERCORE_ALLOW_NON_SQLITE_TEST_DATABASE"
) != "1":
    raise RuntimeError(
        "Backend tests refuse non-SQLite DATABASE_URL values by default. "
        "Use an isolated SQLite URL, or explicitly set "
        "CYBERCORE_ALLOW_NON_SQLITE_TEST_DATABASE=1 for a disposable database."
    )

try:  # fakeredis 2.40 inspects redis-py decorators via function closures, which
    # Python 3.14 no longer exposes for built-in method descriptors.
    import fakeredis._clients._setup as _fakeredis_setup
except ImportError:  # pragma: no cover - fakeredis is optional in production
    pass
else:
    _fakeredis_setup._get_args_to_warn = lambda method: set()
    _fakeredis_setup._init_parameters.cache_clear()

import fakeredis

from app.services import redis_correlation_state
from app.core.oidc import _bearer_scheme, require_analyst, require_viewer
from app.core import rate_limit
from app.main import app
from app.models.database_models import Base
from app.repositories.database import engine


@pytest.fixture(autouse=True, scope="session")
def setup_test_database():
    try:
        Base.metadata.create_all(bind=engine)
        yield
    finally:
        if _test_database_dir is not None:
            engine.dispose()
            shutil.rmtree(_test_database_dir)


@pytest.fixture(autouse=True)
def correlation_redis(monkeypatch):
    client = fakeredis.FakeRedis(decode_responses=True)
    monkeypatch.setattr(redis_correlation_state, "get_redis_client", lambda: client)
    return client


@pytest.fixture(autouse=True)
def allow_test_analyst():
    previous = app.dependency_overrides.get(require_analyst)
    app.dependency_overrides[require_analyst] = lambda: {
        "sub": "test-analyst",
        "preferred_username": "test-analyst",
        "realm_access": {"roles": ["analyst"]},
    }
    yield
    if previous is None:
        app.dependency_overrides.pop(require_analyst, None)
    else:
        app.dependency_overrides[require_analyst] = previous


@pytest.fixture(autouse=True)
def allow_test_viewer():
    """Read routes see the same signed-in user a test sets up for require_analyst."""

    def current_user(credentials=Depends(_bearer_scheme)):
        analyst = app.dependency_overrides.get(require_analyst)
        return analyst() if analyst else require_viewer(credentials)

    app.dependency_overrides[require_viewer] = current_user
    yield
    app.dependency_overrides.pop(require_viewer, None)


@pytest.fixture(autouse=True)
def isolate_resource_rate_limits():
    """Keep independent tests from sharing the app's in-memory rate windows."""
    with rate_limit._resource_lock:
        rate_limit._resource_hits.clear()
        rate_limit._resource_concurrency.clear()
    yield
    with rate_limit._resource_lock:
        rate_limit._resource_hits.clear()
        rate_limit._resource_concurrency.clear()
