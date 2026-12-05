import pytest

try:  # fakeredis 2.40 inspects redis-py decorators via function closures, which
    # Python 3.14 no longer exposes for built-in method descriptors.
    import fakeredis._clients._setup as _fakeredis_setup
except ImportError:  # pragma: no cover - fakeredis is optional in production
    pass
else:
    _fakeredis_setup._get_args_to_warn = lambda method: set()
    _fakeredis_setup._init_parameters.cache_clear()

from app.core.oidc import require_analyst
from app.main import app
from app.models.database_models import Base
from app.repositories.database import engine


@pytest.fixture(autouse=True, scope="session")
def setup_test_database():
    Base.metadata.create_all(bind=engine)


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
