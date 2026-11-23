import pytest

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
