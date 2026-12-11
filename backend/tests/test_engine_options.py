from app.repositories import database


def test_postgres_engine_uses_larger_pool_and_statement_timeout(monkeypatch):
    for name in ("DB_POOL_SIZE", "DB_MAX_OVERFLOW", "DB_POOL_TIMEOUT_SECONDS", "DB_STATEMENT_TIMEOUT_MS"):
        monkeypatch.delenv(name, raising=False)
    options = database._engine_options("postgresql+psycopg://u:p@db/cybercore")
    assert options["pool_size"] == 20
    assert options["max_overflow"] == 10
    assert options["pool_timeout"] == 10
    assert options["connect_args"] == {"options": "-c statement_timeout=60000"}


def test_statement_timeout_can_be_disabled(monkeypatch):
    monkeypatch.setenv("DB_STATEMENT_TIMEOUT_MS", "0")
    options = database._engine_options("postgresql+psycopg://u:p@db/cybercore")
    assert "connect_args" not in options


def test_sqlite_engine_keeps_default_pool():
    options = database._engine_options("sqlite:///alert.db")
    assert "pool_size" not in options
    assert "connect_args" not in options
