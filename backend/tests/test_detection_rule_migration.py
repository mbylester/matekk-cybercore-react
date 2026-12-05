import importlib.util
import json
from pathlib import Path

import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import create_engine


MIGRATION_PATH = (
    Path(__file__).parents[1]
    / "migrations"
    / "versions"
    / "bf2e3c4d5a61_add_detection_rule_lifecycle.py"
)
spec = importlib.util.spec_from_file_location("detection_rule_lifecycle_migration", MIGRATION_PATH)
assert spec is not None and spec.loader is not None
migration = importlib.util.module_from_spec(spec)
spec.loader.exec_module(migration)

REPAIR_MIGRATION_PATH = (
    Path(__file__).parents[1]
    / "migrations"
    / "versions"
    / "d7a4c91f8e20_repair_detection_rule_state_tables.py"
)
repair_spec = importlib.util.spec_from_file_location(
    "detection_rule_state_repair_migration", REPAIR_MIGRATION_PATH
)
assert repair_spec is not None and repair_spec.loader is not None
repair_migration = importlib.util.module_from_spec(repair_spec)
repair_spec.loader.exec_module(repair_migration)

CONFIDENCE_MIGRATION_PATH = (
    Path(__file__).parents[1]
    / "migrations"
    / "versions"
    / "e8b5d2a7c913_align_alert_confidence_type.py"
)
confidence_spec = importlib.util.spec_from_file_location(
    "alert_confidence_type_migration", CONFIDENCE_MIGRATION_PATH
)
assert confidence_spec is not None and confidence_spec.loader is not None
confidence_migration = importlib.util.module_from_spec(confidence_spec)
confidence_spec.loader.exec_module(confidence_migration)

FIREWALL_RULE_MIGRATION_PATH = (
    Path(__file__).parents[1]
    / "migrations"
    / "versions"
    / "f1a6c8d93042_disable_per_drop_firewall_alerts.py"
)
firewall_rule_spec = importlib.util.spec_from_file_location(
    "disable_per_drop_firewall_alert_migration",
    FIREWALL_RULE_MIGRATION_PATH,
)
assert firewall_rule_spec is not None and firewall_rule_spec.loader is not None
firewall_rule_migration = importlib.util.module_from_spec(firewall_rule_spec)
firewall_rule_spec.loader.exec_module(firewall_rule_migration)

DNS_RULE_MIGRATION_PATH = (
    Path(__file__).parents[1]
    / "migrations"
    / "versions"
    / "a7f4c2d91e30_disable_noisy_dns_query_bursts.py"
)
dns_rule_spec = importlib.util.spec_from_file_location(
    "disable_noisy_dns_query_burst_migration",
    DNS_RULE_MIGRATION_PATH,
)
assert dns_rule_spec is not None and dns_rule_spec.loader is not None
dns_rule_migration = importlib.util.module_from_spec(dns_rule_spec)
dns_rule_spec.loader.exec_module(dns_rule_migration)


def test_rule_lifecycle_migration_preserves_legacy_state_and_history(monkeypatch):
    engine = create_engine("sqlite://")
    legacy_payload = {
        "unrelated_setting": "preserved",
        "detection_rule_states": {
            "default": {
                "1001": {
                    "enabled": False,
                    "tuning": {"threshold": 6},
                    "reason": "Legacy default override",
                    "updated_by_sub": "admin-1",
                    "updated_by_username": "Detection Admin",
                    "updated_at": "2026-01-02T03:04:05Z",
                }
            },
            "test": {
                "1002": {
                    "enabled": True,
                    "tuning": {},
                    "reason": "Test-only override",
                    "updated_by_sub": "admin-2",
                    "updated_by_username": "Test Admin",
                    "updated_at": "2026-01-03T03:04:05Z",
                }
            },
        },
        "detection_rule_state_history": [
            {
                "rule_id": 1001,
                "environment": "default",
                "enabled": True,
                "tuning": {},
                "reason": "Legacy history entry",
                "updated_by_sub": "admin-0",
                "updated_by_username": "Original Admin",
                "updated_at": "2026-01-01T03:04:05Z",
            }
        ],
    }

    try:
        with engine.begin() as connection:
            connection.execute(sa.text("CREATE TABLE alerts (id INTEGER PRIMARY KEY)"))
            connection.execute(
                sa.text(
                    "CREATE TABLE application_state "
                    "(state_key VARCHAR PRIMARY KEY, payload JSON NOT NULL)"
                )
            )
            connection.execute(
                sa.text(
                    "INSERT INTO application_state (state_key, payload) "
                    "VALUES ('dashboard', :payload)"
                ),
                {"payload": json.dumps(legacy_payload)},
            )
            monkeypatch.setattr(
                migration,
                "op",
                Operations(MigrationContext.configure(connection)),
            )
            migration.upgrade()

            states = connection.execute(
                sa.text(
                    "SELECT rule_id, environment, enabled, tuning, reason "
                    "FROM detection_rule_states ORDER BY environment, rule_id"
                )
            ).mappings().all()
            assert [(row["rule_id"], row["environment"]) for row in states] == [
                (1001, "dev"),
                (1001, "prod"),
                (1001, "test"),
                (1002, "test"),
            ]
            assert json.loads(states[0]["tuning"])["threshold"] == 6

            history = connection.execute(
                sa.text(
                    "SELECT environment, reason FROM detection_rule_state_history "
                    "WHERE rule_id = 1001 ORDER BY environment, id"
                )
            ).mappings().all()
            assert [row["environment"] for row in history] == [
                "dev",
                "dev",
                "prod",
                "prod",
                "test",
                "test",
            ]
            assert sum(row["reason"] == "Legacy history entry" for row in history) == 3

            migration.downgrade()
            restored = connection.execute(
                sa.text(
                    "SELECT payload FROM application_state WHERE state_key='dashboard'"
                )
            ).scalar_one()
            if isinstance(restored, str):
                restored = json.loads(restored)
            assert restored["unrelated_setting"] == "preserved"
            assert not restored["detection_rule_states"]["prod"]["1001"]["enabled"]
            assert restored["detection_rule_states"]["test"]["1002"]["enabled"]
            assert len(restored["detection_rule_state_history"]) == 6
    finally:
        engine.dispose()


def test_rule_state_repair_migration_is_idempotent_and_non_destructive(monkeypatch):
    engine = create_engine("sqlite://")
    try:
        with engine.begin() as connection:
            monkeypatch.setattr(
                repair_migration,
                "op",
                Operations(MigrationContext.configure(connection)),
            )
            repair_migration.upgrade()

            inspector = sa.inspect(connection)
            assert inspector.has_table("detection_rule_states")
            assert inspector.has_table("detection_rule_state_history")

            connection.execute(
                sa.text(
                    "INSERT INTO detection_rule_states "
                    "(rule_id, environment, enabled, tuning, reason, "
                    "updated_by_sub, updated_by_username, updated_at) "
                    "VALUES (5141, 'dev', 1, '{}', 'test state', "
                    "'test-admin', 'Test Admin', '2026-11-04T00:00:00Z')"
                )
            )
            repair_migration.upgrade()
            repair_migration.downgrade()

            state = connection.execute(
                sa.text(
                    "SELECT enabled, reason FROM detection_rule_states "
                    "WHERE rule_id=5141 AND environment='dev'"
                )
            ).one()
            assert state == (1, "test state")
            assert sa.inspect(connection).has_table("detection_rule_state_history")
    finally:
        engine.dispose()


def test_alert_confidence_migration_aligns_integer_schema_with_runtime(monkeypatch):
    engine = create_engine("sqlite://")
    try:
        with engine.begin() as connection:
            connection.execute(
                sa.text(
                    "CREATE TABLE alerts (id INTEGER PRIMARY KEY, confidence INTEGER)"
                )
            )
            connection.execute(
                sa.text("INSERT INTO alerts (id, confidence) VALUES (1, 80)")
            )
            monkeypatch.setattr(
                confidence_migration,
                "op",
                Operations(MigrationContext.configure(connection)),
            )

            confidence_migration.upgrade()

            column = next(
                column
                for column in sa.inspect(connection).get_columns("alerts")
                if column["name"] == "confidence"
            )
            assert isinstance(column["type"], sa.String)
            assert connection.execute(
                sa.text("SELECT confidence FROM alerts WHERE id=1")
            ).scalar_one() == "80"

            confidence_migration.upgrade()
            confidence_migration.downgrade()
            assert connection.execute(
                sa.text("SELECT confidence FROM alerts WHERE id=1")
            ).scalar_one() == "80"
    finally:
        engine.dispose()


def test_firewall_drop_rule_migration_disables_only_missing_environment_states(monkeypatch):
    engine = create_engine("sqlite://")
    try:
        with engine.begin() as connection:
            connection.execute(
                sa.text(
                    "CREATE TABLE detection_rule_states ("
                    "rule_id INTEGER NOT NULL, environment VARCHAR NOT NULL, "
                    "enabled BOOLEAN NOT NULL, tuning JSON NOT NULL, "
                    "reason TEXT NOT NULL, updated_by_sub VARCHAR NOT NULL, "
                    "updated_by_username VARCHAR NOT NULL, updated_at DATETIME NOT NULL, "
                    "PRIMARY KEY (rule_id, environment))"
                )
            )
            connection.execute(
                sa.text(
                    "CREATE TABLE detection_rule_state_history ("
                    "id INTEGER PRIMARY KEY AUTOINCREMENT, rule_id INTEGER NOT NULL, "
                    "environment VARCHAR NOT NULL, enabled BOOLEAN NOT NULL, "
                    "tuning JSON NOT NULL, reason TEXT NOT NULL, "
                    "changed_by_sub VARCHAR NOT NULL, "
                    "changed_by_username VARCHAR NOT NULL, changed_at DATETIME NOT NULL)"
                )
            )
            connection.execute(
                sa.text(
                    "INSERT INTO detection_rule_states "
                    "(rule_id, environment, enabled, tuning, reason, "
                    "updated_by_sub, updated_by_username, updated_at) "
                    "VALUES (5023, 'dev', 1, '{}', 'Existing operator decision', "
                    "'admin-1', 'Existing Admin', '2026-11-04T00:00:00Z')"
                )
            )
            monkeypatch.setattr(
                firewall_rule_migration,
                "op",
                Operations(MigrationContext.configure(connection)),
            )

            firewall_rule_migration.upgrade()
            firewall_rule_migration.upgrade()

            states = connection.execute(
                sa.text(
                    "SELECT environment, enabled, reason FROM detection_rule_states "
                    "WHERE rule_id=5023 ORDER BY environment"
                )
            ).all()
            assert states == [
                ("dev", 1, "Existing operator decision"),
                ("prod", 0, firewall_rule_migration.REASON),
                ("test", 0, firewall_rule_migration.REASON),
            ]
            assert connection.execute(
                sa.text(
                    "SELECT count(*) FROM detection_rule_state_history WHERE rule_id=5023"
                )
            ).scalar_one() == 2
    finally:
        engine.dispose()


def test_dns_burst_rule_migration_disables_only_missing_environment_states(monkeypatch):
    engine = create_engine("sqlite://")
    try:
        with engine.begin() as connection:
            connection.execute(
                sa.text(
                    "CREATE TABLE detection_rule_states ("
                    "rule_id INTEGER NOT NULL, environment VARCHAR NOT NULL, "
                    "enabled BOOLEAN NOT NULL, tuning JSON NOT NULL, "
                    "reason TEXT NOT NULL, updated_by_sub VARCHAR NOT NULL, "
                    "updated_by_username VARCHAR NOT NULL, updated_at DATETIME NOT NULL, "
                    "PRIMARY KEY (rule_id, environment))"
                )
            )
            connection.execute(
                sa.text(
                    "CREATE TABLE detection_rule_state_history ("
                    "id INTEGER PRIMARY KEY AUTOINCREMENT, rule_id INTEGER NOT NULL, "
                    "environment VARCHAR NOT NULL, enabled BOOLEAN NOT NULL, "
                    "tuning JSON NOT NULL, reason TEXT NOT NULL, "
                    "changed_by_sub VARCHAR NOT NULL, "
                    "changed_by_username VARCHAR NOT NULL, changed_at DATETIME NOT NULL)"
                )
            )
            connection.execute(
                sa.text(
                    "INSERT INTO detection_rule_states "
                    "(rule_id, environment, enabled, tuning, reason, "
                    "updated_by_sub, updated_by_username, updated_at) "
                    "VALUES (5203, 'dev', 1, '{}', 'Existing operator decision', "
                    "'admin-1', 'Existing Admin', '2026-11-28T00:00:00Z')"
                )
            )
            monkeypatch.setattr(
                dns_rule_migration,
                "op",
                Operations(MigrationContext.configure(connection)),
            )

            dns_rule_migration.upgrade()
            dns_rule_migration.upgrade()

            states = connection.execute(
                sa.text(
                    "SELECT environment, enabled, reason FROM detection_rule_states "
                    "WHERE rule_id=5203 ORDER BY environment"
                )
            ).all()
            assert states == [
                ("dev", 1, "Existing operator decision"),
                ("prod", 0, dns_rule_migration.REASON),
                ("test", 0, dns_rule_migration.REASON),
            ]
            assert connection.execute(
                sa.text(
                    "SELECT count(*) FROM detection_rule_state_history WHERE rule_id=5203"
                )
            ).scalar_one() == 2
    finally:
        engine.dispose()
