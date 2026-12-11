from datetime import datetime, timedelta, timezone
import csv
import io

import pytest

from fastapi.testclient import TestClient

from app.core.oidc import require_admin
from app.main import app
from app.models.database_models import AuditLog, ReportRecord, ReportSchedule
from app.repositories.database import SessionLocal


client = TestClient(app)


def _add_audit(actor_sub: str, action: str = "test.action") -> AuditLog:
    with SessionLocal() as session:
        entry = AuditLog(
            action=action,
            user=actor_sub,
            timestamp=datetime.now(timezone.utc),
            details="password=supersecret",
            payload={"host": "web-01", "password": "supersecret"},
            actor_sub=actor_sub,
            actor_username=actor_sub,
            entity_type="host",
            entity_id="web-01",
        )
        session.add(entry)
        session.commit()
        session.refresh(entry)
        return entry


def test_analyst_audit_paths_never_show_other_actor_entries():
    own = _add_audit("test-analyst", "own.action")
    other = _add_audit("other-analyst", "other.action")

    for suffix in (
        "",
        "?limit=100",
        "?limit=50&offset=0",
        "?actor=other-analyst",
        "?action=other.action",
        "?target=web-01",
        "?outcome=success",
        "?sort=asc",
    ):
        response = client.get("/api/audit" + suffix)
        assert response.status_code == 200
        body = response.json()
        items = body if isinstance(body, list) else body["items"]
        assert all(item["actorSub"] in (None, "test-analyst") for item in items)
        assert all(item["id"] != other.id for item in items)
        if suffix in ("", "?limit=100"):
            assert isinstance(body, list)

    outside_window = client.get(
        "/api/audit?start=2020-01-01T00:00:00Z&end=2030-01-01T00:00:00Z"
    )
    assert outside_window.status_code == 422


def test_report_redaction_preserves_host_and_masks_password():
    from app.api.routes.reports import _clean_text

    before = "host=web-01 user=alice password=supersecret"
    after = _clean_text(before)
    assert "web-01" in after
    assert "alice" in after
    assert "supersecret" not in after


def test_audit_details_are_redacted():
    _add_audit("test-analyst", "redaction.test")
    response = client.get("/api/audit?action=redaction.test")
    assert response.status_code == 200
    body = response.json()
    items = body["items"] if isinstance(body, dict) else body
    rendered = str(items)
    assert "supersecret" not in rendered


def test_report_history_ownership_and_delete():
    with SessionLocal() as session:
        record = ReportRecord(
            owner_sub="other-analyst",
            owner_username="other-analyst",
            report_type="alerts",
            format="csv",
            title="Other report",
            filters={},
            file_name="other.csv",
            file_path="/tmp/phase6b-other-report.csv",
            size_bytes=1,
            row_count=0,
            truncated=False,
            status="ready",
            created_at=datetime.now(timezone.utc),
            retention_until=datetime.now(timezone.utc) + timedelta(days=30),
        )
        session.add(record)
        session.commit()
        session.refresh(record)
        record_id = record.id

    assert client.get(f"/api/reports/{record_id}/download").status_code == 404
    assert client.delete(f"/api/reports/{record_id}").status_code == 404

    previous = app.dependency_overrides.get(require_admin)
    app.dependency_overrides[require_admin] = lambda: {
        "sub": "test-admin",
        "preferred_username": "test-admin",
        "realm_access": {"roles": ["admin"]},
    }
    try:
        assert client.get("/api/reports").status_code == 200
    finally:
        if previous is None:
            app.dependency_overrides.pop(require_admin, None)
        else:
            app.dependency_overrides[require_admin] = previous


def test_no_duplicate_method_path_registrations_in_app():
    seen = {}
    duplicates = []
    for route in app.routes:
        methods = getattr(route, "methods", None)
        if not methods:
            continue
        for method in methods:
            if method in {"HEAD", "OPTIONS"}:
                continue
            key = (method, getattr(route, "path", ""))
            if key in seen:
                duplicates.append((key, seen[key], getattr(route.endpoint, "__module__", ""), getattr(route.endpoint, "__name__", "")))
            else:
                seen[key] = (getattr(route.endpoint, "__module__", ""), getattr(route.endpoint, "__name__", ""))
    assert duplicates == [], duplicates


def test_live_report_export_is_phase6b_csv_handler():
    response = client.post(
        "/api/reports/export",
        json={"report_type": "alerts", "format": "csv", "filters": {"limit": 2}},
    )
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")
    assert response.headers["x-report-id"]
    assert "x-report-truncated" in response.headers
    assert "x-report-row-count" in response.headers


def test_live_report_export_keeps_legacy_custom_lines_path():
    response = client.post(
        "/api/reports/export",
        json={"report_type": "custom", "format": "csv", "title": "Legacy custom", "lines": ["Line one", "Line two"]},
    )
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")
    assert b"Line one" in response.content
    assert b"Line two" in response.content


REPORT_TYPES = ("alerts", "cases", "audit", "detection_rules", "nist_csf", "soc2", "pci_dss", "custom")


@pytest.mark.parametrize("report_type", REPORT_TYPES)
@pytest.mark.parametrize("format", ("pdf", "csv"))
@pytest.mark.parametrize("data_case", ("data", "empty", "truncated"))
def test_report_type_format_matrix(monkeypatch, report_type, format, data_case):
    from app.api.routes import reports as reports_route

    monkeypatch.setattr(reports_route, "REPORT_MAX_ROWS", 3)
    rows = [] if data_case == "empty" else (
        [{"line": "Row 1"}, {"line": "Row 2"}, {"line": "Row 3"}, {"line": "Row 4"}]
        if data_case == "truncated" else [{"line": "Row 1"}, {"line": "Row 2"}]
    )
    monkeypatch.setattr(reports_route, "_report_rows", lambda *_args, **_kwargs: (rows, ["line"]))

    body = {"report_type": report_type, "format": format, "filters": {"limit": 3}}
    if report_type == "custom":
        body["lines"] = ["Legacy line"] if data_case == "empty" else ["Row 1", "Row 2"]
    response = client.post("/api/reports/export", json=body)
    assert response.status_code == 200
    assert (b"%PDF-1.4" in response.content) if format == "pdf" else (response.headers["content-type"].startswith("text/csv"))
    if format == "csv":
        assert "x-report-truncated" in response.headers


@pytest.mark.parametrize(
    "value",
    [
        "=SUM(1,1)",
        "+cmd",
        "-1+2",
        "@example",
        "\tTAB",
        "\rCR",
        "<script>alert(1)</script>",
        "A" * 5000,
        "normal\x00text",
    ],
)
def test_report_hostile_csv_cells_are_safe(value):
    from app.api.routes.reports import _csv_bytes

    content = _csv_bytes(["value"], [{"value": value}]).decode("utf-8-sig")
    parsed = list(csv.reader(io.StringIO(content)))
    if value.startswith(("=", "+", "-", "@", "\t", "\r")):
        assert parsed[1][0].startswith("'")
    if "\x00" in value:
        assert "\x00" not in content


def test_compliance_disclaimer_and_no_evidence_text(monkeypatch):
    from app.api.routes import reports as reports_route

    monkeypatch.setattr(reports_route, "_compliance_rows", lambda *_args, **_kwargs: [{
        "control": "CC7.1 indicative",
        "evidence": "No evidence available in this platform",
        "mappingVersion": "1.0.0-indicative",
        "status": "no evidence",
    }])
    response = client.post(
        "/api/reports/export",
        json={"report_type": "soc2", "format": "pdf", "filters": {}},
    )
    assert response.status_code == 200
    disclaimer = b"Evidence summary only: this report does not certify or assert compliance."
    assert disclaimer in response.content
    assert b"No evidence available in this platform" in response.content


def test_audit_tiebreaker_pagination_has_no_duplicates():
    timestamp = datetime.now(timezone.utc)
    with SessionLocal() as session:
        session.query(AuditLog).filter(AuditLog.action == "phase6b.pagination").delete(synchronize_session=False)
        for index in range(5):
            session.add(AuditLog(
                action="phase6b.pagination",
                user="test-analyst",
                timestamp=timestamp,
                details=f"page-entry-{index}",
                payload={"index": index},
                actor_sub="test-analyst",
                actor_username="test-analyst",
                entity_type="audit-test",
                entity_id=str(index),
            ))
        session.commit()

    seen = []
    for offset in (0, 2, 4):
        response = client.get(
            f"/api/audit?action=phase6b.pagination&limit=2&offset={offset}&sort=asc"
        )
        assert response.status_code == 200
        body = response.json()
        items = body["items"] if isinstance(body, dict) else body
        seen.extend(item["id"] for item in items)
    assert len(seen) == len(set(seen))
    assert len(seen) == 5


def test_audit_timeout_maps_to_504(monkeypatch):
    from sqlalchemy.exc import OperationalError
    from app.api.routes import dashboard

    class TimeoutSession:
        def __enter__(self):
            raise OperationalError("statement timeout", {}, Exception("canceling statement due to statement timeout"))
        def __exit__(self, *_args):
            return False

    monkeypatch.setattr(dashboard, "SessionLocal", lambda: TimeoutSession())
    response = client.get("/api/audit?action=timeout.test")
    assert response.status_code == 504


def test_no_audit_modify_or_delete_routes():
    schema = app.openapi()
    audit_path = schema["paths"].get("/api/audit")
    assert audit_path is not None
    assert set(audit_path) <= {"get"}


def test_report_retention_cleanup_removes_expired_and_keeps_unexpired(tmp_path, monkeypatch):
    from app.api.routes import reports as reports_route

    expired = tmp_path / "expired.report"
    unexpired = tmp_path / "unexpired.report"
    expired.write_bytes(b"expired")
    unexpired.write_bytes(b"unexpired")
    now = datetime.now(timezone.utc)
    with SessionLocal() as session:
        for name, path, until in (
            ("expired", expired, now - timedelta(minutes=1)),
            ("unexpired", unexpired, now + timedelta(days=1)),
        ):
            session.add(ReportRecord(
                owner_sub="test-analyst",
                owner_username="test-analyst",
                report_type="alerts",
                format="csv",
                title=name,
                filters={},
                file_name=path.name,
                file_path=str(path),
                size_bytes=1,
                row_count=0,
                truncated=False,
                status="ready",
                created_at=now,
                retention_until=until,
            ))
        session.commit()
    removed = reports_route.cleanup_expired_reports()
    assert removed >= 1
    assert not expired.exists()
    assert unexpired.exists()


def test_report_schedule_validation_and_per_user_cap():
    invalid = client.post(
        "/api/reports/schedules",
        json={"report_type": "unknown", "format": "pdf"},
    )
    assert invalid.status_code == 422


def test_report_schedule_directory_pause_and_owner_scope(monkeypatch):
    from app.api.routes import reports as reports_route

    now = datetime.now(timezone.utc)
    with SessionLocal() as session:
        schedule = ReportSchedule(
            owner_sub="test-analyst",
            owner_username="test-analyst",
            report_type="alerts",
            format="csv",
            title="Paused schedule",
            filters={},
            frequency="daily",
            timezone_name="UTC",
            run_hour=2,
            run_minute=0,
            enabled=True,
            next_run=now - timedelta(minutes=1),
        )
        session.add(schedule)
        session.commit()
        session.refresh(schedule)
        schedule_id = schedule.id

    monkeypatch.setattr(reports_route, "get_keycloak_assignment_directory", lambda: None)
    assert reports_route.run_due_report_schedules() == 0
    with SessionLocal() as session:
        paused = session.get(ReportSchedule, schedule_id)
        assert paused.pause_reason == "Schedule paused: user directory not configured"


def test_key_frontend_read_shapes_with_analyst_and_admin(monkeypatch):
    analyst = {
        "sub": "test-analyst",
        "preferred_username": "test-analyst",
        "realm_access": {"roles": ["analyst"]},
    }
    admin = {
        "sub": "test-admin",
        "preferred_username": "test-admin",
        "realm_access": {"roles": ["admin"]},
    }
    from app.core.oidc import require_analyst

    monkeypatch.setitem(app.dependency_overrides, require_analyst, lambda: analyst)
    reports = client.get("/api/reports")
    schedules = client.get("/api/reports/schedules")
    audit = client.get("/api/audit?limit=50")
    fields = client.get("/api/search/fields")
    hosts = client.get("/api/hosts?limit=10")
    assert reports.status_code == 200
    assert "items" in reports.json()
    assert schedules.status_code == 200
    assert "items" in schedules.json()
    assert audit.status_code == 200
    assert isinstance(audit.json(), (list, dict))
    assert fields.status_code == 200
    assert hosts.status_code == 200
    assert "items" in hosts.json()

    monkeypatch.setitem(app.dependency_overrides, require_admin, lambda: admin)
    admin_reports = client.get("/api/reports")
    assert admin_reports.status_code == 200
    assert "items" in admin_reports.json()


def test_report_schedule_per_user_cap(monkeypatch):
    from app.api.routes import reports as reports_route

    monkeypatch.setattr(reports_route, "REPORT_SCHEDULE_MAX_PER_USER", 1)
    now = datetime.now(timezone.utc)
    with SessionLocal() as session:
        session.add(ReportSchedule(
            owner_sub="test-analyst",
            owner_username="test-analyst",
            report_type="alerts",
            format="csv",
            title="Existing",
            filters={},
            frequency="daily",
            timezone_name="UTC",
            run_hour=2,
            run_minute=0,
            enabled=True,
            next_run=now + timedelta(hours=1),
        ))
        session.commit()
    response = client.post(
        "/api/reports/schedules",
        json={"report_type":"cases","format":"pdf","frequency":"daily","timezone":"UTC","hour":3,"minute":0},
    )
    assert response.status_code == 422
    assert "Maximum scheduled reports per user" in response.text


def test_report_schedule_owner_disabled_pause(monkeypatch):
    from app.api.routes import reports as reports_route

    now = datetime.now(timezone.utc)
    with SessionLocal() as session:
        session.query(ReportSchedule).delete(synchronize_session=False)
        schedule = ReportSchedule(
            owner_sub="disabled-owner",
            owner_username="disabled-owner",
            report_type="alerts",
            format="csv",
            title="Disabled owner",
            filters={},
            frequency="daily",
            timezone_name="UTC",
            run_hour=2,
            run_minute=0,
            enabled=True,
            next_run=now - timedelta(minutes=1),
        )
        session.add(schedule)
        session.commit()
    monkeypatch.setattr(
        reports_route,
        "get_keycloak_assignment_directory",
        lambda: {"users":[{"sub":"disabled-owner","enabled":False}]},
    )
    assert reports_route.run_due_report_schedules() == 0
    with SessionLocal() as session:
        paused = session.query(ReportSchedule).filter_by(owner_sub="disabled-owner").order_by(ReportSchedule.id.desc()).first()
        assert paused.pause_reason == "Schedule paused: owner is disabled"


def test_report_schedule_backoff_and_disable_after_five_failures(monkeypatch):
    from app.api.routes import reports as reports_route

    now = datetime.now(timezone.utc)
    with SessionLocal() as session:
        session.query(ReportSchedule).delete(synchronize_session=False)
        schedule = ReportSchedule(
            owner_sub="test-analyst",
            owner_username="test-analyst",
            report_type="alerts",
            format="csv",
            title="Failing",
            filters={},
            frequency="daily",
            timezone_name="UTC",
            run_hour=2,
            run_minute=0,
            enabled=True,
            next_run=now - timedelta(minutes=1),
            consecutive_failures=4,
        )
        session.add(schedule)
        session.commit()
        schedule_id = schedule.id
    monkeypatch.setattr(
        reports_route,
        "get_keycloak_assignment_directory",
        lambda: {"users":[{"sub":"test-analyst","enabled":True}]},
    )
    monkeypatch.setattr(reports_route, "export_report", lambda *_args, **_kwargs: (_ for _ in ()).throw(RuntimeError("test failure")))
    assert reports_route.run_due_report_schedules() == 0
    with SessionLocal() as session:
        failed = session.get(ReportSchedule, schedule_id)
        assert failed.consecutive_failures == 5
        assert failed.enabled is False
        assert failed.pause_reason == "Disabled after repeated report-generation failures"
        assert "test failure" in failed.last_error


def test_report_schedule_execution_uses_owner_scope(monkeypatch):
    from app.api.routes import reports as reports_route

    now = datetime.now(timezone.utc)
    with SessionLocal() as session:
        session.query(ReportSchedule).delete(synchronize_session=False)
        schedule = ReportSchedule(
            owner_sub="owner-sub-123",
            owner_username="owner-user",
            report_type="alerts",
            format="csv",
            title="Owner scope",
            filters={},
            frequency="daily",
            timezone_name="UTC",
            run_hour=2,
            run_minute=0,
            enabled=True,
            next_run=now - timedelta(minutes=1),
        )
        session.add(schedule)
        session.commit()
        schedule_id = schedule.id
    monkeypatch.setattr(
        reports_route,
        "get_keycloak_assignment_directory",
        lambda: {"users":[{"sub":"owner-sub-123","enabled":True}]},
    )
    captured = {}
    def fake_export(_body, _request, actor):
        captured.update(actor)
        return object()
    monkeypatch.setattr(reports_route, "export_report", fake_export)
    assert reports_route.run_due_report_schedules() == 1
    assert captured["sub"] == "owner-sub-123"
    assert captured["preferred_username"] == "owner-user"
