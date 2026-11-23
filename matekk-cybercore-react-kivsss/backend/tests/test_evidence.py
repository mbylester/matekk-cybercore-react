import json
import logging
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.oidc import require_analyst
from app.core.observability import JsonLogFormatter, _scrub_sentry_event
from app.main import app
from app.models.database_models import AuditLog, Base, Case, EvidenceFile
from app.repositories import evidence_repository
from app.services import metrics


class MemoryStorage:
    bucket = "private-test-bucket"

    def __init__(self):
        self.objects = {}

    def put_file(self, key, file_obj, *, size, sha256, content_type, filename):
        data = file_obj.read()
        assert len(data) == size
        assert sha256
        self.objects[key] = data

    def create_download_url(self, key):
        assert key in self.objects
        return "https://objects.invalid/private?X-Amz-Signature=temporary"

    def delete_file(self, key):
        self.objects.pop(key, None)


@pytest.fixture
def evidence_db(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    with factory() as session:
        session.add(
            Case(
                title="Evidence case",
                status="open",
                level=6,
                owner="test-analyst",
                owner_sub="test-analyst",
            )
        )
        session.commit()
    storage = MemoryStorage()
    monkeypatch.setattr(evidence_repository, "SessionLocal", factory)
    monkeypatch.setattr(evidence_repository, "get_evidence_storage", lambda: storage)
    yield factory, storage
    engine.dispose()


@pytest.fixture
def client():
    return TestClient(app)


def _upload(client, *, case_id="C-001", filename="report.txt", content=b"evidence\n"):
    return client.post(
        f"/api/cases/{case_id}/evidence-files",
        files={"file": (filename, content, "application/x-client-declared")},
        headers={"X-Request-ID": "evidence-test-1"},
    )


def _set_actor(monkeypatch, *, sub="test-analyst", roles=None):
    actor = {
        "sub": sub,
        "preferred_username": sub,
        "realm_access": {"roles": roles or ["analyst"]},
    }
    monkeypatch.setitem(app.dependency_overrides, require_analyst, lambda: actor)
    return actor


def test_upload_list_download_and_delete_are_audited_and_private(
    evidence_db, client, monkeypatch
):
    factory, storage = evidence_db
    from app.api.routes import evidence as evidence_routes

    original_async_client = httpx.AsyncClient

    def async_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(
            lambda _request: httpx.Response(
                200, content=next(iter(storage.objects.values()))
            )
        )
        return original_async_client(*args, **kwargs)

    monkeypatch.setattr(evidence_routes.httpx, "AsyncClient", async_client)
    headers = {"X-Request-ID": "evidence-test-1"}
    uploaded = client.post(
        "/api/cases/C-001/evidence-files",
        files={"file": ("..\\..\\report.txt", b"evidence\n", "application/x-client-declared")},
        headers=headers,
    )

    assert uploaded.status_code == 201
    metadata = uploaded.json()
    assert metadata["filename"] == "report.txt"
    assert metadata["content_type"] == "text/plain"
    assert metadata["sha256"]
    assert "storage_key" not in metadata
    assert "bucket" not in metadata
    assert b"evidence\n" in storage.objects.values()

    listed = client.get("/api/cases/C-001/evidence-files", headers=headers)
    assert listed.status_code == 200
    assert len(listed.json()["files"]) == 1

    download = client.get(
        f"/api/cases/C-001/evidence-files/{metadata['id']}/download",
        follow_redirects=False,
        headers=headers,
    )
    assert download.status_code == 200
    assert download.content == b"evidence\n"
    assert "location" not in download.headers
    assert download.headers["x-content-type-options"] == "nosniff"
    assert "no-store" in download.headers["cache-control"]

    deleted = client.delete(
        f"/api/cases/C-001/evidence-files/{metadata['id']}", headers=headers
    )
    assert deleted.status_code == 202
    assert len(storage.objects) == 1
    assert client.get(
        "/api/cases/C-001/evidence-files", headers=headers
    ).json()["files"] == []

    with factory() as session:
        audits = session.scalars(
            select(AuditLog).where(AuditLog.entity_type == "evidence")
        ).all()
        actions = {entry.action for entry in audits}
        assert {
            "evidence_uploaded",
            "evidence_listed",
            "evidence_download_url_issued",
            "evidence_deleted",
        } <= actions
        for entry in audits:
            assert entry.actor_sub == "test-analyst"
            assert entry.request_id == "evidence-test-1"
            assert entry.ip_address
            assert entry.payload["case_id"] == 1
        file = session.get(EvidenceFile, metadata["id"])
        assert file.deleted is True
        assert not hasattr(file, "content")
        assert b"evidence\n" not in json.dumps(
            {column.name: getattr(file, column.name) for column in EvidenceFile.__table__.columns},
            default=str,
        ).encode()


def test_case_permissions_hide_files_and_admin_can_grant_access(
    evidence_db, client, monkeypatch
):
    _, storage = evidence_db
    uploaded = _upload(client)
    file_id = uploaded.json()["id"]

    _set_actor(monkeypatch, sub="unrelated-analyst")
    assert client.get("/api/cases/C-001/evidence-files").status_code == 404
    assert _upload(client).status_code == 404
    assert (
        client.get(f"/api/cases/C-001/evidence-files/{file_id}/download").status_code
        == 404
    )
    assert len(storage.objects) == 1

    _set_actor(monkeypatch, sub="admin", roles=["analyst", "admin"])
    granted = client.post(
        "/api/cases/C-001/evidence-access",
        json={"principal_sub": "unrelated-analyst"},
    )
    assert granted.status_code == 204

    _set_actor(monkeypatch, sub="unrelated-analyst")
    assert client.get("/api/cases/C-001/evidence-files").status_code == 200


def test_upload_size_extension_and_magic_checks(evidence_db, client, monkeypatch):
    from app.api.routes import evidence as evidence_routes

    monkeypatch.setattr(evidence_routes, "EVIDENCE_MAX_FILE_SIZE", 4)
    assert _upload(
        client, filename="large.txt", content=b"12345"
    ).status_code == 413
    monkeypatch.setattr(evidence_routes, "EVIDENCE_MAX_FILE_SIZE", 100)
    assert _upload(
        client, filename="payload.exe", content=b"MZ"
    ).status_code == 415
    assert _upload(
        client, filename="document.pdf", content=b"not pdf"
    ).status_code == 415


def test_legal_hold_blocks_delete_and_expired_file_purges_after_grace(
    evidence_db, client, monkeypatch
):
    factory, storage = evidence_db
    uploaded = _upload(client)
    file_id = uploaded.json()["id"]
    _set_actor(monkeypatch, sub="admin", roles=["analyst", "admin"])

    held = client.patch(
        f"/api/cases/C-001/evidence-files/{file_id}",
        json={"legal_hold": True},
    )
    assert held.status_code == 200
    assert client.delete(
        f"/api/cases/C-001/evidence-files/{file_id}"
    ).status_code == 409

    with factory() as session:
        file = session.get(EvidenceFile, file_id)
        file.retention_expires_at = datetime.now(timezone.utc) - timedelta(days=1)
        session.commit()
    assert evidence_repository.purge_expired_evidence(
        storage=storage, now=datetime.now(timezone.utc)
    ) == 0
    with factory() as session:
        file = session.get(EvidenceFile, file_id)
        assert file.deleted is False
        file.legal_hold = False
        session.commit()
    assert evidence_repository.purge_expired_evidence(
        storage=storage, now=datetime.now(timezone.utc)
    ) == 0
    with factory() as session:
        file = session.get(EvidenceFile, file_id)
        assert file.deleted is True
        file.purge_after = datetime.now(timezone.utc) + timedelta(days=1)
        session.commit()

    reapplied_hold = client.patch(
        f"/api/cases/C-001/evidence-files/{file_id}",
        json={"legal_hold": True},
    )
    assert reapplied_hold.status_code == 200
    assert reapplied_hold.json()["deleted"] is False
    assert evidence_repository.purge_expired_evidence(
        storage=storage, now=datetime.now(timezone.utc)
    ) == 0

    with factory() as session:
        file = session.get(EvidenceFile, file_id)
        file.legal_hold = False
        session.commit()

    now = datetime.now(timezone.utc)
    assert evidence_repository.purge_expired_evidence(storage=storage, now=now) == 0
    with factory() as session:
        file = session.get(EvidenceFile, file_id)
        assert file.deleted is True
        purge_after = file.purge_after
        if purge_after.tzinfo is None:
            purge_after = purge_after.replace(tzinfo=timezone.utc)
        assert purge_after > now
        file.purge_after = now - timedelta(seconds=1)
        session.commit()

    assert evidence_repository.purge_expired_evidence(
        storage=storage, now=now
    ) == 1
    assert storage.objects == {}
    with factory() as session:
        assert session.get(EvidenceFile, file_id) is None
        assert session.scalar(
            select(AuditLog).where(AuditLog.action == "evidence_purged")
        ) is not None


def test_sentry_scrubbing_and_json_log_redaction():
    event = {
        "request": {
            "headers": {"Authorization": "Bearer super-secret-token"},
            "cookies": {"session": "cookie-value"},
            "data": {"evidence": "raw-content"},
            "url": "https://storage.invalid/file?X-Amz-Signature=signed-secret",
        },
        "user": {"email": "analyst@example.invalid"},
        "extra": {
            "api_token": "extra-secret",
            "request_body": "body-content",
            "signed_url": "https://storage.invalid/?token=url-secret",
        },
    }
    scrubbed = _scrub_sentry_event(event, {})
    assert "request" not in scrubbed
    assert "user" not in scrubbed
    encoded = json.dumps(scrubbed)
    for secret in (
        "super-secret-token",
        "cookie-value",
        "raw-content",
        "signed-secret",
        "extra-secret",
        "body-content",
        "url-secret",
    ):
        assert secret not in encoded

    record = logging.LogRecord(
        "test",
        logging.INFO,
        __file__,
        1,
        "download token=%s",
        ("abc123",),
        None,
    )
    log_entry = json.loads(JsonLogFormatter().format(record))
    assert "abc123" not in log_entry["message"]
    assert "request_id" in log_entry and "trace_id" in log_entry
