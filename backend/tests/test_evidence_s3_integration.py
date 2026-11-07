import hashlib
import io
import os
import uuid

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.oidc import require_analyst
from app.main import app
from app.models.database_models import AuditLog, Base, Case, EvidenceFile
from app.repositories import evidence_repository
from app.services.evidence_storage import S3EvidenceStorage

_ENDPOINT = os.getenv("EVIDENCE_S3_TEST_ENDPOINT_URL")
pytestmark = pytest.mark.skipif(
    not _ENDPOINT,
    reason="Set EVIDENCE_S3_TEST_ENDPOINT_URL to run the S3-compatible storage integration test",
)


def test_s3_upload_and_short_lived_presigned_download():
    storage = S3EvidenceStorage(
        endpoint_url=_ENDPOINT or "",
        region=os.getenv("EVIDENCE_S3_REGION", "us-east-1"),
        bucket=os.getenv("EVIDENCE_S3_BUCKET", "matekk-evidence"),
        access_key=os.getenv("EVIDENCE_S3_ACCESS_KEY", "matekk"),
        secret_key=os.getenv("EVIDENCE_S3_SECRET_KEY", "matekkcybercore"),
    )
    key = f"integration-tests/{uuid.uuid4().hex}"
    content = b"private S3 integration evidence\n"
    try:
        storage.put_file(
            key,
            io.BytesIO(content),
            size=len(content),
            sha256=hashlib.sha256(content).hexdigest(),
            content_type="text/plain",
            filename="s3-test.txt",
        )
        url = storage.create_download_url(key)
        response = httpx.get(url, timeout=10)
        assert response.status_code == 200
        assert response.content == content
        assert response.headers["content-disposition"].startswith("attachment;")
        assert response.headers["cache-control"] == "private, no-store, max-age=0"
        anonymous_response = httpx.get(
            f"{_ENDPOINT.rstrip('/')}/{storage.bucket}/{key}", timeout=10
        )
        assert anonymous_response.status_code in {401, 403}
    finally:
        storage.delete_file(key)


def test_evidence_api_upload_and_download_against_s3(monkeypatch):
    storage = S3EvidenceStorage(
        endpoint_url=_ENDPOINT or "",
        region=os.getenv("EVIDENCE_S3_REGION", "us-east-1"),
        bucket=os.getenv("EVIDENCE_S3_BUCKET", "matekk-evidence"),
        access_key=os.getenv("EVIDENCE_S3_ACCESS_KEY", "matekk"),
        secret_key=os.getenv("EVIDENCE_S3_SECRET_KEY", "matekkcybercore"),
    )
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
                title="S3 integration case",
                status="open",
                level=6,
                owner="integration-analyst",
                owner_sub="integration-analyst",
            )
        )
        session.commit()

    actor = {
        "sub": "integration-analyst",
        "preferred_username": "integration-analyst",
        "realm_access": {"roles": ["analyst"]},
    }
    monkeypatch.setattr(evidence_repository, "SessionLocal", factory)
    monkeypatch.setattr(evidence_repository, "get_evidence_storage", lambda: storage)
    monkeypatch.setitem(app.dependency_overrides, require_analyst, lambda: actor)

    file_id = None
    try:
        with TestClient(app) as client:
            uploaded = client.post(
                "/api/cases/C-001/evidence-files",
                files={"file": ("api-test.txt", b"api evidence\n", "text/plain")},
                headers={"X-Request-ID": "s3-integration-test"},
            )
            assert uploaded.status_code == 201
            metadata = uploaded.json()
            file_id = metadata["id"]
            assert metadata["filename"] == "api-test.txt"
            assert "storage_key" not in metadata
            assert "bucket" not in metadata

            download = client.get(
                f"/api/cases/C-001/evidence-files/{file_id}/download",
                follow_redirects=False,
                headers={"X-Request-ID": "s3-integration-test"},
            )
            assert download.status_code == 200
            assert download.content == b"api evidence\n"
            assert download.headers["x-content-type-options"] == "nosniff"
            assert "no-store" in download.headers["cache-control"]
            assert "location" not in download.headers

        with factory() as session:
            file = session.get(EvidenceFile, file_id)
            assert file is not None
            assert not hasattr(file, "content")
            actions = set(
                session.scalars(
                    select(AuditLog.action).where(
                        AuditLog.entity_type == "evidence",
                        AuditLog.entity_id == str(file_id),
                    )
                ).all()
            )
            assert {
                "evidence_uploaded",
                "evidence_download_url_issued",
            } <= actions
    finally:
        if file_id is not None:
            with factory() as session:
                file = session.get(EvidenceFile, file_id)
                if file is not None:
                    storage.delete_file(file.storage_key)
        engine.dispose()
