"""Case-authorized uploads and short-lived downloads for private evidence."""

from __future__ import annotations

import hashlib
import httpx
import logging
import re
import tempfile
import unicodedata
import codecs
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import quote

from botocore.exceptions import BotoCoreError, ClientError
from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from ...core.config import (
    EVIDENCE_ALLOWED_EXTENSIONS,
    EVIDENCE_MAX_FILE_SIZE,
    EVIDENCE_RETENTION_DAYS,
)
from ...core.oidc import require_admin, require_analyst, require_scoped_analyst, require_scoped_viewer
from ...repositories import evidence_repository
from ...repositories.evidence_repository import EvidenceLegalHold, EvidenceNotFound
from ...services.metrics import record_evidence_action, record_storage_error

logger = logging.getLogger(__name__)
router = APIRouter()

_SIGNATURES = {
    "pdf": (b"%PDF-", "application/pdf"),
    "png": (b"\x89PNG\r\n\x1a\n", "image/png"),
    "jpg": (b"\xff\xd8\xff", "image/jpeg"),
    "jpeg": (b"\xff\xd8\xff", "image/jpeg"),
    "zip": (b"PK\x03\x04", "application/zip"),
}
_TEXT_EXTENSIONS = {"txt", "log", "csv", "json"}
_SAFE_FILENAME_CHARS = re.compile(r"[^\w .()\-+@,]+", re.UNICODE)


class EvidenceMetadataUpdate(BaseModel):
    legal_hold: bool | None = None
    retention_days: int | None = Field(default=None, ge=1, le=36500)


class CaseAccessGrantRequest(BaseModel):
    principal_sub: str = Field(min_length=1, max_length=255)


def sanitize_filename(filename: str | None) -> str:
    if not filename:
        raise HTTPException(status_code=400, detail="A filename is required")
    name = unicodedata.normalize("NFKC", filename.replace("\\", "/").rsplit("/", 1)[-1])
    name = "".join(char for char in name if char.isprintable())
    name = _SAFE_FILENAME_CHARS.sub("_", name).strip(" .")
    if not name or name in {".", ".."}:
        raise HTTPException(status_code=400, detail="The filename is invalid")
    return name[:255]


def _detect_content_type(extension: str, prefix: bytes) -> str:
    signature = _SIGNATURES.get(extension)
    if signature:
        magic, content_type = signature
        if not prefix.startswith(magic):
            raise HTTPException(status_code=415, detail="File content does not match its extension")
        return content_type
    if extension in _TEXT_EXTENSIONS:
        if not prefix or b"\x00" in prefix:
            raise HTTPException(status_code=415, detail="File content is not a supported text type")
        if extension == "json" and prefix.lstrip(b"\xef\xbb\xbf \t\r\n")[:1] not in {b"{", b"["}:
            raise HTTPException(status_code=415, detail="File content does not match JSON")
        return {
            "csv": "text/csv",
            "json": "application/json",
        }.get(extension, "text/plain")
    raise HTTPException(status_code=415, detail="This file type is not allowed")


def _stage_upload(upload: UploadFile, filename: str):
    extension = PurePosixPath(filename).suffix.lower().lstrip(".")
    if extension not in EVIDENCE_ALLOWED_EXTENSIONS:
        raise HTTPException(status_code=415, detail="This file extension is not allowed")

    digest = hashlib.sha256()
    prefix = bytearray()
    size = 0
    staged = tempfile.TemporaryFile(mode="w+b")
    decoder = codecs.getincrementaldecoder("utf-8-sig")() if extension in _TEXT_EXTENSIONS else None
    upload.file.seek(0)
    try:
        while True:
            chunk = upload.file.read(min(1024 * 1024, EVIDENCE_MAX_FILE_SIZE - size + 1))
            if not chunk:
                break
            size += len(chunk)
            if size > EVIDENCE_MAX_FILE_SIZE:
                raise HTTPException(
                    status_code=413,
                    detail=f"File exceeds the {EVIDENCE_MAX_FILE_SIZE}-byte upload limit",
                )
            if decoder is not None:
                if b"\x00" in chunk:
                    raise HTTPException(
                        status_code=415, detail="File content is not a supported text type"
                    )
                try:
                    decoder.decode(chunk)
                except UnicodeDecodeError as exc:
                    raise HTTPException(
                        status_code=415, detail="File content is not valid UTF-8 text"
                    ) from exc
            if len(prefix) < 8192:
                prefix.extend(chunk[: 8192 - len(prefix)])
            digest.update(chunk)
            staged.write(chunk)
        if decoder is not None:
            try:
                decoder.decode(b"", final=True)
            except UnicodeDecodeError as exc:
                raise HTTPException(
                    status_code=415, detail="File content is not valid UTF-8 text"
                ) from exc
        if not size:
            raise HTTPException(status_code=415, detail="Empty files are not supported")
        content_type = _detect_content_type(extension, bytes(prefix))
        staged.seek(0)
        return staged, size, digest.hexdigest(), content_type
    except Exception:
        staged.close()
        raise


def _request_details(request: Request) -> tuple[str | None, str | None]:
    request_id = getattr(request.state, "request_id", None)
    client = request.client
    return request_id, client.host if client else None


@router.post("/cases/{case_id}/evidence-files", status_code=201)
def upload_evidence(
    case_id: str,
    request: Request,
    file: UploadFile = File(...),
    retention_days: int | None = Query(default=None, ge=1, le=36500),
    actor: dict[str, Any] = Depends(require_scoped_analyst),
):
    request_id, ip_address = _request_details(request)
    if not evidence_repository.can_access_case(case_id, actor):
        record_evidence_action("upload", "failure")
        evidence_repository.audit_denied_action(
            action="evidence_upload_denied",
            case_id=case_id,
            file_id=None,
            actor=actor,
            request_id=request_id,
            ip_address=ip_address,
            reason="case_access_denied",
        )
        raise HTTPException(status_code=404, detail="Case not found")
    try:
        filename = sanitize_filename(file.filename)
        staged, size, sha256, content_type = _stage_upload(file, filename)
        try:
            result = evidence_repository.create_evidence(
                case_id=case_id,
                actor=actor,
                filename=filename,
                content_type=content_type,
                size=size,
                sha256=sha256,
                file_obj=staged,
                request_id=request_id,
                ip_address=ip_address,
                retention_days=retention_days or EVIDENCE_RETENTION_DAYS,
            )
        finally:
            staged.close()
        record_evidence_action("upload", "success")
        return result
    except EvidenceNotFound as exc:
        evidence_repository.audit_denied_action(
            action="evidence_upload_denied",
            case_id=case_id,
            file_id=None,
            actor=actor,
            request_id=request_id,
            ip_address=ip_address,
            reason="case_access_denied",
        )
        raise HTTPException(status_code=404, detail="Case not found") from exc
    except HTTPException as exc:
        record_evidence_action("upload", "failure")
        evidence_repository.audit_denied_action(
            action="evidence_upload_rejected",
            case_id=case_id,
            file_id=None,
            actor=actor,
            request_id=request_id,
            ip_address=ip_address,
            reason=f"http_{exc.status_code}",
        )
        raise
    except (BotoCoreError, ClientError) as exc:
        record_evidence_action("upload", "failure")
        record_storage_error()
        evidence_repository.audit_denied_action(
            action="evidence_upload_failed",
            case_id=case_id,
            file_id=None,
            actor=actor,
            request_id=request_id,
            ip_address=ip_address,
            reason="object_storage_error",
        )
        logger.error("Evidence storage upload failed (%s)", type(exc).__name__)
        raise HTTPException(status_code=503, detail="Evidence storage is unavailable") from exc


@router.get("/cases/{case_id}/evidence-files")
def list_evidence(
    case_id: str,
    request: Request,
    actor: dict[str, Any] = Depends(require_scoped_viewer),
):
    request_id, ip_address = _request_details(request)
    try:
        files = evidence_repository.list_evidence(
            case_id, actor, request_id=request_id, ip_address=ip_address
        )
    except EvidenceNotFound as exc:
        evidence_repository.audit_denied_action(
            action="evidence_list_denied",
            case_id=case_id,
            file_id=None,
            actor=actor,
            request_id=request_id,
            ip_address=ip_address,
            reason="case_access_denied_or_not_found",
        )
        raise HTTPException(status_code=404, detail="Case not found") from exc
    return {"files": files}


@router.get("/cases/{case_id}/evidence-files/{file_id}/download")
async def download_evidence(
    case_id: str,
    file_id: int,
    request: Request,
    actor: dict[str, Any] = Depends(require_scoped_viewer),
):
    request_id, ip_address = _request_details(request)
    try:
        url, file = evidence_repository.create_download_url(
            case_id=case_id,
            file_id=file_id,
            actor=actor,
            request_id=request_id,
            ip_address=ip_address,
        )
    except EvidenceNotFound as exc:
        record_evidence_action("download", "failure")
        evidence_repository.audit_denied_action(
            action="evidence_download_denied",
            case_id=case_id,
            file_id=file_id,
            actor=actor,
            request_id=request_id,
            ip_address=ip_address,
            reason="case_or_file_access_denied",
        )
        raise HTTPException(status_code=404, detail="Evidence not found") from exc
    except (BotoCoreError, ClientError) as exc:
        record_evidence_action("download", "failure")
        record_storage_error()
        evidence_repository.audit_denied_action(
            action="evidence_download_failed",
            case_id=case_id,
            file_id=file_id,
            actor=actor,
            request_id=request_id,
            ip_address=ip_address,
            reason="object_storage_error",
        )
        logger.error("Evidence download URL generation failed (%s)", type(exc).__name__)
        raise HTTPException(status_code=503, detail="Evidence storage is unavailable") from exc

    staged = tempfile.TemporaryFile(mode="w+b")
    digest = hashlib.sha256()
    size = 0
    try:
        timeout = httpx.Timeout(connect=10, read=None, write=None, pool=10)
        async with httpx.AsyncClient(timeout=timeout) as storage_client:
            async with storage_client.stream("GET", url) as response:
                response.raise_for_status()
                async for chunk in response.aiter_bytes(chunk_size=1024 * 1024):
                    size += len(chunk)
                    digest.update(chunk)
                    staged.write(chunk)
    except httpx.HTTPError as exc:
        staged.close()
        record_evidence_action("download", "failure")
        record_storage_error()
        evidence_repository.audit_denied_action(
            action="evidence_download_failed",
            case_id=case_id,
            file_id=file_id,
            actor=actor,
            request_id=request_id,
            ip_address=ip_address,
            reason="object_storage_read_error",
        )
        logger.error("Evidence object retrieval failed (%s)", type(exc).__name__)
        raise HTTPException(status_code=503, detail="Evidence storage is unavailable") from exc
    if size != file["size_bytes"] or digest.hexdigest() != file["sha256"]:
        staged.close()
        record_evidence_action("download", "failure")
        record_storage_error()
        evidence_repository.audit_denied_action(
            action="evidence_download_integrity_failure",
            case_id=case_id,
            file_id=file_id,
            actor=actor,
            request_id=request_id,
            ip_address=ip_address,
            reason="size_or_sha256_mismatch",
        )
        raise HTTPException(status_code=502, detail="Evidence integrity verification failed")

    record_evidence_action("download", "success")
    staged.seek(0)
    fallback = re.sub(
        r"[^A-Za-z0-9._-]", "_", file["filename"].encode("ascii", "ignore").decode()
    )
    disposition = (
        f'attachment; filename="{fallback or "evidence"}"; '
        f"filename*=UTF-8''{quote(file['filename'], safe='')}"
    )

    def stream_file():
        try:
            while chunk := staged.read(1024 * 1024):
                yield chunk
        finally:
            staged.close()

    return StreamingResponse(
        stream_file(),
        media_type=file["content_type"],
        headers={
            "Content-Disposition": disposition,
            "Content-Length": str(size),
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "private, no-store, max-age=0",
        },
    )


@router.delete("/cases/{case_id}/evidence-files/{file_id}", status_code=202)
def delete_evidence(
    case_id: str,
    file_id: int,
    request: Request,
    actor: dict[str, Any] = Depends(require_scoped_analyst),
):
    request_id, ip_address = _request_details(request)
    try:
        return evidence_repository.soft_delete_evidence(
            case_id=case_id,
            file_id=file_id,
            actor=actor,
            request_id=request_id,
            ip_address=ip_address,
        )
    except EvidenceLegalHold as exc:
        evidence_repository.audit_denied_action(
            action="evidence_delete_denied",
            case_id=case_id,
            file_id=file_id,
            actor=actor,
            request_id=request_id,
            ip_address=ip_address,
            reason="legal_hold",
        )
        raise HTTPException(status_code=409, detail="Evidence under legal hold cannot be deleted") from exc
    except EvidenceNotFound as exc:
        evidence_repository.audit_denied_action(
            action="evidence_delete_denied",
            case_id=case_id,
            file_id=file_id,
            actor=actor,
            request_id=request_id,
            ip_address=ip_address,
            reason="case_or_file_access_denied",
        )
        raise HTTPException(status_code=404, detail="Evidence not found") from exc


@router.patch("/cases/{case_id}/evidence-files/{file_id}")
def update_evidence_metadata(
    case_id: str,
    file_id: int,
    body: EvidenceMetadataUpdate,
    request: Request,
    actor: dict[str, Any] = Depends(require_admin),
):
    request_id, ip_address = _request_details(request)
    try:
        return evidence_repository.update_evidence_metadata(
            case_id=case_id,
            file_id=file_id,
            actor=actor,
            legal_hold=body.legal_hold,
            retention_days=body.retention_days,
            request_id=request_id,
            ip_address=ip_address,
        )
    except EvidenceNotFound as exc:
        evidence_repository.audit_denied_action(
            action="evidence_metadata_change_denied",
            case_id=case_id,
            file_id=file_id,
            actor=actor,
            request_id=request_id,
            ip_address=ip_address,
            reason="case_or_file_not_found",
        )
        raise HTTPException(status_code=404, detail="Evidence not found") from exc


@router.post("/cases/{case_id}/evidence-access", status_code=204)
def grant_evidence_access(
    case_id: str,
    body: CaseAccessGrantRequest,
    request: Request,
    actor: dict[str, Any] = Depends(require_admin),
):
    request_id, ip_address = _request_details(request)
    try:
        evidence_repository.grant_case_access(
            case_id=case_id,
            principal_sub=body.principal_sub.strip(),
            actor=actor,
            request_id=request_id,
            ip_address=ip_address,
        )
    except EvidenceNotFound as exc:
        evidence_repository.audit_denied_action(
            action="case_evidence_access_grant_denied",
            case_id=case_id,
            file_id=None,
            actor=actor,
            request_id=request_id,
            ip_address=ip_address,
            reason="case_not_found",
        )
        raise HTTPException(status_code=404, detail="Case not found") from exc
    return None
