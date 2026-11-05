"""Case-scoped evidence metadata, access checks, and audit history."""

from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select

from ..core.config import (
    EVIDENCE_DELETE_GRACE_DAYS,
    EVIDENCE_RETENTION_DAYS,
    EVIDENCE_S3_BUCKET,
)
from ..models.database_models import AuditLog, Case, CaseAccessGrant, EvidenceFile
from ..services.evidence_storage import EvidenceStorage, get_evidence_storage
from .database import SessionLocal

_CASE_ID = re.compile(r"^(?:C-)?(\d+)$", re.IGNORECASE)


class EvidenceNotFound(Exception):
    pass


class EvidenceLegalHold(Exception):
    pass


def _case_number(value: str) -> int | None:
    match = _CASE_ID.fullmatch(value.strip())
    return int(match.group(1)) if match else None


def _is_admin(actor: dict[str, Any]) -> bool:
    roles = actor.get("realm_access", {}).get("roles", [])
    return isinstance(roles, list) and "admin" in roles


def _case_accessible(session, case: Case | None, actor: dict[str, Any]) -> bool:
    if case is None:
        return False
    principal = str(actor.get("sub", ""))
    if _is_admin(actor) or case.owner_sub == principal:
        return True
    return session.scalar(
        select(CaseAccessGrant.id).where(
            CaseAccessGrant.case_id == case.id,
            CaseAccessGrant.principal_sub == principal,
        )
    ) is not None


def can_access_case(case_id: str, actor: dict[str, Any]) -> bool:
    number = _case_number(case_id)
    if number is None:
        return False
    with SessionLocal() as session:
        return _case_accessible(session, session.get(Case, number), actor)


def audit_denied_action(
    *,
    action: str,
    case_id: str,
    file_id: int | None,
    actor: dict[str, Any],
    request_id: str | None,
    ip_address: str | None,
    reason: str,
) -> None:
    number = _case_number(case_id)
    name = str(actor.get("preferred_username") or actor.get("name") or actor["sub"])
    details = {
        "case_id": number,
        "file_id": file_id,
        "reason": reason,
    }
    with SessionLocal() as session:
        session.add(
            AuditLog(
                action=action,
                user=name[:64],
                entity_type="evidence",
                entity_id=str(file_id) if file_id is not None else str(number or "unknown"),
                actor_sub=str(actor["sub"]),
                actor_username=name,
                details=json.dumps(details, ensure_ascii=True),
                payload=details,
                request_id=request_id,
                ip_address=ip_address,
            )
        )
        session.commit()


def _audit(
    session,
    *,
    action: str,
    actor_sub: str,
    actor_name: str,
    case_id: int,
    file_id: int | None,
    request_id: str | None,
    ip_address: str | None,
    extra: dict[str, Any] | None = None,
) -> None:
    details = {"case_id": case_id, "file_id": file_id, **(extra or {})}
    session.add(
        AuditLog(
            action=action,
            user=actor_name[:64],
            entity_type="evidence",
            entity_id=str(file_id) if file_id is not None else str(case_id),
            actor_sub=actor_sub,
            actor_username=actor_name,
            details=json.dumps(details, ensure_ascii=True),
            payload=details,
            request_id=request_id,
            ip_address=ip_address,
        )
    )


def _serialize(file: EvidenceFile) -> dict[str, Any]:
    return {
        "id": file.id,
        "case_id": file.case_id,
        "uploader_sub": file.uploader_sub,
        "filename": file.original_filename,
        "content_type": file.content_type,
        "size_bytes": file.size_bytes,
        "sha256": file.sha256,
        "created_at": file.created_at.isoformat(),
        "retention_expires_at": file.retention_expires_at.isoformat(),
        "retention_days": file.retention_days,
        "deleted": file.deleted,
        "legal_hold": file.legal_hold,
    }


def create_evidence(
    *,
    case_id: str,
    actor: dict[str, Any],
    filename: str,
    content_type: str,
    size: int,
    sha256: str,
    file_obj,
    request_id: str | None,
    ip_address: str | None,
    retention_days: int | None = None,
    storage: EvidenceStorage | None = None,
) -> dict[str, Any]:
    number = _case_number(case_id)
    if number is None:
        raise EvidenceNotFound
    storage = storage or get_evidence_storage()
    retention = retention_days or EVIDENCE_RETENTION_DAYS

    with SessionLocal() as session:
        case = session.get(Case, number)
        if not _case_accessible(session, case, actor):
            raise EvidenceNotFound
        storage_key = f"evidence/{uuid.uuid4().hex}"
        storage.put_file(
            storage_key,
            file_obj,
            size=size,
            sha256=sha256,
            content_type=content_type,
            filename=filename,
        )
        now = datetime.now(timezone.utc)
        file = EvidenceFile(
            case_id=number,
            uploader_sub=str(actor["sub"]),
            original_filename=filename,
            content_type=content_type,
            size_bytes=size,
            sha256=sha256,
            storage_key=storage_key,
            bucket=storage.bucket or EVIDENCE_S3_BUCKET,
            retention_expires_at=now + timedelta(days=retention),
            retention_days=retention,
        )
        try:
            session.add(file)
            session.flush()
            name = str(
                actor.get("preferred_username") or actor.get("name") or actor["sub"]
            )
            _audit(
                session,
                action="evidence_uploaded",
                actor_sub=str(actor["sub"]),
                actor_name=name,
                case_id=number,
                file_id=file.id,
                request_id=request_id,
                ip_address=ip_address,
                extra={"size_bytes": size, "sha256": sha256},
            )
            session.commit()
            return _serialize(file)
        except Exception:
            session.rollback()
            storage.delete_file(storage_key)
            raise


def list_evidence(
    case_id: str,
    actor: dict[str, Any],
    *,
    request_id: str | None,
    ip_address: str | None,
) -> list[dict[str, Any]]:
    number = _case_number(case_id)
    if number is None:
        raise EvidenceNotFound
    with SessionLocal() as session:
        case = session.get(Case, number)
        if not _case_accessible(session, case, actor):
            raise EvidenceNotFound
        files = session.scalars(
            select(EvidenceFile)
            .where(EvidenceFile.case_id == number, EvidenceFile.deleted.is_(False))
            .order_by(EvidenceFile.created_at.desc(), EvidenceFile.id.desc())
        ).all()
        name = str(actor.get("preferred_username") or actor.get("name") or actor["sub"])
        _audit(
            session,
            action="evidence_listed",
            actor_sub=str(actor["sub"]),
            actor_name=name,
            case_id=number,
            file_id=None,
            request_id=request_id,
            ip_address=ip_address,
        )
        session.commit()
        return [_serialize(file) for file in files]


def create_download_url(
    *,
    case_id: str,
    file_id: int,
    actor: dict[str, Any],
    request_id: str | None,
    ip_address: str | None,
    storage: EvidenceStorage | None = None,
) -> tuple[str, dict[str, Any]]:
    number = _case_number(case_id)
    if number is None:
        raise EvidenceNotFound
    storage = storage or get_evidence_storage()
    with SessionLocal() as session:
        case = session.get(Case, number)
        if not _case_accessible(session, case, actor):
            raise EvidenceNotFound
        file = session.scalar(
            select(EvidenceFile).where(
                EvidenceFile.id == file_id,
                EvidenceFile.case_id == number,
                EvidenceFile.deleted.is_(False),
            )
        )
        if file is None:
            raise EvidenceNotFound
        url = storage.create_download_url(file.storage_key)
        name = str(actor.get("preferred_username") or actor.get("name") or actor["sub"])
        _audit(
            session,
            action="evidence_download_url_issued",
            actor_sub=str(actor["sub"]),
            actor_name=name,
            case_id=number,
            file_id=file.id,
            request_id=request_id,
            ip_address=ip_address,
        )
        session.commit()
        return url, _serialize(file)


def soft_delete_evidence(
    *,
    case_id: str,
    file_id: int,
    actor: dict[str, Any],
    request_id: str | None,
    ip_address: str | None,
) -> dict[str, Any]:
    number = _case_number(case_id)
    if number is None:
        raise EvidenceNotFound
    with SessionLocal() as session:
        case = session.get(Case, number)
        if not _case_accessible(session, case, actor):
            raise EvidenceNotFound
        file = session.scalar(
            select(EvidenceFile).where(
                EvidenceFile.id == file_id,
                EvidenceFile.case_id == number,
            )
        )
        if file is None:
            raise EvidenceNotFound
        if file.legal_hold:
            raise EvidenceLegalHold
        now = datetime.now(timezone.utc)
        file.deleted = True
        file.deleted_at = now
        file.purge_after = now + timedelta(days=EVIDENCE_DELETE_GRACE_DAYS)
        name = str(actor.get("preferred_username") or actor.get("name") or actor["sub"])
        _audit(
            session,
            action="evidence_deleted",
            actor_sub=str(actor["sub"]),
            actor_name=name,
            case_id=number,
            file_id=file.id,
            request_id=request_id,
            ip_address=ip_address,
            extra={"purge_after": file.purge_after.isoformat()},
        )
        session.commit()
        return _serialize(file)


def update_evidence_metadata(
    *,
    case_id: str,
    file_id: int,
    actor: dict[str, Any],
    legal_hold: bool | None,
    retention_days: int | None,
    request_id: str | None,
    ip_address: str | None,
) -> dict[str, Any]:
    number = _case_number(case_id)
    if number is None:
        raise EvidenceNotFound
    with SessionLocal() as session:
        case = session.get(Case, number)
        if not _case_accessible(session, case, actor):
            raise EvidenceNotFound
        file = session.scalar(
            select(EvidenceFile).where(
                EvidenceFile.id == file_id,
                EvidenceFile.case_id == number,
            )
        )
        if file is None:
            raise EvidenceNotFound
        changes: dict[str, Any] = {}
        if legal_hold is not None and legal_hold != file.legal_hold:
            file.legal_hold = legal_hold
            changes["legal_hold"] = legal_hold
        if retention_days is not None and retention_days != file.retention_days:
            file.retention_days = retention_days
            file.retention_expires_at = datetime.now(timezone.utc) + timedelta(
                days=retention_days
            )
            changes["retention_days"] = retention_days
        if file.deleted and file.legal_hold:
            file.deleted = False
            file.deleted_at = None
            file.purge_after = None
            changes["deleted"] = False
        name = str(actor.get("preferred_username") or actor.get("name") or actor["sub"])
        _audit(
            session,
            action="evidence_metadata_changed",
            actor_sub=str(actor["sub"]),
            actor_name=name,
            case_id=number,
            file_id=file.id,
            request_id=request_id,
            ip_address=ip_address,
            extra={"changes": changes},
        )
        session.commit()
        return _serialize(file)


def grant_case_access(
    *,
    case_id: str,
    principal_sub: str,
    actor: dict[str, Any],
    request_id: str | None,
    ip_address: str | None,
) -> None:
    number = _case_number(case_id)
    if number is None:
        raise EvidenceNotFound
    with SessionLocal() as session:
        case = session.get(Case, number)
        if case is None:
            raise EvidenceNotFound
        grant = session.scalar(
            select(CaseAccessGrant).where(
                CaseAccessGrant.case_id == number,
                CaseAccessGrant.principal_sub == principal_sub,
            )
        )
        if grant is None:
            session.add(
                CaseAccessGrant(
                    case_id=number,
                    principal_sub=principal_sub,
                    granted_by_sub=str(actor["sub"]),
                )
            )
        name = str(actor.get("preferred_username") or actor.get("name") or actor["sub"])
        _audit(
            session,
            action="case_evidence_access_granted",
            actor_sub=str(actor["sub"]),
            actor_name=name,
            case_id=number,
            file_id=None,
            request_id=request_id,
            ip_address=ip_address,
            extra={"principal_sub": principal_sub},
        )
        session.commit()


def purge_expired_evidence(
    *, storage: EvidenceStorage | None = None, now: datetime | None = None
) -> int:
    """Soft-delete expired files, then purge storage and metadata after grace."""
    storage = storage or get_evidence_storage()
    now = now or datetime.now(timezone.utc)
    purged = 0
    with SessionLocal() as session:
        expired = session.scalars(
            select(EvidenceFile).where(
                EvidenceFile.deleted.is_(False),
                EvidenceFile.legal_hold.is_(False),
                EvidenceFile.retention_expires_at <= now,
            )
        ).all()
        for file in expired:
            file.deleted = True
            file.deleted_at = now
            file.purge_after = now + timedelta(days=EVIDENCE_DELETE_GRACE_DAYS)
            _audit(
                session,
                action="evidence_deleted",
                actor_sub="system",
                actor_name="system",
                case_id=file.case_id,
                file_id=file.id,
                request_id="retention-scheduler",
                ip_address=None,
                extra={"reason": "retention_expired"},
            )
        session.commit()

    with SessionLocal() as session:
        due = session.scalars(
            select(EvidenceFile).where(
                EvidenceFile.deleted.is_(True),
                EvidenceFile.legal_hold.is_(False),
                EvidenceFile.purge_after <= now,
            )
        ).all()
        for file in due:
            storage.delete_file(file.storage_key)
            _audit(
                session,
                action="evidence_purged",
                actor_sub="system",
                actor_name="system",
                case_id=file.case_id,
                file_id=file.id,
                request_id="retention-scheduler",
                ip_address=None,
            )
            session.delete(file)
            session.commit()
            purged += 1
    return purged
