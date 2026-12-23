"""Report generation, history, schedules, and compliance evidence summaries."""
import csv
import io
import json
import os
import re
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import BoundedSemaphore
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import delete, func, select
from sqlalchemy.exc import OperationalError

from ...core.config import (
    REPORT_MAX_BYTES,
    REPORT_MAX_CONCURRENT_GLOBAL,
    REPORT_MAX_CONCURRENT_USER,
    REPORT_MAX_ROWS,
    REPORT_OUTPUT_DIR,
    REPORT_RETENTION_DAYS,
    REPORT_SCHEDULE_MAX_PER_USER,
)
from ...core.oidc import require_admin, require_analyst, require_scoped_analyst, require_scoped_viewer, sees_all_agents
from ...core.identity_directory import get_keycloak_assignment_directory
from ...models.database_models import AuditLog, ReportRecord, ReportSchedule
from ...repositories import database, rule_repository
from ...repositories.database import SessionLocal
from ...services.entity_evidence_redaction import redact_sensitive_text

router = APIRouter(dependencies=[Depends(require_scoped_viewer)])

REPORT_TYPES = {
    "alerts", "cases", "audit", "detection_rules",
    "nist_csf", "soc2", "pci_dss", "custom",
}
COMPLIANCE_TYPES = {"nist_csf", "soc2", "pci_dss"}

_user_semaphore = BoundedSemaphore(max(REPORT_MAX_CONCURRENT_USER, 1))
_global_semaphore = BoundedSemaphore(max(REPORT_MAX_CONCURRENT_GLOBAL, 1))


def _is_admin(actor: dict) -> bool:
    roles = actor.get("realm_access", {}).get("roles", []) or actor.get("roles", []) or []
    return "admin" in {str(role).lower() for role in roles}


def _owner_sub(actor: dict) -> str:
    return str(actor.get("sub") or "unknown")


def _clean_text(value: Any, limit: int = 500) -> str:
    redacted = redact_sensitive_text(str(value if value is not None else ""), extra_keys=())
    text = redacted[0] if isinstance(redacted, tuple) else str(redacted)
    text = "".join(ch if ord(ch) >= 32 and ord(ch) != 127 else " " for ch in text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit]


def _csv_safe(value: Any) -> str:
    raw = str(value if value is not None else "")
    text = _clean_text(raw)
    if raw.startswith(("=", "+", "-", "@", "\t", "\r", "\n")) or text.startswith(("=", "+", "-", "@", "\t", "\r", "\n")):
        text = "'" + text
    return text


def _csv_bytes(columns: list[str], rows: list[dict[str, Any]]) -> bytes:
    stream = io.StringIO(newline="")
    writer = csv.writer(stream, lineterminator="\r\n")
    writer.writerow([_csv_safe(column) for column in columns])
    for row in rows:
        writer.writerow([_csv_safe(row.get(column)) for column in columns])
    data = stream.getvalue().encode("utf-8-sig")
    if len(data) > REPORT_MAX_BYTES:
        data = data[:REPORT_MAX_BYTES]
    return data


def _pdf_text(value: str) -> str:
    text = _clean_text(value, 500)
    return text.encode("ascii", "replace").decode("ascii").replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _build_pdf(title: str, lines: list[str]) -> bytes:
    pages = [lines[index:index + 40] for index in range(0, len(lines), 40)] or [[]]
    objects: list[str] = ["", "",]
    kids: list[str] = []
    font_id = 3 + 2 * len(pages)
    for index, page_lines in enumerate(pages):
        page_id = 3 + index * 2
        content_id = page_id + 1
        kids.append(f"{page_id} 0 R")
        text = [f"BT /F1 10 Tf 48 780 Td ({_pdf_text(title if index == 0 else title + ' continued')}) Tj"]
        for line in page_lines:
            text.append("0 -15 Td")
            text.append(f"({_pdf_text(line)}) Tj")
        text.append("ET")
        stream = "\n".join(text)
        objects.extend([
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 {font_id} 0 R >> >> /Contents {content_id} 0 R >>",
            f"<< /Length {len(stream.encode('ascii'))} >>\nstream\n{stream}\nendstream",
        ])
    objects[0] = "<< /Type /Catalog /Pages 2 0 R >>"
    objects[1] = f"<< /Type /Pages /Kids [{' '.join(kids)}] /Count {len(pages)} >>"
    objects.append("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    document = "%PDF-1.4\n"
    offsets = [0]
    for index, obj in enumerate(objects, start=1):
        offsets.append(len(document.encode("ascii")))
        document += f"{index} 0 obj\n{obj}\nendobj\n"
    xref_offset = len(document.encode("ascii"))
    document += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n"
    document += "".join(f"{offset:010d} 00000 n \n" for offset in offsets[1:])
    document += f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF"
    data = document.encode("ascii")
    if len(data) > REPORT_MAX_BYTES:
        data = data[:REPORT_MAX_BYTES]
    return data


class ReportExportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    report_type: str = Field(default="custom", min_length=1, max_length=64)
    format: Literal["pdf", "csv"] = "pdf"
    filters: dict[str, Any] = Field(default_factory=dict)
    title: str | None = Field(default=None, max_length=160)
    lines: list[str] = Field(default_factory=list, max_length=1000)

    @field_validator("report_type")
    @classmethod
    def report_type_allowed(cls, value: str) -> str:
        value = value.strip().lower()
        if value not in REPORT_TYPES:
            raise ValueError("report_type must be one of alerts, cases, audit, detection_rules, compliance types, or custom")
        return value


class ReportScheduleWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")
    report_type: str = Field(min_length=1, max_length=64)
    format: Literal["pdf", "csv"] = "pdf"
    title: str | None = Field(default=None, max_length=160)
    filters: dict[str, Any] = Field(default_factory=dict)
    frequency: Literal["daily", "weekly"] = "daily"
    timezone: str = Field(default="UTC", max_length=64)
    hour: int = Field(default=2, ge=0, le=23)
    minute: int = Field(default=0, ge=0, le=59)
    enabled: bool = True

    @field_validator("report_type")
    @classmethod
    def allowed(cls, value: str) -> str:
        value = value.strip().lower()
        if value not in REPORT_TYPES:
            raise ValueError("unknown report_type")
        return value


def _serialize_record(record: ReportRecord) -> dict[str, Any]:
    return {
        "id": record.id,
        "reportType": record.report_type,
        "format": record.format,
        "title": record.title,
        "filters": record.filters or {},
        "requestedBy": record.owner_username,
        "createdAt": record.created_at.isoformat(),
        "sizeBytes": record.size_bytes,
        "rowCount": record.row_count,
        "truncated": record.truncated,
        "status": record.status,
    }


def _serialize_schedule(record: ReportSchedule) -> dict[str, Any]:
    return {
        "id": record.id,
        "reportType": record.report_type,
        "format": record.format,
        "title": record.title,
        "filters": record.filters or {},
        "frequency": record.frequency,
        "timezone": record.timezone_name,
        "hour": record.run_hour,
        "minute": record.run_minute,
        "enabled": record.enabled,
        "nextRun": record.next_run.isoformat(),
        "lastRun": record.last_run_at.isoformat() if record.last_run_at else None,
        "lastStatus": record.last_status,
        "lastError": record.last_error,
        "pauseReason": record.pause_reason,
    }


def _audit(actor: dict, action: str, target: str, payload: dict[str, Any]) -> None:
    with SessionLocal() as session:
        session.add(AuditLog(
            action=action,
            user=str(actor.get("preferred_username") or actor.get("sub") or "unknown"),
            timestamp=datetime.now(timezone.utc),
            details=json.dumps(payload, default=str)[:2000],
            payload=payload,
            actor_sub=str(actor.get("sub") or ""),
            actor_username=str(actor.get("preferred_username") or actor.get("sub") or ""),
            entity_type="report",
            entity_id=target,
        ))
        session.commit()


def _report_rows(report_type: str, filters: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
    limit = min(REPORT_MAX_ROWS, max(1, int(filters.get("limit", REPORT_MAX_ROWS))))
    since = filters.get("start")
    until = filters.get("end")
    if report_type == "alerts":
        since_dt = datetime.fromisoformat(since.replace("Z", "+00:00")) if isinstance(since, str) else None
        until_dt = datetime.fromisoformat(until.replace("Z", "+00:00")) if isinstance(until, str) else None
        rows = database.get_alerts(
            limit=limit,
            hostname=filters.get("host"),
            status=filters.get("status"),
            rule_id=filters.get("rule_id"),
            source_ip=filters.get("source_ip"),
            since=since_dt,
            until=until_dt,
            include_synthetic=False,
        )
        cols = ["id", "createdAt", "title", "severity", "status", "hostname", "sourceIp", "ruleId"]
        return [{**row, "createdAt": row.get("createdAt"), "sourceIp": row.get("sourceIp"), "ruleId": row.get("ruleId")} for row in rows], cols
    if report_type == "cases":
        rows = database.get_cases()
        for key, field in (("status", "status"), ("severity", "level"), ("owner", "owner")):
            if filters.get(key) is not None:
                rows = [row for row in rows if str(row.get(field)) == str(filters[key])]
        rows = rows[:limit]
        return rows, ["id", "title", "status", "level", "owner", "createdAt"]
    if report_type == "audit":
        rows = database.get_audit_history(
            entity_type=filters.get("entity_type"),
            entity_id=filters.get("entity_id"),
            limit=limit,
        )
        return rows, ["id", "createdAt", "actorUsername", "action", "entityType", "entityId", "details"]
    if report_type == "detection_rules":
        environment = filters.get("environment", "dev")
        from . import ui_foundation
        rows = ui_foundation.list_detection_rule_state(environment)
        rows = rows[:limit]
        return rows, ["rule_id", "title", "source", "platform", "enabled"]
    if report_type in COMPLIANCE_TYPES:
        return _compliance_rows(report_type, filters), [
            "control",
            "evidence",
            "mappingVersion",
            "status",
            "detectionRuleCount",
        ]
    if report_type == "custom":
        lines = filters.pop("_lines", []) if isinstance(filters, dict) else []
        return [{"line": line} for line in lines[:limit]], ["line"]
    raise HTTPException(status_code=422, detail="unknown report_type")


def _compliance_rows(report_type: str, filters: dict[str, Any]) -> list[dict[str, Any]]:
    mapping_path = Path(__file__).resolve().parents[2] / "config" / "compliance-mappings.json"
    mapping = json.loads(mapping_path.read_text(encoding="utf-8")) if mapping_path.exists() else {"version": "unconfigured", report_type: {"controls": []}}
    template = mapping.get(report_type, {})
    controls = template.get("controls", [])
    alerts = database.get_alerts(limit=1000, include_synthetic=False)
    cases = database.get_cases()
    audit = database.get_audit_history(limit=500)
    from . import ui_foundation
    detection_rules = ui_foundation.list_detection_rule_state(
        filters.get("environment", "dev")
    )
    rows = []
    for control in controls:
        control_id = control.get("id", "Unspecified")
        indicative = " indicative" if control.get("indicative") else ""
        evidence_count = sum([
            len(alerts) if "alerts" in control.get("sources", []) else 0,
            len(cases) if "cases" in control.get("sources", []) else 0,
            len(audit) if "audit" in control.get("sources", []) else 0,
            len(detection_rules) if "detection_rules" in control.get("sources", []) else 0,
        ])
        evidence = (
            f"Platform evidence available: {evidence_count} supporting records."
            if evidence_count
            else "No evidence available in this platform"
        )
        rows.append({
            "control": f"{control_id}{indicative}",
            "evidence": evidence,
            "mappingVersion": mapping.get("version", "unknown"),
            "status": "evidence found" if evidence_count else "no evidence",
            "detectionRuleCount": (
                len(detection_rules)
                if "detection_rules" in control.get("sources", [])
                else 0
            ),
        })
    if not rows:
        rows.append({
            "control": "Unconfigured mapping",
            "evidence": "No evidence available in this platform",
            "mappingVersion": mapping.get("version", "unknown"),
            "status": "no evidence",
        })
    return rows


def _report_header(report_type: str, title: str, actor: dict, filters: dict, row_count: int, truncated: bool) -> list[str]:
    return [
        f"Title: {title}",
        f"Report type: {report_type}",
        f"Generated at: {datetime.now(timezone.utc).isoformat()}",
        f"Generated by: {actor.get('preferred_username') or actor.get('sub') or 'unknown'}",
        f"Filters: {json.dumps(filters, sort_keys=True, ensure_ascii=True, default=str)[:500]}",
        f"Row count: {row_count}",
        f"Truncated: {'yes' if truncated else 'no'}",
        "",
    ]


@router.post("/reports/export")
def export_report(body: ReportExportRequest, request: Request, actor: dict = Depends(require_scoped_analyst)):
    if not _global_semaphore.acquire(blocking=False):
        raise HTTPException(status_code=429, detail="Too many report generations are running")
    if not _user_semaphore.acquire(blocking=False):
        _global_semaphore.release()
        raise HTTPException(status_code=429, detail="Too many report generations are running for this user")
    try:
        filters = dict(body.filters)
        if body.report_type == "custom":
            rows = [{"line": line} for line in body.lines]
            columns = ["line"]
        else:
            rows, columns = _report_rows(body.report_type, filters)
        truncated = len(rows) >= REPORT_MAX_ROWS
        rows = rows[:REPORT_MAX_ROWS]
        title = body.title or f"CyberCore {body.report_type.replace('_', ' ').title()} Report"
        if COMPLIANCE_TYPES.intersection({body.report_type}):
            disclaimer = "Evidence summary only: this report does not certify or assert compliance."
            lines = _report_header(body.report_type, title, actor, filters, len(rows), truncated) + [disclaimer, ""]
        else:
            lines = _report_header(body.report_type, title, actor, filters, len(rows), truncated)
        if body.report_type == "custom":
            lines.extend(_clean_text(line, 500) for line in body.lines[:REPORT_MAX_ROWS])
        else:
            lines.extend(" | ".join(f"{column}={_clean_text(row.get(column), 500)}" for column in columns) for row in rows)
        if truncated:
            lines.append("TRUNCATED: report row limit reached")

        if body.format == "csv":
            content = _csv_bytes(columns, rows)
            media_type = "text/csv; charset=utf-8"
            suffix = "csv"
        else:
            content = _build_pdf(title, lines)
            media_type = "application/pdf"
            suffix = "pdf"
        if len(content) > REPORT_MAX_BYTES:
            truncated = True

        report_id = uuid.uuid4().hex
        file_name = f"report-{report_id}.{suffix}"
        output_dir = Path(REPORT_OUTPUT_DIR) if REPORT_OUTPUT_DIR else Path(__file__).resolve().parents[3] / "generated-reports"
        output_dir.mkdir(parents=True, exist_ok=True)
        file_path = output_dir / file_name
        file_path.write_bytes(content)
        with SessionLocal() as session:
            record = ReportRecord(
                owner_sub=_owner_sub(actor),
                owner_username=str(actor.get("preferred_username") or actor.get("sub") or ""),
                report_type=body.report_type,
                format=body.format,
                title=title,
                filters=filters,
                file_name=file_name,
                file_path=str(file_path.resolve()),
                size_bytes=len(content),
                row_count=len(rows),
                truncated=truncated,
                status="ready",
                created_at=datetime.now(timezone.utc),
                retention_until=datetime.now(timezone.utc) + timedelta(days=REPORT_RETENTION_DAYS),
            )
            session.add(record)
            session.commit()
            session.refresh(record)
            record_id = record.id
        _audit(actor, "report.exported", str(record_id), {"reportType": body.report_type, "format": body.format, "rowCount": len(rows), "truncated": truncated})
        if body.report_type == "audit":
            _audit(actor, "audit.exported", str(record_id), {
                "filters": filters,
                "rowCount": len(rows),
            })
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "-", title)[:80] + "." + suffix
        return Response(
            content=content,
            media_type=media_type,
            headers={
                "Content-Disposition": f'attachment; filename="{safe_name}"',
                "X-Report-Id": str(record_id),
                "X-Report-Type": body.report_type,
                "X-Report-Row-Count": str(len(rows)),
                "X-Report-Truncated": "true" if truncated else "false",
                "X-Content-Type-Options": "nosniff",
            },
        )
    except OperationalError as exc:
        raise HTTPException(status_code=504, detail="Report generation timed out") from exc
    finally:
        _user_semaphore.release()
        _global_semaphore.release()


@router.get("/reports")
def list_reports(actor: dict = Depends(require_scoped_viewer)):
    with SessionLocal() as session:
        stmt = select(ReportRecord).order_by(ReportRecord.created_at.desc(), ReportRecord.id.desc()).limit(500)
        if not _is_admin(actor):
            stmt = stmt.where(ReportRecord.owner_sub == _owner_sub(actor))
        rows = session.scalars(stmt).all()
    return {"items": [_serialize_record(row) for row in rows], "total": len(rows)}


@router.get("/reports/{report_id}/download")
def download_report(report_id: int, actor: dict = Depends(require_scoped_viewer)):
    with SessionLocal() as session:
        record = session.get(ReportRecord, report_id)
        if record is None or (not _is_admin(actor) and record.owner_sub != _owner_sub(actor)):
            raise HTTPException(status_code=404, detail="Report not found")
        path = Path(record.file_path)
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Report file not found")
    _audit(actor, "report.downloaded", str(report_id), {"rowCount": record.row_count})
    media_type = "application/pdf" if record.format == "pdf" else "text/csv; charset=utf-8"
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "-", record.title)[:80] + "." + record.format
    return FileResponse(path, media_type=media_type, filename=safe_name, headers={"X-Report-Truncated": "true" if record.truncated else "false", "X-Content-Type-Options": "nosniff"})


@router.delete("/reports/{report_id}")
def delete_report(report_id: int, actor: dict = Depends(require_scoped_analyst)):
    with SessionLocal() as session:
        record = session.get(ReportRecord, report_id)
        if record is None or (not _is_admin(actor) and record.owner_sub != _owner_sub(actor)):
            raise HTTPException(status_code=404, detail="Report not found")
        path = Path(record.file_path)
        session.delete(record)
        session.commit()
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass
    _audit(actor, "report.deleted", str(report_id), {})
    return {"ok": True, "applied": True, "error": None, "status": "deleted"}


def _next_report_run(frequency: str, hour: int, minute: int, now: datetime | None = None) -> datetime:
    current = now or datetime.now(timezone.utc)
    candidate = current.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if candidate <= current:
        candidate += timedelta(days=1 if frequency == "daily" else 7)
    return candidate


@router.post("/reports/schedules", status_code=201)
def create_report_schedule(body: ReportScheduleWrite, actor: dict = Depends(require_scoped_analyst)):
    with SessionLocal() as session:
        count = session.scalar(
            select(func.count(ReportSchedule.id)).where(
                ReportSchedule.owner_sub == _owner_sub(actor)
            )
        )
        if count >= REPORT_SCHEDULE_MAX_PER_USER:
            raise HTTPException(status_code=422, detail="Maximum scheduled reports per user exceeded")
        schedule = ReportSchedule(
            owner_sub=_owner_sub(actor),
            owner_username=str(actor.get("preferred_username") or actor.get("sub") or ""),
            report_type=body.report_type,
            format=body.format,
            title=body.title or f"Scheduled {body.report_type}",
            filters=dict(body.filters),
            frequency=body.frequency,
            timezone_name=body.timezone,
            run_hour=body.hour,
            run_minute=body.minute,
            enabled=body.enabled,
            next_run=_next_report_run(body.frequency, body.hour, body.minute),
        )
        session.add(schedule)
        session.commit()
        session.refresh(schedule)
        data = _serialize_schedule(schedule)
        schedule_id = schedule.id
    _audit(actor, "report.schedule.created", str(schedule_id), {"frequency": body.frequency, "reportType": body.report_type})
    return data


@router.get("/reports/schedules")
def list_report_schedules(actor: dict = Depends(require_scoped_viewer)):
    with SessionLocal() as session:
        stmt = select(ReportSchedule).order_by(ReportSchedule.next_run.asc(), ReportSchedule.id.asc())
        if not _is_admin(actor):
            stmt = stmt.where(ReportSchedule.owner_sub == _owner_sub(actor))
        schedules = session.scalars(stmt).all()
    return {"items": [_serialize_schedule(row) for row in schedules], "total": len(schedules)}


@router.patch("/reports/schedules/{schedule_id}")
def update_report_schedule(schedule_id: int, body: ReportScheduleWrite, actor: dict = Depends(require_scoped_analyst)):
    with SessionLocal() as session:
        schedule = session.get(ReportSchedule, schedule_id)
        if schedule is None or (not _is_admin(actor) and schedule.owner_sub != _owner_sub(actor)):
            raise HTTPException(status_code=404, detail="Report schedule not found")
        schedule.report_type = body.report_type
        schedule.format = body.format
        schedule.title = body.title or f"Scheduled {body.report_type}"
        schedule.filters = dict(body.filters)
        schedule.frequency = body.frequency
        schedule.timezone_name = body.timezone
        schedule.run_hour = body.hour
        schedule.run_minute = body.minute
        schedule.enabled = body.enabled
        schedule.next_run = _next_report_run(body.frequency, body.hour, body.minute)
        session.commit()
        session.refresh(schedule)
        data = _serialize_schedule(schedule)
    _audit(actor, "report.schedule.updated", str(schedule_id), {"enabled": body.enabled})
    return data


@router.delete("/reports/schedules/{schedule_id}")
def delete_report_schedule(schedule_id: int, actor: dict = Depends(require_scoped_analyst)):
    with SessionLocal() as session:
        schedule = session.get(ReportSchedule, schedule_id)
        if schedule is None or (not _is_admin(actor) and schedule.owner_sub != _owner_sub(actor)):
            raise HTTPException(status_code=404, detail="Report schedule not found")
        session.delete(schedule)
        session.commit()
    _audit(actor, "report.schedule.deleted", str(schedule_id), {})
    return {"ok": True, "applied": True, "error": None, "status": "deleted"}


def cleanup_expired_reports() -> int:
    now = datetime.now(timezone.utc)
    removed = 0
    with SessionLocal() as session:
        records = session.scalars(select(ReportRecord).where(ReportRecord.retention_until <= now)).all()
        for record in records:
            try:
                Path(record.file_path).unlink(missing_ok=True)
            except OSError:
                pass
            session.delete(record)
            removed += 1
        session.commit()
    return removed


def run_due_report_schedules() -> int:
    """Claim and execute due schedules atomically; actor scope remains the owner."""
    now = datetime.now(timezone.utc)
    ran = 0
    directory = get_keycloak_assignment_directory()
    directory_users = {
        str(user.get("sub")): user
        for user in (directory or {}).get("users", [])
        if user.get("sub")
    }
    claimed: list[dict[str, Any]] = []
    with SessionLocal() as session:
        due = session.scalars(
            select(ReportSchedule)
            .where(ReportSchedule.enabled.is_(True), ReportSchedule.next_run <= now)
            .with_for_update(skip_locked=True)
        ).all()
        for schedule in due:
            owner = directory_users.get(schedule.owner_sub)
            if directory is None:
                schedule.pause_reason = "Schedule paused: user directory not configured"
                schedule.claimed_at = None
                continue
            if owner is not None and owner.get("enabled") is False:
                schedule.pause_reason = "Schedule paused: owner is disabled"
                schedule.claimed_at = None
                continue
            schedule.claimed_at = now
            schedule.pause_reason = None
            claimed.append({
                "id": schedule.id,
                "owner_sub": schedule.owner_sub,
                "owner_username": schedule.owner_username,
                "report_type": schedule.report_type,
                "format": schedule.format,
                "title": schedule.title,
                "filters": dict(schedule.filters or {}),
                "sees_all_agents": sees_all_agents(owner or {}),
            })
        session.commit()

    for schedule in claimed:
        actor = {
            "sub": schedule["owner_sub"],
            "preferred_username": schedule["owner_username"] or schedule["owner_sub"],
        }
        try:
            body = ReportExportRequest(
                report_type=schedule["report_type"],
                format=schedule["format"],
                filters=dict(schedule["filters"]),
                title=schedule["title"],
            )
            with database.owner_agent_scope(
                schedule["owner_sub"], sees_all_agents=schedule["sees_all_agents"]
            ):
                export_report(body, Request({"type": "http", "headers": [], "method": "POST", "path": "/api/reports/export", "query_string": b"", "server": ("localhost", 80), "client": ("local", 1), "scheme": "http"}), actor)
            with SessionLocal() as session:
                current = session.get(ReportSchedule, schedule["id"])
                if current:
                    current.claimed_at = None
                    current.last_run_at = now
                    current.last_status = "success"
                    current.last_error = None
                    current.consecutive_failures = 0
                    current.next_run = _next_report_run(current.frequency, current.run_hour, current.run_minute, now)
                    session.commit()
            ran += 1
        except Exception as exc:
            with SessionLocal() as session:
                current = session.get(ReportSchedule, schedule["id"])
                if current:
                    failures = current.consecutive_failures + 1
                    current.claimed_at = None
                    current.last_run_at = now
                    current.last_status = "failed"
                    current.last_error = _clean_text(exc, 500)
                    current.consecutive_failures = failures
                    delay = timedelta(minutes=min(60, 5 * (2 ** min(failures - 1, 4))))
                    current.next_run = now + delay
                    if failures >= 5:
                        current.enabled = False
                        current.pause_reason = "Disabled after repeated report-generation failures"
                    session.commit()
    return ran
