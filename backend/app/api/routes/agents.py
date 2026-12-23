"""Administrator managed agent enrollment and credential lifecycle."""
import io
import json
import secrets
import uuid
import zipfile
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from ...repositories import database
from ...core.identity_directory import require_enabled_directory_user
from ...core.security import require_agent_key
from ...core.oidc import require_scoped_analyst, require_scoped_viewer
from ...services.agent_pki import (
    AgentPKIError,
    bundle_already_downloaded,
    issue_agent_material,
    mark_bundle_downloaded,
)
from .admin import _audit, _record_failure, require_admin_access

router = APIRouter(prefix="/agents", tags=["agents"])


class AgentHeartbeat(BaseModel):
    model_config = ConfigDict(extra="forbid")
    os: str | None = Field(default=None, max_length=128)
    version: str | None = Field(default=None, max_length=64)
    collector_host: str | None = Field(default=None, max_length=256)


@router.post("/heartbeat")
def heartbeat(payload: AgentHeartbeat, request: Request, identity: dict = Depends(require_agent_key)):
    if not identity.get("per_agent"):
        raise HTTPException(401, "heartbeat requires an enrolled agent key")
    remote_ip = request.client.host if request.client else None
    if not database.heartbeat_agent(
        identity["agent_id"], remote_ip, payload.os, payload.version, payload.collector_host
    ):
        raise HTTPException(401, "agent is disabled or unknown")
    return {"agent_id": identity["agent_id"], "status": "active"}


class AgentEnrollment(BaseModel):
    model_config = ConfigDict(extra="forbid")
    hostname: str = Field(min_length=1, max_length=128)
    agent_id: str | None = Field(default=None, min_length=1, max_length=64)
    owner_user_id: str | None = Field(default=None, max_length=255)
    os: str | None = Field(default=None, max_length=128)
    version: str | None = Field(default=None, max_length=64)


class AgentEnrollmentBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    count: int = Field(ge=1, le=50)
    hostname_prefix: str = Field(min_length=1, max_length=110)
    owner_user_id: str | None = Field(default=None, max_length=255)
    os: str | None = Field(default=None, max_length=128)
    version: str | None = Field(default=None, max_length=64)


class AgentOwnerUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    owner_user_id: str = Field(min_length=1, max_length=255)


class PKIBundleRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enrollment_key: str = Field(min_length=20, max_length=128)


def _provision(agent_id: str, hostname: str, owner: str | None, os_name: str | None, version: str | None):
    token = secrets.token_urlsafe(32)
    try:
        database.create_agent(agent_id, hostname, owner, token, os_name, version)
    except Exception as exc:
        raise HTTPException(409, "agent_id already exists") from exc
    return {"agent_id": agent_id, "hostname": hostname, "enrollment_key": token,
            "install_config": {"headers": {"X-Agent-Key": token}, "agent_id": agent_id,
                              "hostname": hostname, "endpoint": "/api/events/fluent-bit",
                              "heartbeat_endpoint": "/api/agents/heartbeat", "heartbeat_interval_seconds": 30}}


@router.post("/enroll", status_code=201)
def enroll(payload: AgentEnrollment, actor: dict = Depends(require_admin_access)):
    agent_id = payload.agent_id or str(uuid.uuid4())
    owner = payload.owner_user_id or actor.get("sub")
    result = _provision(agent_id, payload.hostname, owner, payload.os, payload.version)
    _audit(actor, "agent_enrolled", agent_id, "success", {"hostname": payload.hostname, "owner_user_id": owner})
    return result


@router.post("/enroll/bulk", status_code=201)
def enroll_bulk(payload: AgentEnrollmentBatch, actor: dict = Depends(require_admin_access)):
    owner = payload.owner_user_id or actor.get("sub")
    agents = [
        _provision(
            str(uuid.uuid4()),
            f"{payload.hostname_prefix.strip()}-{index:02d}",
            owner,
            payload.os,
            payload.version,
        )
        for index in range(1, payload.count + 1)
    ]
    for agent in agents:
        _audit(actor, "agent_enrolled", agent["agent_id"], "success", {
            "hostname": agent["hostname"],
            "owner_user_id": owner,
            "batch_count": len(agents),
        })
    return {"count": len(agents), "agents": agents}


@router.post("/{agent_id}/pki-bundle")
def download_pki_bundle(
    agent_id: str,
    payload: PKIBundleRequest,
    actor: dict = Depends(require_admin_access),
):
    agents = {item["agent_id"]: item for item in database.get_agents()}
    agent = agents.get(agent_id)
    if agent is None:
        raise HTTPException(404, "agent not found")
    try:
        if bundle_already_downloaded(agent_id):
            raise HTTPException(410, "agent PKI bundle has already been downloaded")
    except AgentPKIError as exc:
        raise HTTPException(503, str(exc)) from exc
    try:
        material = issue_agent_material(agent_id)
    except AgentPKIError as exc:
        raise HTTPException(503, str(exc)) from exc

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
        for filename, content in material.items():
            bundle.writestr(filename, content)
        bundle.writestr(
            f"{agent_id}-enrollment.json",
            json.dumps(
                {
                    "agent_id": agent_id,
                    "hostname": agent["hostname"],
                    "enrollment_key": payload.enrollment_key,
                },
                indent=2,
            ),
        )
    archive.seek(0)
    try:
        mark_bundle_downloaded(agent_id)
    except AgentPKIError as exc:
        raise HTTPException(503, str(exc)) from exc
    headers = {"Content-Disposition": f'attachment; filename="{agent_id}-pki.zip"'}
    return StreamingResponse(io.BytesIO(archive.read()), media_type="application/zip", headers=headers)


@router.get("/{agent_id}/overview")
def agent_overview(agent_id: str, actor: dict = Depends(require_scoped_viewer)):
    agent = next((item for item in database.get_agents() if item["agent_id"] == agent_id), None)
    if agent is None:
        raise HTTPException(404, "agent not found")
    events = database.get_ingested_events(limit=100, agent_id=agent_id)
    alerts = database.get_alerts(agent_id=agent_id, limit=25, include_event_details=False)
    latest_by_source: dict[str, dict] = {}
    now = datetime.now(timezone.utc)
    for event in events:
        source = str(event.get("source_type") or event.get("source") or "unknown")
        if source in latest_by_source:
            latest_by_source[source]["event_count"] += 1
            continue
        timestamp = event.get("event_time")
        parsed = None
        if isinstance(timestamp, datetime):
            parsed = timestamp if timestamp.tzinfo else timestamp.replace(tzinfo=timezone.utc)
        elif isinstance(timestamp, str):
            try:
                parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
            except ValueError:
                parsed = None
        age_seconds = max(0, int((now - parsed).total_seconds())) if parsed else None
        latest_by_source[source] = {
            "source_type": source,
            "last_event_at": timestamp,
            "event_count": 1,
            "status": "healthy" if age_seconds is not None and age_seconds <= 900 else "stale",
        }
    return {
        "agent": agent,
        "health": {
            "status": agent["status"],
            "last_heartbeat_at": agent.get("last_heartbeat_at"),
            "last_event_at": agent.get("last_event_at"),
        },
        "sources": sorted(latest_by_source.values(), key=lambda item: item["source_type"]),
        "events": events[:25],
        "alerts": alerts,
    }


@router.post("/{agent_id}/rotate")
def rotate(agent_id: str, actor: dict = Depends(require_admin_access)):
    token = secrets.token_urlsafe(32)
    if not database.rotate_agent_token(agent_id, token):
        _audit(actor, "agent_key_rotation", agent_id, "failed", {"reason": "agent_not_found"})
        raise HTTPException(404, "agent not found")
    _audit(actor, "agent_key_rotated", agent_id, "success")
    return {"agent_id": agent_id, "enrollment_key": token,
            "install_config": {"headers": {"X-Agent-Key": token}, "agent_id": agent_id,
                              "endpoint": "/api/events/fluent-bit", "heartbeat_endpoint": "/api/agents/heartbeat",
                              "heartbeat_interval_seconds": 30}}


@router.put("/{agent_id}/owner")
def change_owner(agent_id: str, payload: AgentOwnerUpdate, actor: dict = Depends(require_admin_access)):
    try:
        require_enabled_directory_user(payload.owner_user_id)
    except HTTPException as exc:
        _record_failure(actor, "agent_owner_changed", agent_id, exc)
        raise
    change = database.set_agent_owner(agent_id, payload.owner_user_id)
    if change is None:
        _audit(actor, "agent_owner_changed", agent_id, "failed", {"reason": "agent_not_found"})
        raise HTTPException(404, "agent not found")
    _audit(actor, "agent_owner_changed", agent_id, "success",
           {**change, "owner_user_id": payload.owner_user_id})
    return {"agent_id": agent_id, "owner_user_id": payload.owner_user_id}


@router.post("/{agent_id}/disable")
def disable(agent_id: str, actor: dict = Depends(require_admin_access)):
    if not database.disable_agent(agent_id):
        _audit(actor, "agent_disabled", agent_id, "failed", {"reason": "agent_not_found"})
        raise HTTPException(404, "agent not found")
    _audit(actor, "agent_disabled", agent_id, "success")
    return {"agent_id": agent_id, "status": "disabled"}
