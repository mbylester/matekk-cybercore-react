import asyncio
import math
import random
from collections import Counter
from datetime import datetime, timedelta, timezone
from time import perf_counter
from typing import Any, Literal

from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ...repositories import database

router = APIRouter()
_stream_clients: set[asyncio.Queue] = set()


class SearchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str = Field(default="", max_length=512)
    start_time: datetime | None = None
    end_time: datetime | None = None
    hostname: str | None = Field(default=None, max_length=128)
    agent_id: str | None = Field(default=None, max_length=64)
    source_type: str | None = Field(default=None, max_length=32)
    event_id: str | None = Field(default=None, max_length=64)
    record_type: Literal["all", "events", "alerts"] = "all"
    limit: int = Field(default=50, ge=1, le=100)
    offset: int = Field(default=0, ge=0, le=10000)

    @field_validator("start_time", "end_time")
    @classmethod
    def normalize_search_time(cls, value: datetime | None) -> datetime | None:
        if value is not None and value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value

    @model_validator(mode="after")
    def validate_search_window(self):
        if self.start_time and self.end_time:
            if self.start_time >= self.end_time:
                raise ValueError("start_time must be earlier than end_time")
            if self.end_time - self.start_time > timedelta(days=90):
                raise ValueError("search window cannot exceed 90 days")
        return self


class CreateCaseRequest(BaseModel):
    title: str | None = Field(default=None, max_length=128)
    severity: Literal["low", "medium", "high", "critical"] = "medium"


class UpdateAlertRequest(BaseModel):
    status: Literal["new", "acknowledged", "investigating", "closed"] | None = None


class UpdateCaseRequest(BaseModel):
    status: str | None = None
    owner: str | None = None
    note: str | None = None


async def broadcast(event: str, data: dict[str, Any]) -> None:
    for queue in tuple(_stream_clients):
        queue.put_nowait((event, data))


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _severity_label(level: int) -> str:
    if level >= 12:
        return "critical"
    if level >= 8:
        return "high"
    if level >= 5:
        return "medium"
    return "low"


def _frontend_alert(alert: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(alert["id"]),
        "title": alert["description"],
        "classification": f"Rule #{alert['rule_id']} · {alert['hostname']}",
        "rule_id": alert["rule_id"],
        "hostname": alert["hostname"],
        "user_name": alert.get("user_name"),
        "attacker": alert["source_ip"] or "Unknown",
        "target": alert["hostname"],
        "severity": _severity_label(alert["level"]),
        "status": alert["status"],
        "source": "Detection Agent",
        "synthetic": alert.get("synthetic", False),
        "event_id": alert.get("event_id"),
        "time": alert["ts"],
        "evidence": alert["log"],
    }


@router.get("/stats")
def get_stats():
    state = database.get_application_state()
    stats = dict(state["stats"])
    cases = database.get_cases()
    stats["casesOpen"] = sum(case["status"] != "closed" for case in cases)
    stats["casesTotal"] = len(cases)
    return stats


@router.get("/alerts")
def get_alerts():
    return [_frontend_alert(alert) for alert in database.get_alerts()]


@router.patch("/alerts/{alert_id}")
async def update_alert(alert_id: str, body: UpdateAlertRequest):
    alert = database.update_alert_status(alert_id, body.status)
    if alert is None:
        raise HTTPException(status_code=404, detail="not found")
    updated = _frontend_alert(alert)
    await broadcast("alert-update", updated)
    return updated


@router.get("/cases")
def get_cases():
    return database.get_cases()


@router.post("/cases", status_code=201)
async def create_case(body: CreateCaseRequest):
    title = (body.title or "").strip()
    if not title:
        raise HTTPException(status_code=400, detail="title required")
    case = database.create_case(title, body.severity)
    await broadcast("feed", {
        "tag": "iris", "level": "", "text": f"Case {case['id']} created: {title}", "ts": _now_iso()
    })
    return case


@router.patch("/cases/{case_id}")
async def update_case(case_id: str, body: UpdateCaseRequest):
    if body.status and body.status not in {"open", "investigating", "closed"}:
        raise HTTPException(status_code=400, detail="invalid status")
    case = database.update_case(case_id, body.status, body.owner, body.note)
    if case is None:
        raise HTTPException(status_code=404, detail="not found")
    await broadcast("feed", {
        "tag": "iris",
        "level": "" if case["status"] == "closed" else "warn",
        "text": f"Case {case['id']} updated · {case['status']} · {case['owner']}",
        "ts": _now_iso(),
    })
    return case


@router.get("/volume")
def get_volume():
    state = database.get_application_state()
    return state["weeklyVolume"]


@router.get("/csf")
def get_csf():
    state = database.get_application_state()
    return state["csfFunctions"]


@router.get("/network")
def get_network():
    state = database.get_application_state()
    return {"nodes": state["networkNodes"], "links": state["networkLinks"]}


@router.post("/search")
def search(body: SearchRequest):
    end_time = body.end_time or datetime.now(timezone.utc)
    start_time = body.start_time or end_time - timedelta(hours=24)
    if start_time >= end_time:
        raise HTTPException(status_code=422, detail="start_time must be earlier than end_time")
    if end_time - start_time > timedelta(days=90):
        raise HTTPException(status_code=422, detail="search window cannot exceed 90 days")

    started_at = perf_counter()
    result = database.search_records(
        query=body.query,
        start_time=start_time,
        end_time=end_time,
        hostname=body.hostname,
        agent_id=body.agent_id,
        source_type=body.source_type,
        event_id=body.event_id,
        record_type=body.record_type,
        limit=body.limit,
        offset=body.offset,
    )
    return {
        "query": body.query,
        "source": "postgresql",
        "tookMs": round((perf_counter() - started_at) * 1000, 2),
        "start_time": start_time,
        "end_time": end_time,
        **result,
    }


@router.get("/mitre")
def get_mitre():
    state = database.get_application_state()
    return state["mitre"]


@router.get("/iocs")
def get_iocs():
    state = database.get_application_state()
    return state["iocs"]


@router.get("/assets")
def get_assets():
    state = database.get_application_state()
    return state["assets"]


@router.post("/assets/{asset_id}/isolate")
async def toggle_asset_isolation(asset_id: str):
    def toggle(state):
        asset = next((item for item in state["assets"] if item["id"] == asset_id), None)
        if asset is not None:
            asset["status"] = "online" if asset["status"] == "isolated" else "isolated"
        return asset

    asset = database.update_application_state(toggle)
    if asset is None:
        raise HTTPException(status_code=404, detail="not found")
    isolated = asset["status"] == "isolated"
    await broadcast("feed", {
        "tag": "edr",
        "level": "warn" if isolated else "",
        "text": f"Host {asset['hostname']} {'ISOLATED from network' if isolated else 'restored to network'}",
        "ts": _now_iso(),
    })
    return asset


@router.get("/playbooks")
def get_playbooks():
    state = database.get_application_state()
    return state["playbooks"]


@router.post("/playbooks/{playbook_id}/toggle")
async def toggle_playbook(playbook_id: str):
    def toggle(state):
        playbook = next((item for item in state["playbooks"] if item["id"] == playbook_id), None)
        if playbook is not None:
            playbook["enabled"] = not playbook["enabled"]
        return playbook

    playbook = database.update_application_state(toggle)
    if playbook is None:
        raise HTTPException(status_code=404, detail="not found")
    await broadcast("feed", {
        "tag": "soar",
        "level": "" if playbook["enabled"] else "warn",
        "text": f"Playbook '{playbook['name']}' {'enabled' if playbook['enabled'] else 'disabled'}",
        "ts": _now_iso(),
    })
    return playbook


@router.post("/playbooks/{playbook_id}/run")
async def run_playbook(playbook_id: str):
    def run(state):
        playbook = next((item for item in state["playbooks"] if item["id"] == playbook_id), None)
        if playbook is not None:
            playbook["runs"] += 1
            playbook["lastRun"] = _now_iso()
        return playbook

    playbook = database.update_application_state(run)
    if playbook is None:
        raise HTTPException(status_code=404, detail="not found")
    await broadcast("feed", {
        "tag": "soar",
        "level": "",
        "text": f"Playbook '{playbook['name']}' executed ({len(playbook['steps'])} steps)",
        "ts": playbook["lastRun"],
    })
    return playbook


@router.get("/analysts")
def get_analysts():
    state = database.get_application_state()
    return state["analysts"]


@router.get("/entity/{value:path}")
def get_entity(value: str):
    state = database.get_application_state()
    normalized = value.lower()
    ioc = next((item for item in state["iocs"] if item["value"].lower() == normalized), None)
    asset = next(
        (item for item in state["assets"]
         if item["hostname"].lower() == normalized or item["ip"] == normalized),
        None,
    )
    keys = {normalized}
    if asset:
        keys.update({asset["ip"].lower(), asset["hostname"].lower()})
    related = [
        _frontend_alert(item)
        for item in database.get_alerts()
        if (item.get("source_ip") or "").lower() in keys
        or (item.get("hostname") or "").lower() in keys
    ]
    risk = min(100, max(
        ioc["score"] if ioc else 0,
        asset["risk"] if asset else 0,
        len(related) * 18,
    ))
    return {
        "value": value,
        "ioc": ioc,
        "asset": asset,
        "alerts": related,
        "risk": risk,
        "blocked": normalized in state["blocklist"],
    }


@router.post("/block/{value:path}")
async def toggle_block(value: str):
    normalized = value.lower()
    def toggle(state):
        if normalized in state["blocklist"]:
            state["blocklist"].remove(normalized)
            return False
        state["blocklist"].add(normalized)
        return True

    blocked = database.update_application_state(toggle)
    await broadcast("feed", {
        "tag": "fw",
        "level": "warn" if blocked else "",
        "text": f"Firewall rule {'ADDED: block' if blocked else 'REMOVED: unblock'} {value}",
        "ts": _now_iso(),
    })
    return {"value": value, "blocked": blocked}


@router.get("/geo")
def get_geo():
    state = database.get_application_state()
    return {"target": state["geoTarget"], "origins": state["geo"]}


def _count_by(items, key):
    counts = Counter(value for item in items if (value := key(item)))
    return counts.most_common()


def _random_for(n: int) -> float:
    value = math.sin(n * 9301 + 49297) * 233280
    return value - math.floor(value)


@router.get("/overview")
def get_overview():
    state = database.get_application_state()
    stats = get_stats()
    alerts = [_frontend_alert(alert) for alert in database.get_alerts()]
    geo_by_ip = {item["topIp"]: item for item in state["geo"]}
    top_attackers = []
    for ip, count in _count_by(alerts, lambda item: item.get("attacker"))[:5]:
        location = geo_by_ip.get(ip, {})
        ioc = next((item for item in state["iocs"] if item["value"] == ip), None)
        top_attackers.append({
            "ip": ip,
            "count": count,
            "country": location.get("country", "Internal / Unknown"),
            "type": location.get("type", "Reconnaissance"),
            "reputation": ioc["score"] if ioc else None,
            "blocked": False,
        })
    top_targets = []
    for ip, count in _count_by(
        alerts, lambda item: item.get("target") if item.get("target") != "N/A" else None
    )[:5]:
        asset = next((item for item in state["assets"] if item["ip"] == ip), None)
        top_targets.append({
            "ip": ip,
            "count": count,
            "hostname": asset["hostname"] if asset else ip,
            "risk": asset["risk"] if asset else 40,
        })
    by_source = [{"name": name, "value": count} for name, count in _count_by(alerts, lambda item: item.get("source"))]
    tactics = state["mitre"]

    def technique_count(names):
        return sum(
            technique["count"]
            for tactic in tactics if tactic["tactic"] in names
            for technique in tactic["techniques"]
        )

    kill_chain = [
        {"stage": "Reconnaissance", "count": technique_count({"Reconnaissance", "Discovery"})},
        {"stage": "Initial Access", "count": technique_count({"Initial Access"})},
        {"stage": "Execution", "count": technique_count({"Execution"})},
        {"stage": "Persistence & PrivEsc", "count": technique_count({"Persistence", "Privilege Esc.", "Defense Evasion"})},
        {"stage": "Credential Access", "count": technique_count({"Credential Access"})},
        {"stage": "Lateral Movement", "count": technique_count({"Lateral Movement"})},
        {"stage": "C2 & Exfiltration", "count": technique_count({"Command & Control", "Exfiltration"})},
        {"stage": "Impact", "count": technique_count({"Impact"})},
    ]
    heatmap = []
    for day in range(7):
        row = []
        for hour in range(24):
            base = 4 if 8 <= hour <= 18 else 1.2
            value = base * (0.4 + _random_for(day * 24 + hour) * 1.6)
            if day == 4 and 2 <= hour <= 4:
                value += 9
            row.append(math.floor(value + 0.5))
        heatmap.append(row)
    unacked = sum(
        item["status"] == "new" and item["severity"] in {"critical", "high"}
        for item in alerts
    )
    isolated = sum(item["status"] == "isolated" for item in state["assets"])
    return {
        "posture": {
            "level": "CRITICAL" if stats["threatLevel"] >= 80 else "ELEVATED" if stats["threatLevel"] >= 50 else "GUARDED",
            "score": stats["threatLevel"],
            "unackedCritical": unacked,
            "isolated": isolated,
            "playbookRunsToday": sum(item["id"] != "PB-05" for item in state["playbooks"]) + 9,
        },
        "trends": {
            "casesOpen": {"delta": -8, "good": "down", "spark": [9, 11, 10, 13, 14, 12, 12]},
            "alertsAssigned": {"delta": 14, "good": "down", "spark": [4, 6, 5, 9, 11, 7, 8]},
            "mttd": {"delta": -12, "good": "down", "spark": [19, 18, 17, 17, 16, 15, 14]},
            "mttr": {"delta": -6, "good": "down", "spark": [64, 61, 60, 58, 57, 55, 52]},
        },
        "mini": {
            "blockedToday": 1284 + len(state["blocklist"]),
            "assetsAtRisk": sum(item["risk"] >= 75 for item in state["assets"]),
            "iocMatches": sum(item["verdict"] == "malicious" for item in state["iocs"]),
            "autoResolvedPct": 68,
            "slaBreaches": 2,
            "uniqueAttackers": len(state["geo"]) * 14,
        },
        "topAttackers": top_attackers,
        "topTargets": top_targets,
        "bySource": by_source,
        "killChain": kill_chain,
        "heatmap": heatmap,
    }


@router.get("/integrations")
def get_integrations():
    state = database.get_application_state()
    return state["integrations"]


@router.post("/integrations/{integration_id}/test")
def test_integration(integration_id: str):
    def check(state):
        integration = next((item for item in state["integrations"] if item["id"] == integration_id), None)
        if integration is not None and integration["enabled"]:
            integration["latencyMs"] = math.floor(40 + random.random() * 180 + 0.5)
            integration["status"] = "degraded" if integration["latencyMs"] > 300 else "connected"
            integration["lastSync"] = _now_iso()
        return integration

    integration = database.update_application_state(check)
    if integration is None:
        raise HTTPException(status_code=404, detail="not found")
    if not integration["enabled"]:
        raise HTTPException(status_code=409, detail="integration disabled")
    return integration


@router.post("/integrations/{integration_id}/toggle")
def toggle_integration(integration_id: str):
    def toggle(state):
        integration = next((item for item in state["integrations"] if item["id"] == integration_id), None)
        if integration is not None:
            integration["enabled"] = not integration["enabled"]
            integration["status"] = "connected" if integration["enabled"] else "disconnected"
            if integration["enabled"]:
                integration["latencyMs"] = 90
                integration["lastSync"] = _now_iso()
        return integration

    integration = database.update_application_state(toggle)
    if integration is None:
        raise HTTPException(status_code=404, detail="not found")
    return integration


@router.get("/stream")
async def stream():
    async def events():
        queue = asyncio.Queue()
        _stream_clients.add(queue)
        try:
            yield f"event: hello\ndata: {{\"msg\":\"connected\"}}\n\n"
            while True:
                event, data = await queue.get()
                import json

                yield f"event: {event}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n"
        finally:
            _stream_clients.discard(queue)

    return StreamingResponse(
        events(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"},
    )
