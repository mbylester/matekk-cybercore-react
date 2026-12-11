"""Foundational API endpoints for the shared UI components."""
from datetime import datetime, timedelta, timezone
import ipaddress
import json
import logging
from collections import defaultdict, deque
from copy import deepcopy
from threading import Lock
from time import monotonic
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field, StrictBool, ValidationError, field_validator, model_validator
from sqlalchemy.exc import OperationalError

from ...core.config import HOST_GRAPH_CACHE_TTL_SECONDS, HOST_PORT_SCAN_THRESHOLD
from ...core.identity_directory import (
    get_keycloak_assignment_directory,
    update_keycloak_user_roles,
)
from ...core.oidc import require_admin, require_analyst
from ...repositories import database, rule_repository
from ...rules.rule import CORRELATION, PARENT_ROLLUPS, RULES
from ...services import collector_management
from ...services.detection_engine import THREAT_INTEL_RULE
from ...services.search_query import SearchRequest, execute_search, normalize_saved_query
from .router import CUSTOM_CORRELATION_RULES, list_detection_rule_state

router = APIRouter(dependencies=[Depends(require_analyst)])
logger = logging.getLogger(__name__)
_ENTITY_RATE_WINDOW_SECONDS = 60
_ENTITY_READS_PER_WINDOW = 120
_ENTITY_RAW_READS_PER_WINDOW = 30
_entity_rate_lock = Lock()
_entity_request_times: dict[str, deque[float]] = defaultdict(deque)
_host_graph_cache_lock = Lock()
_host_graph_cache: dict[tuple[Any, ...], tuple[float, dict[str, Any]]] = {}
_HOST_GRAPH_CACHE_MAX_ENTRIES = 256

class SavedSearchSchedule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    interval_minutes: int = Field(default=15, ge=5, le=1440)
    threshold: int = Field(default=1, ge=1, le=10000)

    @field_validator("interval_minutes")
    @classmethod
    def validate_interval(cls, value: int) -> int:
        if value not in {5, 15, 30, 60, 240, 1440}:
            raise ValueError("interval_minutes must be one of 5, 15, 30, 60, 240, or 1440")
        return value


class SavedSearchWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=100)
    query: str | dict[str, Any]
    description: str | None = Field(default=None, max_length=500)
    schedule: SavedSearchSchedule | None = None

    @field_validator("name")
    @classmethod
    def normalize_name(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("name cannot be blank")
        return normalized

    @field_validator("query")
    @classmethod
    def validate_query(cls, value: str | dict[str, Any]):
        if isinstance(value, str):
            normalized = value.strip()
            if not normalized:
                raise ValueError("query cannot be blank")
            if len(normalized) > 512:
                raise ValueError("query cannot exceed 512 characters")
            return normalized
        normalize_saved_query(value)
        return value

    @field_validator("description")
    @classmethod
    def normalize_description(cls, value: str | None) -> str | None:
        return value.strip() or None if value is not None else None

class SavedSearchUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=100)
    query: str | dict[str, Any] | None = None
    description: str | None = Field(default=None, max_length=500)
    schedule: SavedSearchSchedule | None = None

    @model_validator(mode="after")
    def require_fields(self):
        if not self.model_fields_set:
            raise ValueError("provide at least one saved-search field to update")
        if "schedule" in self.model_fields_set and self.schedule is None:
            raise ValueError("schedule cannot be null")
        if "query" in self.model_fields_set:
            if isinstance(self.query, str):
                if not self.query.strip():
                    raise ValueError("query cannot be blank")
                if len(self.query.strip()) > 512:
                    raise ValueError("query cannot exceed 512 characters")
            elif isinstance(self.query, dict):
                normalize_saved_query(self.query)
            else:
                raise ValueError("query cannot be null")
        if "name" in self.model_fields_set:
            if self.name is None:
                raise ValueError("name cannot be null")
            self.name = self.name.strip()
            if not self.name:
                raise ValueError("name cannot be blank")
        if "description" in self.model_fields_set and self.description is not None:
            self.description = self.description.strip() or None
        return self


class UserRoleUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    roles: list[str] = Field(default_factory=list, max_length=1)

    @field_validator("roles")
    @classmethod
    def validate_roles(cls, value: list[str]) -> list[str]:
        if any(not role or len(role) > 64 for role in value):
            raise ValueError("roles must contain non-empty role names of at most 64 characters")
        if len(set(value)) != len(value):
            raise ValueError("roles cannot contain duplicates")
        return value


class CollectorInputWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["tail", "winlog", "winevtlog", "systemd"]
    path: str | None = Field(default=None, max_length=2048)
    channel: str | None = Field(default=None, max_length=256)
    parser: str | None = Field(default=None, max_length=100)
    source_type: str | None = Field(default=None, max_length=64)
    tag: str = Field(min_length=1, max_length=128)


class CollectorInputToggle(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: StrictBool



@router.get("/collector/status")
def collector_status():
    agents = database.get_agents()
    active_agents = [agent for agent in agents if agent["status"] == "active"]
    disconnected_agents = [agent for agent in agents if agent["status"] != "active"]
    state = (
        "unknown" if not agents
        else "online" if not disconnected_agents
        else "degraded" if active_agents
        else "offline"
    )
    last_seen = max((agent["last_seen"] for agent in agents), default=None)
    return {
        "state": state,
        "lastUpdate": last_seen.isoformat() if last_seen else None,
        "totalAgents": len(agents),
        "activeAgents": len(active_agents),
        "disconnectedAgents": len(disconnected_agents),
        "agents": agents,
        "collector": collector_management.collector_health(),
        "mode": "live",
    }


def _record_collector_audit(
    actor: dict[str, Any],
    action: str,
    target: str,
    outcome: str,
    details: dict[str, Any],
) -> None:
    database.record_audit_event(
        "collector",
        target,
        action,
        actor,
        {"outcome": outcome, **details},
    )


def _collector_admin(request: Request, actor: dict[str, Any] = Depends(require_analyst)):
    try:
        return require_admin(actor)
    except HTTPException as exc:
        if exc.status_code == 403:
            try:
                _record_collector_audit(
                    actor,
                    "collector_write_denied",
                    request.url.path,
                    "failed",
                    {"status": 403, "error": "Admin role required."},
                )
            except Exception:
                logger.exception("Could not audit denied collector write")
        raise


def _collector_write(
    action: str,
    target: str,
    actor: dict[str, Any],
    operation,
) -> JSONResponse:
    try:
        result = operation()
    except ValidationError as exc:
        detail = "; ".join(item["msg"] for item in exc.errors())
        payload = {
            "ok": False,
            "applied": False,
            "error": detail,
            "status": 422,
            "code": "invalid_input",
            "detail": detail,
        }
        _record_collector_audit(actor, action, target, "failed", payload)
        return JSONResponse(status_code=422, content=payload)
    except collector_management.CollectorManagementError as exc:
        payload = {
            "ok": False,
            "applied": False,
            "error": exc.detail,
            "status": exc.status_code,
            "code": exc.code,
            "detail": exc.detail,
        }
        _record_collector_audit(actor, action, target, "failed", payload)
        return JSONResponse(status_code=exc.status_code, content=payload)
    except Exception as exc:
        logger.exception("Collector write failed: %s", action)
        payload = {
            "ok": False,
            "applied": False,
            "error": "Collector operation failed unexpectedly.",
            "status": 500,
            "code": "collector_operation_failed",
            "detail": "Collector operation failed unexpectedly.",
        }
        _record_collector_audit(actor, action, target, "failed", payload)
        return JSONResponse(status_code=500, content=payload)

    _record_collector_audit(
        actor,
        action,
        target,
        "success",
        {"status": 200, "restartRequired": result.get("restartRequired", False)},
    )
    return JSONResponse(
        status_code=200,
        content={"ok": True, "applied": True, "error": None, "status": 200, **result},
    )


@router.get("/collector/inputs")
def collector_inputs():
    try:
        return collector_management.list_inputs()
    except collector_management.CollectorManagementError as exc:
        return JSONResponse(
            status_code=exc.status_code,
            content={"code": exc.code, "detail": exc.detail},
        )


@router.get("/collector/metrics")
def collector_metrics():
    try:
        return collector_management.fetch_metrics()
    except collector_management.CollectorManagementError as exc:
        return JSONResponse(
            status_code=exc.status_code,
            content={"code": exc.code, "detail": exc.detail},
        )


@router.put("/collector/inputs/{input_id}/toggle")
def toggle_collector_input(
    input_id: str,
    body: dict[str, Any],
    actor: dict[str, Any] = Depends(_collector_admin),
):
    return _collector_write(
        "collector_input_toggled",
        input_id,
        actor,
        lambda: collector_management.toggle_input(
            input_id,
            CollectorInputToggle.model_validate(body).enabled,
        ),
    )


@router.post("/collector/inputs")
def create_collector_input(
    body: dict[str, Any],
    actor: dict[str, Any] = Depends(_collector_admin),
):
    return _collector_write(
        "collector_input_added",
        str(body.get("tag") or "new-input")[:128],
        actor,
        lambda: collector_management.add_input(
            CollectorInputWrite.model_validate(body).model_dump()
        ),
    )


@router.post("/collector/restart")
def restart_collector(actor: dict[str, Any] = Depends(_collector_admin)):
    return _collector_write(
        "collector_restarted",
        "fluent-bit",
        actor,
        collector_management.restart_collector,
    )


@router.get("/detection/rules")
def list_detection_rules(environment: str = Query(default="dev", pattern="^(dev|test|prod)$")):
    selected = rule_repository.normalize_environment(environment)
    states = rule_repository.get_states(selected)
    rules = [
        *RULES,
        *PARENT_ROLLUPS,
        *CORRELATION.values(),
        *CUSTOM_CORRELATION_RULES,
        THREAT_INTEL_RULE,
    ]
    return [
        {
            "rule_id": rule["id"],
            "title": rule.get("desc") or rule.get("title"),
            "source": rule.get("source"),
            "platform": rule.get("platform"),
            **rule_repository.lifecycle_state(rule["id"], selected),
            "tuning": states.get(str(rule["id"]), {}).get("tuning", {}),
            "environment": selected,
            "metadata": rule.get("metadata", {}),
        }
        for rule in rules
    ]


@router.get("/hosts/{hostname}/graphs")
def get_host_graphs(
    request: Request,
    hostname: str = Path(
        min_length=1,
        max_length=128,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]*$",
    ),
    range: Literal["1h", "6h", "24h", "7d", "30d"] = Query(default="24h"),
    top_n: int = Query(default=10, ge=1, le=25),
    actor: dict = Depends(require_analyst),
):
    _check_entity_rate_limit(request, actor, raw=False)
    durations = {
        "1h": timedelta(hours=1),
        "6h": timedelta(hours=6),
        "24h": timedelta(hours=24),
        "7d": timedelta(days=7),
        "30d": timedelta(days=30),
    }
    bucket_counts = {"1h": 12, "6h": 24, "24h": 24, "7d": 28, "30d": 30}
    end_time = datetime.now(timezone.utc)
    start_time = end_time - durations[range]
    normalized_hostname = hostname.strip().casefold().rstrip(".")
    cache_key = _host_graph_cache_key(actor, normalized_hostname, range, top_n)
    now = monotonic()
    with _host_graph_cache_lock:
        cached = _host_graph_cache.get(cache_key)
        if cached and now - cached[0] < HOST_GRAPH_CACHE_TTL_SECONDS:
            return deepcopy(cached[1])
        if cached:
            _host_graph_cache.pop(cache_key, None)

    try:
        graph_data = database.get_host_graphs(
            hostname,
            start_time,
            end_time,
            bucket_count=bucket_counts[range],
            top_n=top_n,
            port_scan_threshold=HOST_PORT_SCAN_THRESHOLD,
            timeout_seconds=10,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except OperationalError as exc:
        if _is_statement_timeout(exc):
            raise HTTPException(
                status_code=504,
                detail="Host graph query timed out; choose a shorter range or reduce top N.",
            ) from exc
        raise
    if not graph_data.get("hostKnown"):
        raise HTTPException(status_code=404, detail="Host not found.")

    result = {
        "hostname": hostname,
        "range": range,
        "startTime": start_time.isoformat(),
        "endTime": end_time.isoformat(),
        "mode": "live",
        **graph_data,
    }
    with _host_graph_cache_lock:
        if len(_host_graph_cache) >= _HOST_GRAPH_CACHE_MAX_ENTRIES:
            oldest_key = min(_host_graph_cache, key=lambda key: _host_graph_cache[key][0])
            _host_graph_cache.pop(oldest_key, None)
        _host_graph_cache[cache_key] = (monotonic(), deepcopy(result))
    return result


def _host_graph_cache_key(actor: dict[str, Any], hostname: str, range: str, top_n: int) -> tuple[Any, ...]:
    roles = actor.get("roles") or ()
    if isinstance(roles, str):
        roles = (roles,)
    return (
        str(actor.get("sub") or ""),
        tuple(sorted({str(role) for role in roles})),
        hostname,
        range,
        top_n,
    )


def _normalized_host(value: str) -> str:
    return str(value or "").strip().casefold().rstrip(".")


def _host_names_match(left: str, right: str) -> bool:
    first = _normalized_host(left)
    second = _normalized_host(right)
    if first == second:
        return True
    if "." in first and second == first.split(".", 1)[0]:
        return True
    if "." in second and first == second.split(".", 1)[0]:
        return True
    return False


def _host_record_for_name(hosts: list[dict[str, Any]], hostname: str) -> dict[str, Any] | None:
    normalized = _normalized_host(hostname)
    exact = [
        host for host in hosts
        if any(_normalized_host(alias) == normalized for alias in host["aliases"])
    ]
    if exact:
        return exact[0]
    matches = [
        host for host in hosts
        if any(_host_names_match(alias, hostname) for alias in host["aliases"])
    ]
    return matches[0] if len(matches) == 1 else None


def _host_sort_timestamp(value: Any) -> float:
    if isinstance(value, datetime):
        timestamp = value
    elif isinstance(value, str):
        try:
            timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return 0
    else:
        return 0
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    return timestamp.timestamp()


def _host_inventory_rows(agent_records: list[dict[str, Any]], devices: list[dict[str, Any]]) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for agent in agent_records:
        hostname = str(agent.get("hostname") or "").strip()
        if hostname:
            entries.append({
                "hostname": hostname,
                "ip": None,
                "agent": agent,
                "device": None,
            })
    for device in devices:
        if not isinstance(device, dict):
            continue
        hostname = str(device.get("hostname") or "").strip()
        ip = str(device.get("ip") or "").strip()
        if hostname or ip:
            entries.append({
                "hostname": hostname or ip,
                "ip": ip or None,
                "agent": None,
                "device": device,
            })

    fqdn_by_short: dict[str, set[str]] = defaultdict(set)
    for entry in entries:
        normalized = _normalized_host(entry["hostname"])
        if "." in normalized:
            fqdn_by_short[normalized.split(".", 1)[0]].add(normalized)

    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for entry in entries:
        normalized = _normalized_host(entry["hostname"])
        fqdn_matches = fqdn_by_short.get(normalized, set()) if "." not in normalized else set()
        group_key = next(iter(fqdn_matches)) if len(fqdn_matches) == 1 else normalized
        groups[group_key].append(entry)

    result = []
    for group in groups.values():
        names = list(dict.fromkeys(entry["hostname"] for entry in group if entry["hostname"]))
        display_name = next((name for name in names if "." in name), names[0])
        short_names = {
            _normalized_host(name).split(".", 1)[0]
            for name in names
            if "." in _normalized_host(name)
        }
        ambiguous_short_name = any(
            len(fqdn_by_short.get(short_name, set())) > 1
            for short_name in short_names
        )
        ips = sorted({
            entry["ip"]
            for entry in group
            if entry["ip"]
        })
        agents = [entry["agent"] for entry in group if entry["agent"]]
        devices_in_group = [entry["device"] for entry in group if entry["device"]]
        last_seen_agent = max(
            agents,
            key=lambda item: _host_sort_timestamp(item.get("last_seen")),
            default=None,
        )
        last_seen = last_seen_agent.get("last_seen") if last_seen_agent else None
        if isinstance(last_seen, datetime) and last_seen.tzinfo is None:
            last_seen = last_seen.replace(tzinfo=timezone.utc)
        agent_statuses = {str(item.get("status") or "").lower() for item in agents}
        status = (
            "active" if "active" in agent_statuses
            else "disconnected" if agents
            else "not-installed"
        )
        result.append({
            "hostname": display_name,
            "hostType": "host" if any("." not in name or not _is_ip_address(name) for name in names) else "ip",
            "aliases": names,
            "ipAddresses": ips,
            "agentIds": sorted({str(item.get("agent_id")) for item in agents if item.get("agent_id")}),
            "agentStatus": status,
            "lastSeen": last_seen,
            "inventoryDevices": devices_in_group,
            "eventCount24h": 0,
            "sparkline": [0] * 12,
            "highestAlertSeverity": None,
            "hasAlerts": False,
            "ambiguousShortName": ambiguous_short_name,
        })
    return result


def _is_ip_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


@router.get("/hosts")
def list_hosts(
    request: Request,
    q: str | None = Query(default=None, max_length=128),
    agent_status: Literal["active", "disconnected", "not-installed"] | None = Query(default=None),
    has_alerts: bool | None = Query(default=None),
    sort: Literal["hostname", "last_seen", "alert_severity"] = Query(default="hostname"),
    order: Literal["asc", "desc"] = Query(default="asc"),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=100_000),
    actor: dict = Depends(require_analyst),
):
    _check_entity_rate_limit(request, actor, raw=False)
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(hours=24)
    try:
        latest_inventory = database.get_ingested_events(
            limit=1,
            source_type="network_inventory",
        )
        devices = []
        if latest_inventory:
            fields = (latest_inventory[0].get("normalized_event") or {}).get("fields") or {}
            devices = fields.get("neighbors") or []
        hosts = _host_inventory_rows(database.get_agents(), devices)
        alert_stats = database.get_host_list_alert_stats(
            start_time,
            end_time,
            timeout_seconds=10,
        )
        for alert_hostname, max_level, alert_count in alert_stats:
            target = _host_record_for_name(hosts, alert_hostname)
            if target:
                target["highestAlertSeverity"] = (
                    "critical" if max_level >= 13
                    else "high" if max_level >= 10
                    else "medium" if max_level >= 6
                    else "low"
                )
                target["hasAlerts"] = alert_count > 0

        query = (q or "").strip().casefold()
        filtered = [
            host for host in hosts
            if (
                not query
                or query in " ".join([
                    host["hostname"],
                    *host["aliases"],
                    *host["ipAddresses"],
                ]).casefold()
            )
            and (agent_status is None or host["agentStatus"] == agent_status)
            and (has_alerts is None or host["hasAlerts"] is has_alerts)
        ]
        reverse = order == "desc"
        if sort == "last_seen":
            filtered.sort(key=lambda host: _host_sort_timestamp(host["lastSeen"]), reverse=reverse)
        elif sort == "alert_severity":
            severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, None: 0}
            filtered.sort(
                key=lambda host: (severity_order[host["highestAlertSeverity"]], host["hostname"].casefold()),
                reverse=reverse,
            )
        else:
            filtered.sort(key=lambda host: host["hostname"].casefold(), reverse=reverse)

        total = len(filtered)
        page = filtered[offset:offset + limit]
        event_stats = database.get_host_list_event_stats(
            [alias for host in page for alias in host["aliases"]],
            start_time,
            end_time,
            bucket_count=12,
            timeout_seconds=10,
        )
        for hostname, bucket, count in event_stats:
            target = _host_record_for_name(page, hostname)
            if target and 0 <= bucket < 12:
                target["sparkline"][bucket] += count
                target["eventCount24h"] += count
    except OperationalError as exc:
        if _is_statement_timeout(exc):
            raise HTTPException(
                status_code=504,
                detail="Host inventory query timed out; narrow the search or filters.",
            ) from exc
        raise
    return {
        "mode": "live",
        "items": page,
        "total": total,
        "limit": limit,
        "offset": offset,
        "availableFilters": {
            "agentStatus": ["active", "disconnected", "not-installed"],
        },
        "window": {
            "start": start_time.isoformat(),
            "end": end_time.isoformat(),
        },
    }


@router.get("/hosts/{hostname}/events")
def get_host_events(
    request: Request,
    hostname: str,
    limit: int = Query(default=50, ge=1, le=50),
    offset: int = Query(default=0, ge=0, le=10_000),
    source_type: str | None = Query(default=None, max_length=32),
    actor: dict = Depends(require_analyst),
):
    _check_entity_rate_limit(request, actor, raw=False)
    end_time = datetime.now(timezone.utc)
    try:
        result = database.search_entity_events(
            "host",
            hostname,
            start_time=end_time - timedelta(days=90),
            end_time=end_time,
            source_types=[source_type] if source_type else None,
            limit=limit,
            offset=offset,
            timeout_seconds=10,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except OperationalError as exc:
        if _is_statement_timeout(exc):
            raise HTTPException(status_code=504, detail="Entity event query timed out.") from exc
        raise
    items = result["items"]
    return {
        "hostname": hostname,
        "total": result["total"],
        **result["pagination"],
        "results": items,
        "events": items,
    }


def _check_entity_rate_limit(
    request: Request,
    actor: dict,
    *,
    raw: bool,
) -> None:
    now = monotonic()
    principal = str(actor.get("sub") or (request.client.host if request.client else "unknown"))
    key = f"{principal}:{'raw' if raw else 'events'}"
    cap = _ENTITY_RAW_READS_PER_WINDOW if raw else _ENTITY_READS_PER_WINDOW
    with _entity_rate_lock:
        requests = _entity_request_times[key]
        while requests and now - requests[0] >= _ENTITY_RATE_WINDOW_SECONDS:
            requests.popleft()
        if len(requests) >= cap:
            raise HTTPException(
                status_code=429,
                detail="Entity event request rate limit exceeded; retry shortly.",
            )
        requests.append(now)
        if len(_entity_request_times) > 10_000:
            expired_keys = [
                candidate for candidate, timestamps in _entity_request_times.items()
                if not timestamps or now - timestamps[-1] >= _ENTITY_RATE_WINDOW_SECONDS
            ]
            for candidate in expired_keys:
                _entity_request_times.pop(candidate, None)


def _is_statement_timeout(exc: OperationalError) -> bool:
    message = str(getattr(exc, "orig", exc)).lower()
    return "statement timeout" in message or "query canceled" in message or "57014" in message


def _resolve_entity_time_bounds(
    start: datetime | None,
    end: datetime | None,
) -> tuple[datetime, datetime]:
    resolved_end = end or datetime.now(timezone.utc)
    if resolved_end.tzinfo is None:
        resolved_end = resolved_end.replace(tzinfo=timezone.utc)
    resolved_start = start or resolved_end - timedelta(hours=24)
    if resolved_start.tzinfo is None:
        resolved_start = resolved_start.replace(tzinfo=timezone.utc)
    if resolved_start >= resolved_end:
        raise HTTPException(status_code=422, detail="start must be earlier than end")
    if resolved_end - resolved_start > timedelta(days=90):
        raise HTTPException(status_code=422, detail="time window cannot exceed 90 days")
    return resolved_start, resolved_end


def _validate_entity_value(entity_type: str, value: str) -> str:
    if entity_type not in {"host", "ip", "user"}:
        raise HTTPException(status_code=422, detail="entity_type must be host, ip, or user")
    normalized = value.strip()
    if not normalized or len(normalized) > 256:
        raise HTTPException(status_code=422, detail="entity value must contain 1 to 256 characters")
    if entity_type == "ip":
        try:
            return str(ipaddress.ip_address(normalized))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="value must be a valid IPv4 or IPv6 address") from exc
    return normalized


@router.get("/entities/{entity_type}/{value}/events")
def get_entity_events(
    request: Request,
    entity_type: str = Path(min_length=1, max_length=16),
    value: str = Path(min_length=1, max_length=256),
    limit: int = Query(default=50, ge=1, le=50),
    offset: int = Query(default=0, ge=0, le=10_000),
    source_type: list[str] | None = Query(default=None, max_length=20),
    user_account: str | None = Query(default=None, max_length=256),
    start: datetime | None = Query(default=None),
    end: datetime | None = Query(default=None),
    sort: Literal["asc", "desc"] = Query(default="desc"),
    actor: dict = Depends(require_analyst),
):
    _check_entity_rate_limit(request, actor, raw=False)
    entity_value = _validate_entity_value(entity_type, value)
    start_time, end_time = _resolve_entity_time_bounds(start, end)
    try:
        result = database.search_entity_events(
            entity_type,
            entity_value,
            start_time=start_time,
            end_time=end_time,
            source_types=source_type,
            user_account=user_account,
            limit=limit,
            offset=offset,
            sort=sort,
            timeout_seconds=10,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except OperationalError as exc:
        if _is_statement_timeout(exc):
            raise HTTPException(
                status_code=504,
                detail="Entity event query timed out; narrow the time range or add a source filter.",
            ) from exc
        raise
    return {"mode": "live", **result}


@router.get("/entities/{entity_type}/{value}/events/{event_id}/raw")
def get_entity_event_raw(
    request: Request,
    entity_type: str = Path(min_length=1, max_length=16),
    value: str = Path(min_length=1, max_length=256),
    event_id: int = Path(ge=1),
    actor: dict = Depends(require_analyst),
):
    _check_entity_rate_limit(request, actor, raw=True)
    entity_value = _validate_entity_value(entity_type, value)
    try:
        result = database.get_entity_event_raw(entity_type, entity_value, event_id)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if result is None:
        raise HTTPException(status_code=404, detail="event not found for this entity")
    database.record_audit_event(
        "entity_event",
        f"{entity_type}:{entity_value}",
        "entity_raw_evidence_viewed",
        actor,
        {
            "event_id": event_id,
            "redacted": result["redacted"],
            "redacted_count": result["redacted_count"],
        },
    )
    return {"mode": "live", **result}


@router.post("/searches/saved", status_code=201)
def save_search(body: SavedSearchWrite, actor: dict = Depends(require_analyst)):
    try:
        saved = database.save_saved_search(
            str(actor["sub"]),
            body.name,
            body.query,
            body.schedule.model_dump() if body.schedule else None,
            actor,
            description=body.description,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {key: value for key, value in saved.items() if key != "owner_sub"} | {"mode": "live"}


@router.get("/searches/saved")
def list_saved_searches(actor: dict = Depends(require_analyst)):
    items = database.list_saved_searches(str(actor["sub"]))
    scheduled = [
        item for item in items
        if (item.get("schedule") or {}).get("enabled")
        or (item.get("schedule") or {}).get("pause_reason")
    ]
    directory = get_keycloak_assignment_directory() if scheduled else {}
    directory_users = {
        str(user.get("sub")): user
        for user in (directory or {}).get("users", [])
        if user.get("sub")
    }
    for item in items:
        schedule = item.get("schedule") or {}
        pause_reason = schedule.get("pause_reason")
        if schedule.get("enabled"):
            if directory is None:
                pause_reason = "user_directory_not_configured"
            elif directory_users.get(str(item.get("owner_sub")), {}).get("enabled") is not True:
                pause_reason = "owner_disabled"
            else:
                pause_reason = None
        if pause_reason:
            schedule["pause_reason"] = pause_reason
        else:
            schedule.pop("pause_reason", None)
        item["schedule"] = schedule
    return {
        "items": [
            {key: value for key, value in item.items() if key != "owner_sub"}
            for item in items
        ],
        "mode": "live",
    }


@router.patch("/searches/saved/{search_id}")
def update_saved_search(
    search_id: str,
    body: SavedSearchUpdate,
    actor: dict = Depends(require_analyst),
):
    updates = body.model_dump(exclude_unset=True)
    if "schedule" in updates:
        updates["schedule"] = body.schedule.model_dump()
    try:
        saved = database.update_saved_search(
            str(actor["sub"]),
            search_id,
            updates,
            actor,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if saved is None:
        raise HTTPException(status_code=404, detail="saved search not found")
    return {key: value for key, value in saved.items() if key != "owner_sub"} | {"mode": "live"}


@router.delete("/searches/saved/{search_id}", status_code=204)
def delete_saved_search(search_id: str, actor: dict = Depends(require_analyst)):
    if not database.delete_saved_search(str(actor["sub"]), search_id, actor):
        raise HTTPException(status_code=404, detail="saved search not found")
    return Response(status_code=204)


@router.post("/searches/saved/{search_id}/run")
def run_saved_search(search_id: str, actor: dict = Depends(require_analyst)):
    saved = next(
        (
            item
            for item in database.list_saved_searches(str(actor["sub"]))
            if item["id"] == search_id
        ),
        None,
    )
    if saved is None:
        raise HTTPException(status_code=404, detail="saved search not found")

    payload = saved["query"] if isinstance(saved["query"], dict) else {"query": saved["query"]}
    try:
        search = SearchRequest.model_validate(payload)
        results = execute_search(search, timeout_seconds=10)
    except (ValueError, ValidationError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except OperationalError as exc:
        message = str(getattr(exc, "orig", exc)).lower()
        if "statement timeout" in message or "query canceled" in message or "57014" in message:
            raise HTTPException(
                status_code=504,
                detail="Saved search timed out; narrow the time range or add filters.",
            ) from exc
        raise
    database.record_audit_event(
        "saved_search",
        search_id,
        "saved_search_run",
        actor,
        {"result_count": results["total"]},
    )
    return {"id": search_id, "query": saved["query"], "mode": "live", **results}


@router.get("/searches/notifications")
def get_search_notifications(
    limit: int = Query(default=50, ge=1, le=100),
    actor: dict = Depends(require_analyst),
):
    items = database.list_saved_search_notifications(str(actor["sub"]), limit)
    return {"items": items, "mode": "live"}


@router.post("/searches/notifications/read-all")
def mark_all_search_notifications_read(actor: dict = Depends(require_analyst)):
    updated = database.mark_all_saved_search_notifications_read(str(actor["sub"]))
    return {"updated": updated, "read": True, "mode": "live"}


@router.post("/searches/notifications/{notification_id}/read")
def mark_search_notification_read(
    notification_id: str,
    actor: dict = Depends(require_analyst),
):
    if not database.mark_saved_search_notification_read(
        str(actor["sub"]),
        notification_id,
    ):
        raise HTTPException(status_code=404, detail="notification not found")
    return {"id": notification_id, "read": True, "mode": "live"}


@router.get("/admin/users")
def list_admin_users(_actor: dict = Depends(require_admin)):
    directory = get_keycloak_assignment_directory()
    if directory is None:
        return JSONResponse(
            status_code=503,
            content={
                "code": "directory_not_configured",
                "detail": "User directory is not configured; set the Keycloak directory service-account credentials.",
            },
        )
    return {
        "users": [
            {
                "id": user["sub"],
                "sub": user["sub"],
                "username": user["username"],
                "display_name": user["display_name"],
                "enabled": user["enabled"],
                "roles": user["roles"],
            }
            for user in directory["users"]
        ],
        "roles": directory["roles"],
        "mode": "live",
    }


@router.patch("/admin/users/{user_id}")
def update_admin_user(
    user_id: str,
    body: UserRoleUpdate,
    actor: dict = Depends(require_admin),
):
    if not user_id or len(user_id) > 64:
        raise HTTPException(status_code=422, detail="Invalid Keycloak user ID.")
    if user_id == str(actor["sub"]):
        raise HTTPException(
            status_code=409,
            detail="Administrators cannot change their own managed roles.",
        )
    with database.identity_role_write_lock():
        updated = update_keycloak_user_roles(user_id, body.roles)
        database.record_audit_event(
            "identity_user",
            user_id,
            "realm_roles_updated",
            actor,
            {
                "previousRoles": updated["previousRoles"],
                "roles": updated["roles"],
                "username": updated["username"],
            },
        )
    return {**updated, "mode": "live"}
