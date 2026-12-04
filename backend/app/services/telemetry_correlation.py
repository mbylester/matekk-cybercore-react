"""Correlate web requests with endpoint Sysmon network/process events."""

from datetime import datetime, timezone
import ipaddress
from typing import Any

WINDOW_SECONDS = 30
PROCESS_LOOKBACK_SECONDS = 24 * 60 * 60
CORRELATION_COVERAGE_EVENT_LIMIT = 2_000
CORRELATION_COVERAGE_EVENT_MAX_LIMIT = 100_000
CORRELATION_COVERAGE_ALERT_LIMIT = 500


def _event_fields(record: dict[str, Any]) -> dict[str, Any]:
    normalized = record.get("normalized_event") or {}
    fields = normalized.get("fields")
    return fields if isinstance(fields, dict) else {}


def _field(fields: dict[str, Any], *names: str) -> Any:
    wanted = {name.casefold().replace("_", "").replace("-", "") for name in names}
    for key, value in fields.items():
        if str(key).casefold().replace("_", "").replace("-", "") in wanted:
            if value not in (None, ""):
                return value
    return None


def _event_id(record: dict[str, Any]) -> str:
    normalized = record.get("normalized_event") or {}
    value = normalized.get("event_id") or _field(_event_fields(record), "EventID")
    return str(value or "").strip()


def _timestamp(value: Any) -> float | None:
    if isinstance(value, datetime):
        parsed = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            try:
                parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError:
                return None
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.timestamp()
    return None


def _ip(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    try:
        address = ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError:
        return ""
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None:
        address = mapped
    return str(address).casefold()


def _guid(value: Any) -> str:
    return str(value or "").strip().strip("{}").casefold()


def _web_context(alert: dict[str, Any]) -> dict[str, Any] | None:
    matched_events = alert.get("matched_events")
    if not isinstance(matched_events, list):
        matched_events = []
    web_event = next(
        (
            event for event in matched_events
            if isinstance(event, dict)
            and str(event.get("source_type") or event.get("source") or "").casefold()
            in {"web_server", "web-server", "apache", "nginx", "http_access"}
        ),
        None,
    )
    if web_event is None:
        return None

    fields = alert.get("matched_fields") or {}
    source_ip = _ip(
        alert.get("source_ip")
        or web_event.get("source_ip")
        or _field(fields, "src_ip", "source_ip", "remote_addr")
    )
    event_time = _timestamp(
        web_event.get("event_time") or alert.get("ts")
    )
    return {
        "agent_id": alert.get("agent_id"),
        "hostname": alert.get("hostname") or web_event.get("hostname"),
        "source_ip": source_ip,
        "timestamp": event_time,
        "alert_id": alert.get("id"),
    }


def correlation_query(alert: dict[str, Any]) -> dict[str, Any] | None:
    """Return bounded query coordinates for a web alert, or None if inapplicable."""
    context = _web_context(alert)
    if context is None:
        return None
    if not context["agent_id"] or not context["hostname"] or not context["source_ip"]:
        return None
    if context["timestamp"] is None:
        return None
    event_time = datetime.fromtimestamp(context["timestamp"], tz=timezone.utc)
    return {
        **context,
        "start_time": datetime.fromtimestamp(
            context["timestamp"] - WINDOW_SECONDS, tz=timezone.utc
        ),
        "end_time": datetime.fromtimestamp(
            context["timestamp"] + WINDOW_SECONDS, tz=timezone.utc
        ),
        "process_start_time": datetime.fromtimestamp(
            context["timestamp"] - PROCESS_LOOKBACK_SECONDS, tz=timezone.utc
        ),
        "event_time_utc": event_time.isoformat(),
    }


def matching_process_guids(
    alert: dict[str, Any],
    network_records: list[dict[str, Any]],
) -> list[str]:
    """Find Sysmon ProcessGuids matching the web client IP within the time window."""
    context = _web_context(alert)
    if context is None or not context["source_ip"] or context["timestamp"] is None:
        return []

    guids = set()
    for record in network_records:
        normalized = record.get("normalized_event") or {}
        fields = _event_fields(record)
        if _event_id(record) != "3":
            continue
        if _ip(_field(fields, "SourceIp", "src_ip")) != context["source_ip"]:
            continue
        timestamp = _timestamp(record.get("event_time") or normalized.get("event_time"))
        if timestamp is None or abs(timestamp - context["timestamp"]) > WINDOW_SECONDS:
            continue
        process_guid = _guid(_field(fields, "ProcessGuid"))
        if process_guid:
            guids.add(process_guid)
    return sorted(guids)


def _process_context(record: dict[str, Any]) -> dict[str, Any]:
    normalized = record.get("normalized_event") or {}
    fields = _event_fields(record)
    return {
        "event_id": record.get("id"),
        "event_time": record.get("event_time") or normalized.get("event_time"),
        "process_guid": _field(fields, "ProcessGuid"),
        "process_id": _field(fields, "ProcessId"),
        "image": _field(fields, "Image") or normalized.get("process_name"),
        "command_line": _field(fields, "CommandLine") or normalized.get("command_line"),
        "parent_image": _field(fields, "ParentImage") or normalized.get("parent_process_name"),
        "parent_process_guid": _field(fields, "ParentProcessGuid"),
    }


def correlate_web_alert(
    alert: dict[str, Any],
    network_records: list[dict[str, Any]],
    process_records: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Return evidence-backed matches without treating temporal overlap as causation."""
    context = _web_context(alert)
    if context is None:
        return {
            "status": "not_applicable",
            "window_seconds": WINDOW_SECONDS,
            "matches": [],
            "message": "This detection is not linked to a retained web-server event.",
        }
    if not context["source_ip"] or context["timestamp"] is None:
        return {
            "status": "insufficient_data",
            "window_seconds": WINDOW_SECONDS,
            "matches": [],
            "message": "The web event is missing a source IP or usable timestamp.",
        }
    if not context["agent_id"] or not context["hostname"]:
        return {
            "status": "insufficient_data",
            "window_seconds": WINDOW_SECONDS,
            "matches": [],
            "message": "The web event is missing its endpoint agent or hostname; endpoint telemetry cannot be safely joined.",
        }

    process_by_guid = {
        _guid(_field(_event_fields(record), "ProcessGuid")): record
        for record in (process_records or [])
        if _event_id(record) == "1"
        and _guid(_field(_event_fields(record), "ProcessGuid"))
    }
    matches = []
    for record in network_records:
        normalized = record.get("normalized_event") or {}
        fields = _event_fields(record)
        if _event_id(record) != "3":
            continue
        source_ip = _ip(_field(fields, "SourceIp", "src_ip"))
        if source_ip != context["source_ip"]:
            continue
        timestamp = _timestamp(record.get("event_time") or normalized.get("event_time"))
        if timestamp is None:
            continue
        delta = abs(timestamp - context["timestamp"])
        if delta > WINDOW_SECONDS:
            continue
        guid = _guid(_field(fields, "ProcessGuid"))
        process_record = process_by_guid.get(guid) if guid else None
        matches.append({
            "strength": "network_and_process" if process_record else "network_only",
            "delta_seconds": round(delta, 3),
            "network_event": {
                "event_id": record.get("id"),
                "event_time": record.get("event_time") or normalized.get("event_time"),
                "source_ip": source_ip,
                "destination_ip": _field(fields, "DestinationIp", "dst_ip"),
                "destination_port": _field(fields, "DestinationPort", "dst_port"),
                "process_guid": _field(fields, "ProcessGuid"),
                "process_id": _field(fields, "ProcessId"),
                "image": _field(fields, "Image") or normalized.get("process_name"),
            },
            "process_event": _process_context(process_record) if process_record else None,
        })

    matches.sort(key=lambda item: item["delta_seconds"])
    matches = matches[:20]
    return {
        "status": "matched" if matches else "no_match",
        "window_seconds": WINDOW_SECONDS,
        "source_ip": context["source_ip"],
        "matches": matches,
        "message": (
            "Sysmon Event ID 3 matched the web client IP and time window. "
            "A ProcessGuid join to Event ID 1 adds process-creation context. "
            "These are endpoint/network correlations, not proof that the process caused the request."
            if matches
            else (
                "No retained Sysmon Event ID 3 matched this client IP within "
                f"{WINDOW_SECONDS} seconds. Missing telemetry, NAT, routing, or clock differences "
                "can prevent a match."
            )
        ),
    }


def build_correlation_coverage(
    agents: list[dict[str, Any]],
    events: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
    *,
    generated_at: str,
    event_limit: int = CORRELATION_COVERAGE_EVENT_LIMIT,
    alert_limit: int = CORRELATION_COVERAGE_ALERT_LIMIT,
) -> dict[str, Any]:
    """Summarize bounded Sysmon availability and strict web-alert correlations."""
    endpoints: dict[tuple[str, str], dict[str, Any]] = {}
    endpoint_network_events: dict[tuple[str, str], list[dict[str, Any]]] = {}
    endpoint_process_events: dict[tuple[str, str], list[dict[str, Any]]] = {}

    def endpoint_key(record: dict[str, Any]) -> tuple[str, str] | None:
        agent_id = str(record.get("agent_id") or "").strip()
        hostname = str(record.get("hostname") or "").strip()
        return (agent_id, hostname) if agent_id and hostname else None

    def ensure_endpoint(key: tuple[str, str], status: str | None = None):
        if key not in endpoints:
            endpoints[key] = {
                "agent_id": key[0],
                "hostname": key[1],
                "status": status or "unknown",
                "sysmon_network_events": 0,
                "sysmon_process_events": 0,
                "web_alerts": 0,
                "eligible_web_alerts": 0,
                "correlated_web_alerts": 0,
                "process_correlated_web_alerts": 0,
                "correlation_rate_percent": None,
            }
        elif status:
            endpoints[key]["status"] = status
        endpoint_network_events.setdefault(key, [])
        endpoint_process_events.setdefault(key, [])
        return endpoints[key]

    for agent in agents:
        key = endpoint_key(agent)
        if key:
            ensure_endpoint(key, str(agent.get("status") or "unknown"))

    for event in events:
        key = endpoint_key(event)
        if not key:
            continue
        endpoint = ensure_endpoint(key)
        source_type = str(event.get("source_type") or "").casefold()
        event_id = _event_id(event)
        if source_type == "log" and event_id == "3":
            endpoint["sysmon_network_events"] += 1
            endpoint_network_events[key].append(event)
        elif source_type == "process" and event_id == "1":
            endpoint["sysmon_process_events"] += 1
            endpoint_process_events[key].append(event)

    web_alerts_scanned = 0
    unassigned_web_alerts = 0
    for alert in alerts:
        context = _web_context(alert)
        if context is None:
            continue
        web_alerts_scanned += 1
        key = None
        if context["agent_id"] and context["hostname"]:
            key = (str(context["agent_id"]), str(context["hostname"]))
        if key is None:
            unassigned_web_alerts += 1
            continue
        endpoint = ensure_endpoint(key)
        endpoint["web_alerts"] += 1
        query = correlation_query(alert)
        if query is None:
            continue
        endpoint["eligible_web_alerts"] += 1

        network_records = []
        for record in endpoint_network_events.get(key, []):
            timestamp = _timestamp(
                record.get("event_time")
                or (record.get("normalized_event") or {}).get("event_time")
            )
            if timestamp is not None and query["start_time"].timestamp() <= timestamp <= query["end_time"].timestamp():
                network_records.append(record)

        process_guids = set(matching_process_guids(alert, network_records))
        process_records = []
        if process_guids:
            for record in endpoint_process_events.get(key, []):
                if _guid(_field(_event_fields(record), "ProcessGuid")) not in process_guids:
                    continue
                timestamp = _timestamp(
                    record.get("event_time")
                    or (record.get("normalized_event") or {}).get("event_time")
                )
                if timestamp is not None and query["process_start_time"].timestamp() <= timestamp <= query["end_time"].timestamp():
                    process_records.append(record)

        result = correlate_web_alert(alert, network_records, process_records)
        if result["status"] != "matched":
            continue
        endpoint["correlated_web_alerts"] += 1
        if any(match["strength"] == "network_and_process" for match in result["matches"]):
            endpoint["process_correlated_web_alerts"] += 1

    for endpoint in endpoints.values():
        eligible = endpoint["eligible_web_alerts"]
        if eligible:
            endpoint["correlation_rate_percent"] = round(
                100 * endpoint["correlated_web_alerts"] / eligible,
                1,
            )

    ordered_endpoints = sorted(
        endpoints.values(),
        key=lambda endpoint: (endpoint["hostname"].casefold(), endpoint["agent_id"]),
    )
    event_sampled = len(events) >= event_limit
    alert_sampled = len(alerts) >= alert_limit
    return {
        "generated_at": generated_at,
        "window_hours": 24,
        "sample": {
            "telemetry_records": len(events),
            "telemetry_limit": event_limit,
            "alerts_scanned": len(alerts),
            "alert_limit": alert_limit,
            "web_alerts_scanned": web_alerts_scanned,
            "unassigned_web_alerts": unassigned_web_alerts,
            "truncated": event_sampled or alert_sampled,
        },
        "endpoints": ordered_endpoints,
    }
