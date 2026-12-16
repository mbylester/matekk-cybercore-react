"""Build an operational dashboard from production-only detection activity."""
from datetime import datetime, timedelta, timezone
import os
import logging
import threading
import time
from typing import Any

from ..repositories import operations_repository, rule_repository
from ..rules.rule import CORRELATION, RULES
from ..rules.rule_lifecycle import rule_status
from .correlation_engine import correlation_engine
from .detection_engine import THREAT_INTEL_RULE, get_runtime_metrics
from .mitre_coverage import get_mitre_coverage

logger = logging.getLogger(__name__)

_DEFAULT_EXPECTED_SOURCES = (
    "windows-events",
    "windows-security",
    "windows-sysmon",
    "windows-powershell",
    "windows-system",
    "linux-auth",
    "linux-auditd",
)
_SOURCE_DEFINITIONS = {
    "windows-events": {
        "label": "Windows Setup/PowerShell/Application",
        "channels": {"setup", "windows powershell", "application"},
        "required_fields": ("hostname", "event_time", "event_id", "channel"),
    },
    "windows-security": {
        "label": "Windows Security",
        "channels": {"security"},
        "required_fields": ("hostname", "event_time", "event_id", "channel"),
    },
    "windows-sysmon": {
        "label": "Windows Sysmon",
        "channels": {"microsoft-windows-sysmon/operational", "sysmon"},
        "required_fields": ("hostname", "event_time", "event_id", "channel"),
    },
    "windows-powershell": {
        "label": "Windows PowerShell Operational",
        "channels": {"microsoft-windows-powershell/operational"},
        "required_fields": ("hostname", "event_time", "event_id", "channel"),
    },
    "windows-system": {
        "label": "Windows System",
        "channels": {"system"},
        "required_fields": ("hostname", "event_time", "event_id", "channel"),
    },
    "linux-auth": {
        "label": "Linux auth/syslog",
        "channels": {"linux-auth", "auth", "authpriv"},
        "source_types": {"syslog"},
        "required_fields": ("hostname", "event_time", "log"),
    },
    "linux-auditd": {
        "label": "Linux auditd",
        "channels": {"linux-auditd", "auditd"},
        "source_types": {"auditd"},
        "required_fields": ("hostname", "event_time", "log"),
    },
    "ndr-suricata": {
        "label": "Suricata NDR",
        "source_types": {"suricata", "suricata_alert", "suricata_flow"},
        "required_fields": ("hostname", "event_time", "log"),
    },
    "ndr-zeek": {
        "label": "Zeek NDR",
        "source_types": {"zeek"},
        "required_fields": ("hostname", "event_time", "log"),
    },
    "aws-cloudtrail": {
        "label": "AWS CloudTrail",
        "source_types": {"aws_cloudtrail"},
        "required_fields": ("hostname", "event_time", "log"),
    },
    "m365-audit": {
        "label": "Microsoft 365 audit",
        "source_types": {"m365_audit"},
        "required_fields": ("hostname", "event_time", "log"),
    },
    "yara": {
        "label": "YARA file scanner",
        "source_types": {"yara"},
        "required_fields": ("hostname", "event_time", "log"),
    },
    "windows-silketw": {
        "label": "Windows SilkETW/ETW-TI",
        "channels": {"windows-silketw"},
        "required_fields": ("hostname", "event_time", "log"),
    },
    "windows-defender": {
        "label": "Windows Defender Operational",
        "channels": {"microsoft-windows-windows defender/operational"},
        "required_fields": ("hostname", "event_time", "log"),
    },
}
_SOURCE_HEALTH_SAMPLE_CACHE_TTL_SECONDS = 30
_SOURCE_HEALTH_SAMPLE_LOCK = threading.Lock()
_source_health_sample_cache: tuple[
    tuple[tuple[str, ...], int, int],
    float,
    list[dict[str, Any]],
    int,
    set[str],
] | None = None
_OPERATIONS_DASHBOARD_CACHE_TTL_SECONDS = 30
_OPERATIONS_DASHBOARD_CACHE_LOCK = threading.Lock()
_operations_dashboard_cache: dict[int, tuple[float, dict[str, Any]]] = {}
_operations_dashboard_refreshing: set[int] = set()


def _expected_sources() -> list[str]:
    configured = os.getenv("DETECTION_EXPECTED_SOURCES")
    values = (
        [item.strip() for item in configured.split(",") if item.strip()]
        if configured is not None
        else list(_DEFAULT_EXPECTED_SOURCES)
    )
    unknown = sorted(set(values) - set(_SOURCE_DEFINITIONS))
    if unknown:
        raise ValueError(
            "DETECTION_EXPECTED_SOURCES contains unsupported source IDs: "
            + ", ".join(unknown)
        )
    return list(dict.fromkeys(values))


def _expected_source_filters() -> tuple[list[str], list[str]]:
    """Return the channel/source_type filters for the expected sources."""
    channels: set[str] = set()
    source_types: set[str] = set()
    for source_id in _expected_sources():
        definition = _SOURCE_DEFINITIONS[source_id]
        channels.update(definition.get("channels", set()))
        source_types.update(definition.get("source_types", set()))
    return sorted(channels), sorted(source_types)


def _source_health_sample(
    since: datetime,
    *,
    limit: int = 2_500,
) -> tuple[list[dict[str, Any]], int, set[str]]:
    """Sample recent non-synthetic events independently per expected source.

    Sampling each source on its own keeps one high-volume feed from filling the
    newest-N window and hiding every other source. Returns the deduplicated
    union of the per-source samples, the union total of matching events in the
    window, and the source IDs whose total exceeded their sample.
    """
    global _source_health_sample_cache
    source_ids = _expected_sources()
    if not source_ids:
        return [], 0, set()
    normalized_since = (
        since.replace(tzinfo=timezone.utc) if since.tzinfo is None else since
    )
    window_minutes = round(
        (datetime.now(timezone.utc) - normalized_since).total_seconds() / 60
    )
    cache_key = (tuple(source_ids), limit, window_minutes)
    cached = _source_health_sample_cache
    now = time.monotonic()
    if (
        cached is not None
        and cached[0] == cache_key
        and now - cached[1] < _SOURCE_HEALTH_SAMPLE_CACHE_TTL_SECONDS
    ):
        return list(cached[2]), cached[3], set(cached[4])

    with _SOURCE_HEALTH_SAMPLE_LOCK:
        cached = _source_health_sample_cache
        now = time.monotonic()
        if (
            cached is not None
            and cached[0] == cache_key
            and now - cached[1] < _SOURCE_HEALTH_SAMPLE_CACHE_TTL_SECONDS
        ):
            return list(cached[2]), cached[3], set(cached[4])
        result = _load_source_health_sample(since, limit, source_ids)
        _source_health_sample_cache = (
            cache_key,
            time.monotonic(),
            result[0],
            result[1],
            result[2],
        )
        return list(result[0]), result[1], set(result[2])


def _load_source_health_sample(
    since: datetime,
    limit: int,
    source_ids: list[str],
) -> tuple[list[dict[str, Any]], int, set[str]]:
    per_source = max(100, limit // len(source_ids))
    events: list[dict[str, Any]] = []
    seen: set[Any] = set()
    sampled_sources: set[str] = set()

    def collect(source_events: list[dict[str, Any]]) -> None:
        for event in source_events:
            event_id = event.get("id")
            if event_id is not None:
                if event_id in seen:
                    continue
                seen.add(event_id)
            events.append(event)

    for source_id in source_ids:
        definition = _SOURCE_DEFINITIONS[source_id]
        # Query the channel and source_type predicates separately. The combined
        # union row query plans as an expensive nested loop with bound params,
        # so rows come from the two index-friendly predicates independently.
        channel_filters = sorted(definition.get("channels", set()))
        if channel_filters:
            source_events, source_total = (
                operations_repository.get_source_health_events(
                    since,
                    limit=per_source,
                    channels=channel_filters,
                    include_log="log" in definition["required_fields"],
                    include_total=False,
                )
            )
            if source_total > len(source_events):
                sampled_sources.add(source_id)
            collect(source_events)
        source_type_filters = sorted(definition.get("source_types", set()))
        if source_type_filters:
            source_events, source_total = (
                operations_repository.get_source_health_events(
                    since,
                    limit=per_source,
                    source_types=source_type_filters,
                    include_log="log" in definition["required_fields"],
                    include_total=False,
                )
            )
            if source_total > len(source_events):
                sampled_sources.add(source_id)
            collect(source_events)

    channels, source_types = _expected_source_filters()
    total = operations_repository.count_source_health_events(
        since,
        channels=channels,
        source_types=source_types,
    )
    return events, total, sampled_sources


def _event_value(event: dict[str, Any], name: str) -> Any:
    if name == "channel":
        return event.get("channel") or (event.get("fields") or {}).get("Channel")
    if name == "event_id":
        return event.get("event_id") or (event.get("fields") or {}).get("EventID")
    return event.get(name)


def _matches_source(event: dict[str, Any], definition: dict[str, Any]) -> bool:
    channel = str(_event_value(event, "channel") or "").casefold()
    source_type = str(event.get("source_type") or "").casefold()
    channels = definition.get("channels", set())
    source_types = definition.get("source_types", set())
    return channel in channels or source_type in source_types


def _utc_datetime(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


def _event_time(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return _utc_datetime(value)
    if isinstance(value, (int, float)):
        timestamp = float(value)
        if timestamp > 100_000_000_000:
            timestamp /= 1000
        try:
            return datetime.fromtimestamp(timestamp, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, str):
        try:
            return _utc_datetime(datetime.fromisoformat(value.replace("Z", "+00:00")))
        except ValueError:
            return None
    return None


def _percentile(values: list[float], percentile: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    nearest_rank = int(len(ordered) * percentile + 0.999999)
    index = max(0, min(len(ordered) - 1, nearest_rank - 1))
    return round(ordered[index], 1)


def _source_health(
    events: list[dict[str, Any]],
    total_events: int,
    *,
    now: datetime,
    stale_after_minutes: int,
    min_field_completeness: float = 0.95,
    min_field_sample_count: int = 10,
    delay_warning_seconds: int = 30,
    sampled_sources: set[str] | None = None,
) -> dict[str, Any]:
    sampled = total_events > len(events)
    normalized_events = [
        {**row, "received_at": _utc_datetime(row["received_at"])}
        for row in events
    ]
    source_rows = []
    for source_id in _expected_sources():
        definition = _SOURCE_DEFINITIONS[source_id]
        matched = [
            row for row in normalized_events
            if _matches_source(row["event"], definition)
        ]
        ingestion_delays_ms = []
        clock_skew_count = 0
        for row in matched:
            event_at = _event_time(row["event"].get("event_time"))
            if event_at is None:
                continue
            delay_ms = (row["received_at"] - event_at).total_seconds() * 1000
            if delay_ms < 0:
                clock_skew_count += 1
            else:
                ingestion_delays_ms.append(delay_ms)
        latest = max(
            (row["received_at"] for row in matched),
            default=None,
        )
        recent_cutoff = now - timedelta(hours=1)
        events_last_hour = sum(
            row["received_at"] >= recent_cutoff for row in matched
        )
        missing_counts = {
            field: sum(
                _event_value(row["event"], field) in (None, "")
                for row in matched
            )
            for field in definition["required_fields"]
        }
        age_seconds = (
            max(0, int((now - latest).total_seconds()))
            if latest is not None
            else None
        )
        completeness = {
            field: (
                round(1 - count / len(matched), 4) if matched else None
            )
            for field, count in missing_counts.items()
        }
        source_sampled = (
            sampled if sampled_sources is None else source_id in sampled_sources
        )
        if latest is None:
            status = "unverified_sample_limit" if source_sampled else "silent"
        elif age_seconds > stale_after_minutes * 60:
            status = "stale"
        elif (
            len(matched) >= min_field_sample_count
            and any(
                value is not None and value < min_field_completeness
                for value in completeness.values()
            )
        ):
            status = "degraded"
        elif (
            len(ingestion_delays_ms) >= 3
            and (_percentile(ingestion_delays_ms, 0.95) or 0)
            > delay_warning_seconds * 1000
        ):
            status = "delayed"
        else:
            status = "healthy"
        source_rows.append({
            "source_id": source_id,
            "label": definition["label"],
            "status": status,
            "events_sampled_24h": len(matched),
            "events_last_hour_sampled": events_last_hour,
            "hosts_sampled_24h": len({
                row["event"].get("hostname")
                for row in matched
                if row["event"].get("hostname")
            }),
            "last_seen": latest.isoformat() if latest is not None else None,
            "last_seen_age_seconds": age_seconds,
            "stale_after_minutes": stale_after_minutes,
            "ingestion_delay_sample_count": len(ingestion_delays_ms),
            "ingestion_delay_p50_ms": _percentile(ingestion_delays_ms, 0.50),
            "ingestion_delay_p95_ms": _percentile(ingestion_delays_ms, 0.95),
            "clock_skew_events_sampled": clock_skew_count,
            "delay_warning_seconds": delay_warning_seconds,
            "required_fields": list(definition["required_fields"]),
            "missing_field_counts_sampled": missing_counts,
            "field_completeness_sampled": completeness,
        })
    return {
        "lookback_hours": 24,
        "sample_limit": 10_000,
        "sampled_events": len(events),
        "total_events": total_events,
        "sample_truncated": sampled,
        "stale_after_minutes": stale_after_minutes,
        "min_field_completeness": min_field_completeness,
        "min_field_sample_count": min_field_sample_count,
        "delay_warning_seconds": delay_warning_seconds,
        "sources": source_rows,
        "note": (
            "Counts, ingestion delay, and field completeness are based on a bounded sample. "
            "A source absent from a truncated sample is unverified, not declared silent."
        ),
    }


def _rule_inventory() -> list[dict[str, Any]]:
    inventory = {}
    custom_rules = [
        {
            "id": rule["id"],
            "desc": rule["title"],
            "source": "correlation",
            "level": rule["level"],
            "metadata": {"status": "experimental"},
        }
        for rule in correlation_engine.rules
    ]
    for rule in [*RULES, *CORRELATION.values(), *custom_rules, THREAT_INTEL_RULE]:
        inventory[int(rule["id"])] = {
            "rule_id": int(rule["id"]),
            "title": rule.get("desc") or str(rule["id"]),
            "severity": int(rule.get("level", 3)),
            "source": rule.get("source"),
            "status": rule_status(int(rule["id"])),
        }
    return list(inventory.values())


def _source_health_thresholds() -> tuple[int, float, int]:
    stale_after_minutes = int(os.getenv("DETECTION_SOURCE_STALE_MINUTES", "15"))
    if not 1 <= stale_after_minutes <= 1440:
        raise ValueError("DETECTION_SOURCE_STALE_MINUTES must be in 1..1440")
    try:
        min_field_completeness = float(
            os.getenv("DETECTION_SOURCE_MIN_FIELD_COMPLETENESS", "0.95")
        )
    except ValueError as exc:
        raise ValueError(
            "DETECTION_SOURCE_MIN_FIELD_COMPLETENESS must be a number in (0, 1]"
        ) from exc
    if not 0 < min_field_completeness <= 1:
        raise ValueError(
            "DETECTION_SOURCE_MIN_FIELD_COMPLETENESS must be in (0, 1]"
        )
    try:
        min_field_sample_count = int(
            os.getenv("DETECTION_SOURCE_MIN_FIELD_SAMPLE_COUNT", "10")
        )
    except ValueError as exc:
        raise ValueError(
            "DETECTION_SOURCE_MIN_FIELD_SAMPLE_COUNT must be in 1..10000"
        ) from exc
    if not 1 <= min_field_sample_count <= 10_000:
        raise ValueError(
            "DETECTION_SOURCE_MIN_FIELD_SAMPLE_COUNT must be in 1..10000"
        )
    return stale_after_minutes, min_field_completeness, min_field_sample_count


def _source_delay_warning_seconds() -> int:
    value = int(os.getenv("DETECTION_INGESTION_DELAY_WARNING_SECONDS", "30"))
    if not 1 <= value <= 3600:
        raise ValueError("DETECTION_INGESTION_DELAY_WARNING_SECONDS must be in 1..3600")
    return value


def run_source_health_check(*, now: datetime | None = None) -> list[dict[str, Any]]:
    checked_at = now or datetime.now(timezone.utc)
    stale_after_minutes, min_completeness, min_samples = _source_health_thresholds()
    events, total_events, sampled_sources = _source_health_sample(
        checked_at - timedelta(hours=24)
    )
    snapshot = _source_health(
        events,
        total_events,
        now=checked_at,
        stale_after_minutes=stale_after_minutes,
        min_field_completeness=min_completeness,
        min_field_sample_count=min_samples,
        delay_warning_seconds=_source_delay_warning_seconds(),
        sampled_sources=sampled_sources,
    )
    return operations_repository.record_source_health_statuses(
        snapshot["sources"],
        evaluated_at=checked_at,
    )


def get_source_health_snapshot(*, now: datetime | None = None) -> dict[str, Any]:
    checked_at = now or datetime.now(timezone.utc)
    stale_after_minutes, min_completeness, min_samples = _source_health_thresholds()
    events, total_events, sampled_sources = _source_health_sample(
        checked_at - timedelta(hours=24)
    )
    snapshot = _source_health(
        events,
        total_events,
        now=checked_at,
        stale_after_minutes=stale_after_minutes,
        min_field_completeness=min_completeness,
        min_field_sample_count=min_samples,
        delay_warning_seconds=_source_delay_warning_seconds(),
        sampled_sources=sampled_sources,
    )
    return {
        "generated_at": checked_at.isoformat(),
        **snapshot,
        "active_alerts": operations_repository.get_source_health_alerts(
            _expected_sources()
        )["active"],
    }


def _build_operations_dashboard(*, window_days: int = 30) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=window_days)
    stale_after_minutes, min_completeness, min_samples = _source_health_thresholds()

    activity = operations_repository.get_alert_activity(cutoff)
    feedback = operations_repository.get_feedback_snapshot(since=cutoff)
    ingested, total_ingested, sampled_sources = _source_health_sample(
        now - timedelta(hours=24)
    )
    inventory = _rule_inventory()
    rule_metrics = []
    for rule in inventory:
        lifecycle = rule_repository.lifecycle_state(rule["rule_id"])
        count = activity["counts_by_rule"].get(rule["rule_id"], 0)
        rule_metrics.append({
            **rule,
            **lifecycle,
            "alert_count_window": count,
            "pending_false_positive_feedback": feedback[
                "pending_false_positive_counts_by_rule"
            ].get(rule["rule_id"], 0),
            "false_positive_feedback_window": feedback[
                "false_positive_counts_by_rule"
            ].get(rule["rule_id"], 0),
        })
    enabled_rules = [item for item in rule_metrics if item["enabled"]]
    zero_hit_rules = [
        item for item in enabled_rules if item["alert_count_window"] == 0
    ]
    noisy_rules = sorted(
        (
            item
            for item in rule_metrics
            if item["false_positive_feedback_window"] > 0
            or item["alert_count_window"] > 0
        ),
        key=lambda item: (
            item["false_positive_feedback_window"],
            item["alert_count_window"],
        ),
        reverse=True,
    )[:10]
    coverage = get_mitre_coverage(operations_repository.get_verified_techniques())
    return {
        "generated_at": now.isoformat(),
        "window_days": window_days,
        "alerts": {
            "total": activity["total"],
            "counts_by_severity": activity["counts_by_severity"],
        },
        "rules": {
            "total": len(rule_metrics),
            "enabled": len(enabled_rules),
            "zero_hit_window": zero_hit_rules,
            "zero_hit_window_days": window_days,
            "top_noisy": noisy_rules,
            "noise_ranking_basis": (
                "analyst false-positive feedback first, then alert volume; "
                "feedback is not used to auto-disable rules"
            ),
        },
        "sources": _source_health(
            ingested,
            total_ingested,
            now=now,
            stale_after_minutes=stale_after_minutes,
            min_field_completeness=min_completeness,
            min_field_sample_count=min_samples,
            delay_warning_seconds=_source_delay_warning_seconds(),
            sampled_sources=sampled_sources,
        ),
        "source_alerts": operations_repository.get_source_health_alerts(
            _expected_sources()
        ),
        "evaluation": operations_repository.get_evaluation_activity(),
        "feedback": feedback,
        "runtime": get_runtime_metrics(),
        "coverage": coverage,
    }


def _refresh_operations_dashboard(window_days: int) -> None:
    try:
        snapshot = _build_operations_dashboard(window_days=window_days)
    except Exception:
        logger.exception("Detection operations dashboard refresh failed")
    else:
        with _OPERATIONS_DASHBOARD_CACHE_LOCK:
            _operations_dashboard_cache[window_days] = (time.monotonic(), snapshot)
    finally:
        with _OPERATIONS_DASHBOARD_CACHE_LOCK:
            _operations_dashboard_refreshing.discard(window_days)


def get_operations_dashboard(*, window_days: int = 30) -> dict[str, Any]:
    """Return the latest operations snapshot and refresh stale data in background."""
    with _OPERATIONS_DASHBOARD_CACHE_LOCK:
        cached = _operations_dashboard_cache.get(window_days)
        now = time.monotonic()
        if cached is not None:
            stale = now - cached[0] >= _OPERATIONS_DASHBOARD_CACHE_TTL_SECONDS
            should_refresh = stale and window_days not in _operations_dashboard_refreshing
            if should_refresh:
                _operations_dashboard_refreshing.add(window_days)
            snapshot = cached[1]
        else:
            should_refresh = False
            snapshot = None

    if should_refresh:
        threading.Thread(
            target=_refresh_operations_dashboard,
            args=(window_days,),
            name=f"operations-dashboard-refresh-{window_days}d",
            daemon=True,
        ).start()
    if snapshot is not None:
        return snapshot

    # Startup prewarms the normal 30-day snapshot. This synchronous fallback
    # supports other windows and keeps the endpoint correct on direct calls.
    _refresh_operations_dashboard(window_days)
    with _OPERATIONS_DASHBOARD_CACHE_LOCK:
        return _operations_dashboard_cache[window_days][1]
