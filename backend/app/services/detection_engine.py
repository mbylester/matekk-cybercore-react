from collections import defaultdict, deque
from datetime import datetime, timezone
import re
from typing import Any, Callable

from ..models.detection import Batch, Event
from ..repositories.database import save_alert
from ..repositories import rule_repository
from ..rules.rule import CORRELATION, RULES
from ..rules.sigma_loader import event_field_value

_hits: dict[tuple[str, str, str, bool], deque[float]] = defaultdict(deque)
_windows_logon_failures: dict[
    tuple[str, str, str, str, bool], deque[float]
] = defaultdict(deque)
_sigma_hits: dict[tuple[int, str, str, bool], deque[float]] = defaultdict(deque)


def is_alert_suppressed(hostname: Any, rule_id: Any, ip: Any, ts: Any, user_name: Any = None) -> bool:
    try:
        from ..repositories import database

        return database.is_alert_suppressed(int(rule_id), str(hostname), str(user_name or ""))
    except Exception:  # noqa: BLE001
        return False


def _event_time_utc(timestamp: float) -> str:
    return (
        datetime.fromtimestamp(timestamp, timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def _field(event: Event, *names: str) -> str | None:
    for name in names:
        value = event_field_value(event, name)
        if value not in (None, ""):
            return str(value)
    return None


def _rule_evidence(rule: dict[str, Any], event: Event) -> str:
    metadata = rule.get("metadata", {})
    mitre = rule.get("mitre") or metadata.get("mitre") or {}
    technique = mitre.get("id", "unmapped") if isinstance(mitre, dict) else "unmapped"
    names = list(rule.get("required_fields", []))
    names.extend(("EventID", "Channel", "Image", "ParentImage", "CommandLine", "User", "TargetUserName", "IpAddress"))
    matched = []
    seen = set()
    for name in names:
        if name.casefold() in seen:
            continue
        value = event_field_value(event, name)
        if value in (None, ""):
            continue
        seen.add(name.casefold())
        matched.append(f"{name}={value}")
    return (
        f"Rule={rule.get('desc', '')}; Author={metadata.get('author', 'MATEKK CyberCore')}; MITRE={technique}; "
        f"EventID={event.event_id or ''}; Channel={event.channel or ''}; "
        f"MatchedFields={'; '.join(matched)}; Message={event.log}"
    )


def _emit_alert(
    batch: Batch,
    ev: Event,
    rule_id: int,
    level: int,
    description: str,
    ip: str | None,
    evidence: str,
    *,
    alert_sink: Callable[..., None],
) -> int:
    event_id = str(ev.event_id) if ev.event_id is not None else ""
    synthetic = bool(getattr(ev, "synthetic", False))
    user_name = getattr(ev, "user", None)
    if user_name is None and getattr(ev, "fields", None):
        user_name = ev.fields.get("SubjectUserName") or ev.fields.get("TargetUserName")
    if is_alert_suppressed(batch.hostname, rule_id, ip, ev.ts, user_name):
        return 0
    alert_sink(
        batch.agent_id,
        batch.hostname,
        ev.ts,
        rule_id,
        level,
        description,
        ip,
        evidence,
        event_id,
        synthetic,
    )
    return 1


def _correlate_windows_logon(
    batch: Batch,
    ev: Event,
    *,
    alert_sink: Callable[..., None],
) -> int:
    correlation = CORRELATION["windows_logon"]
    correlation_id = correlation["id"]
    if not rule_repository.is_enabled(correlation_id) or rule_repository.is_allowlisted(correlation_id, ev):
        return 0
    if getattr(ev, "platform", None) != "windows":
        return 0
    event_id = str(ev.event_id or "")
    if event_id not in {"4624", "4625"}:
        return 0

    ip = _field(ev, "IpAddress", "SourceNetworkAddress", "SourceIp")
    username = _field(ev, "TargetUserName", "user")
    logon_type = _field(ev, "LogonType")
    if not ip or not username or not logon_type:
        return 0

    synthetic = bool(getattr(ev, "synthetic", False))
    key = (
        batch.hostname.casefold(),
        ip.casefold(),
        username.casefold(),
        logon_type,
        synthetic,
    )
    failures = _windows_logon_failures[key]
    timestamp = float(ev.ts)
    tuning = rule_repository.tuning_for(correlation_id)
    window = int(tuning.get("window_seconds", correlation["window"]))
    threshold = int(tuning.get("threshold", correlation["count"]))
    while failures and not 0 <= timestamp - failures[0] <= window:
        failures.popleft()

    if event_id == "4625":
        failures.append(timestamp)
        return 0

    if len(failures) < threshold:
        return 0

    failure_count = len(failures)
    failure_evidence = ", ".join(
        f"4625 failure {index} at {_event_time_utc(failure_time)}"
        for index, failure_time in enumerate(failures, start=1)
    )
    evidence = (
        f"FailureCount={failure_count}; LogonType={logon_type}; "
        f"TargetUserName={username}; MITRE=T1110.001; "
        f"EventTimeUTC={_event_time_utc(timestamp)}; Failures={failure_evidence}"
    )
    emitted = _emit_alert(
        batch,
        ev,
        correlation["id"],
        correlation["level"],
        correlation["desc"],
        ip,
        evidence,
        alert_sink=alert_sink,
    )
    failures.clear()
    return emitted


def _correlate_sigma_rule(
    batch: Batch,
    ev: Event,
    rule: dict[str, Any],
    *,
    alert_sink: Callable[..., None],
) -> int:
    aggregation = rule["aggregation"]
    field = aggregation["field"]
    value = event_field_value(ev, field)
    if value in (None, ""):
        return 0
    required_fields = rule["metadata"]["required_fields"]
    if any(event_field_value(ev, required) in (None, "") for required in required_fields):
        return 0

    synthetic = bool(getattr(ev, "synthetic", False))
    key = (rule["id"], batch.hostname.casefold(), str(value).casefold(), synthetic)
    hits = _sigma_hits[key]
    timestamp = float(ev.ts)
    tuning = rule_repository.tuning_for(rule["id"])
    window = int(tuning.get("window_seconds", aggregation["window"]))
    threshold = int(tuning.get("threshold", aggregation["count"]))
    while hits and not 0 <= timestamp - hits[0] <= window:
        hits.popleft()
    hits.append(timestamp)
    if len(hits) < threshold:
        return 0

    evidence = (
        f"{rule['evidence_builder'](ev)}; CorrelationField={field}; "
        f"CorrelationValue={value}; Count={len(hits)}"
    )
    emitted = _emit_alert(
        batch,
        ev,
        rule["id"],
        rule["level"],
        rule["desc"],
        _field(ev, "IpAddress", "SourceNetworkAddress", "SourceIp"),
        evidence,
        alert_sink=alert_sink,
    )
    hits.clear()
    return emitted


def _correlate_rule_group(
    batch: Batch,
    ev: Event,
    rule: dict[str, Any],
    ip: str | None,
    *,
    alert_sink: Callable[..., None],
) -> int:
    group = rule.get("group")
    if not group or not ip:
        return 0
    correlation = CORRELATION[group]
    if not rule_repository.is_enabled(correlation["id"]) or rule_repository.is_allowlisted(correlation["id"], ev):
        return 0
    synthetic = bool(getattr(ev, "synthetic", False))
    key = (group, batch.hostname.casefold(), ip.casefold(), synthetic)
    hits = _hits[key]
    timestamp = float(ev.ts)
    tuning = rule_repository.tuning_for(correlation["id"])
    window = int(tuning.get("window_seconds", correlation["window"]))
    threshold = int(tuning.get("threshold", correlation["count"]))
    while hits and not 0 <= timestamp - hits[0] <= window:
        hits.popleft()
    hits.append(timestamp)
    if len(hits) < threshold:
        return 0

    evidence = (
        f"{len(hits)} events in {window}s from {ip}"
    )
    emitted = _emit_alert(
        batch,
        ev,
        correlation["id"],
        correlation["level"],
        correlation["desc"],
        ip,
        evidence,
        alert_sink=alert_sink,
    )
    hits.clear()
    return emitted


def analyze(
    batch: Batch,
    ev: Event,
    *,
    alert_sink: Callable[..., None] | None = None,
) -> int:
    """Run one event through the rules and correlation windows."""
    save = alert_sink or save_alert
    fired = _correlate_windows_logon(batch, ev, alert_sink=save)
    if fired:
        return fired

    for rule in RULES:
        if not rule_repository.is_enabled(rule["id"]):
            continue
        if rule["source"] != ev.source:
            continue
        platform = rule.get("platform")
        if platform and getattr(ev, "platform", None) != platform:
            continue

        matcher = rule.get("matcher")
        regex_match = None
        if matcher is not None:
            matched = matcher(ev)
        else:
            regex_match = rule["_rx"].search(ev.log)
            matched = regex_match is not None
        if not matched:
            continue
        if rule_repository.is_allowlisted(rule["id"], ev):
            break

        aggregation = rule.get("aggregation")
        if aggregation:
            fired += _correlate_sigma_rule(
                batch, ev, rule, alert_sink=save
            )
            break

        evidence_builder = rule.get("evidence_builder")
        evidence = evidence_builder(ev) if evidence_builder else _rule_evidence(rule, ev)
        ip = _field(ev, "IpAddress", "SourceNetworkAddress", "SourceIp", "src_ip", "ip")
        if ip is None and regex_match is not None:
            ip = regex_match.groupdict().get("ip")
        if ip is None and rule.get("group_regex") is not None:
            grouped = rule["group_regex"].search(ev.log)
            ip = grouped.groupdict().get("ip") if grouped else None
        fired += _emit_alert(
            batch,
            ev,
            rule["id"],
            rule["level"],
            rule["desc"],
            ip,
            evidence,
            alert_sink=save,
        )
        fired += _correlate_rule_group(
            batch, ev, rule, ip, alert_sink=save
        )
        break
    return fired
