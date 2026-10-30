from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Any, Callable

from ..models.detection import Batch, Event
from ..repositories.database import save_alert
from ..rules.rule import CORRELATION, RULES
from ..rules.sigma_loader import event_field_value

_hits: dict[tuple[str, str, str, bool], deque[float]] = defaultdict(deque)
_windows_logon_failures: dict[
    tuple[str, str, str, str, bool], deque[float]
] = defaultdict(deque)
_sigma_hits: dict[tuple[int, str, str, bool], deque[float]] = defaultdict(deque)
_WINDOWS_LOGON_WINDOW = 300


def is_alert_suppressed(*_: Any) -> bool:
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
    if is_alert_suppressed(batch.hostname, rule_id, ip, ev.ts):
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
    while failures and not 0 <= timestamp - failures[0] <= _WINDOWS_LOGON_WINDOW:
        failures.popleft()

    if event_id == "4625":
        failures.append(timestamp)
        return 0

    if len(failures) < CORRELATION["windows_logon"]["count"]:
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
    correlation = CORRELATION["windows_logon"]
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
    while hits and not 0 <= timestamp - hits[0] <= aggregation["window"]:
        hits.popleft()
    hits.append(timestamp)
    if len(hits) < aggregation["count"]:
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
    synthetic = bool(getattr(ev, "synthetic", False))
    key = (group, batch.hostname.casefold(), ip.casefold(), synthetic)
    hits = _hits[key]
    timestamp = float(ev.ts)
    while hits and not 0 <= timestamp - hits[0] <= correlation["window"]:
        hits.popleft()
    hits.append(timestamp)
    if len(hits) < correlation["count"]:
        return 0

    evidence = (
        f"{len(hits)} events in {correlation['window']}s from {ip}"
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
        if rule["source"] != ev.source:
            continue
        platform = rule.get("platform")
        event_platform = getattr(ev, "platform", None)
        if platform and event_platform != platform:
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

        aggregation = rule.get("aggregation")
        if aggregation:
            fired += _correlate_sigma_rule(
                batch, ev, rule, alert_sink=save
            )
            break

        evidence_builder = rule.get("evidence_builder")
        evidence = evidence_builder(ev) if evidence_builder else ev.log
        ip = _field(ev, "IpAddress", "SourceNetworkAddress", "SourceIp", "ip")
        if ip is None and regex_match is not None:
            ip = regex_match.groupdict().get("ip")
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
