from bisect import bisect_left, bisect_right, insort
from collections import OrderedDict
from datetime import datetime, timezone
import ipaddress
import re
import sys
from time import perf_counter
from threading import RLock
from typing import Any, Callable

from ..models.detection import Batch, Event
from ..repositories.database import save_alert
from ..repositories import rule_repository
from ..rules.rule import CORRELATION, PARENT_ROLLUPS, RULES
from ..rules.sigma_loader import event_field_value, load_converted_rules
from .correlation_engine import correlation_engine, validate_correlation_sources
from .operational_metrics import record_detection, runtime_snapshot
from .threat_intel_matching import match_event_indicators

_MAX_CORRELATION_KEYS = 5_000
_MAX_CORRELATION_HITS_PER_KEY = 100
_MAX_CORRELATION_LATENESS_SECONDS = 120
_CORRELATION_STATE_LOCK = RLock()
_hits: OrderedDict[tuple[str, str, str, bool], list[float]] = OrderedDict()
_windows_logon_failures: OrderedDict[
    tuple[str, str, str, str, bool], list[float]
] = OrderedDict()
_sigma_hits: OrderedDict[tuple[int, str, str, bool], list[float]] = OrderedDict()
_sigma_distinct_hits: OrderedDict[
    tuple[int, str, str, bool], list[tuple[float, str]]
] = OrderedDict()
_hit_watermarks: OrderedDict[tuple[str, str, str, bool], float] = OrderedDict()
_windows_logon_watermarks: OrderedDict[
    tuple[str, str, str, str, bool], float
] = OrderedDict()
_sigma_watermarks: OrderedDict[tuple[int, str, str, bool], float] = OrderedDict()
_sigma_distinct_watermarks: OrderedDict[
    tuple[int, str, str, bool], float
] = OrderedDict()
THREAT_INTEL_RULE = load_converted_rules()["threat_intel"]
_RULES_BY_ID = {
    int(rule["id"]): rule
    for rule in [
        *RULES,
        *PARENT_ROLLUPS,
        *CORRELATION.values(),
        *correlation_engine.rules,
        THREAT_INTEL_RULE,
    ]
}
validate_correlation_sources(
    correlation_engine.rules,
    {int(rule["id"]) for rule in RULES},
)


def is_alert_suppressed(hostname: Any, rule_id: Any, ip: Any, ts: Any, user_name: Any = None) -> bool:
    from ..repositories import database

    return database.is_alert_suppressed(int(rule_id), str(hostname), str(user_name or ""))


def _event_time_utc(timestamp: float) -> str:
    return (
        datetime.fromtimestamp(timestamp, timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def _window_state(
    state: OrderedDict,
    key: tuple,
    timestamp: float,
    window_seconds: int,
    watermarks: OrderedDict,
    *,
    append: bool,
) -> list[float] | None:
    with _CORRELATION_STATE_LOCK:
        hits = state.get(key)
        if hits is None:
            if not append:
                return []
            if len(state) >= _MAX_CORRELATION_KEYS:
                evicted, _ = state.popitem(last=False)
                watermarks.pop(evicted, None)
            hits = []
            state[key] = hits
        else:
            state.move_to_end(key)
            if key in watermarks:
                watermarks.move_to_end(key)

        watermark = watermarks.get(key)
        if watermark is None:
            watermark = hits[-1] if hits else timestamp
        if timestamp < watermark - _MAX_CORRELATION_LATENESS_SECONDS:
            return None
        if append:
            insort(hits, timestamp)

        watermark = max(watermark, timestamp)
        watermarks[key] = watermark
        watermarks.move_to_end(key)
        retention_cutoff = watermark - window_seconds - _MAX_CORRELATION_LATENESS_SECONDS
        first_retained = bisect_left(hits, retention_cutoff)
        if first_retained:
            del hits[:first_retained]
        if len(hits) > _MAX_CORRELATION_HITS_PER_KEY:
            del hits[: len(hits) - _MAX_CORRELATION_HITS_PER_KEY]

        lower_bound = bisect_left(hits, timestamp - window_seconds)
        upper_bound = bisect_right(hits, timestamp)
        return hits[lower_bound:upper_bound]


def _take_window_state(
    state: OrderedDict,
    key: tuple,
    timestamp: float,
    window_seconds: int,
    watermarks: OrderedDict,
    threshold: int,
) -> list[float] | None:
    with _CORRELATION_STATE_LOCK:
        recent = _window_state(
            state,
            key,
            timestamp,
            window_seconds,
            watermarks,
            append=False,
        )
        if recent is None or len(recent) < threshold:
            return None
        hits = state.get(key)
        if hits is None:
            return None
        first = bisect_left(hits, timestamp - window_seconds)
        last = bisect_right(hits, timestamp)
        del hits[first:last]
        return recent


def _distinct_window_state(
    state: OrderedDict,
    key: tuple,
    timestamp: float,
    window_seconds: int,
    watermarks: OrderedDict,
    distinct_value: str,
    threshold: int,
) -> list[tuple[float, str]] | None:
    with _CORRELATION_STATE_LOCK:
        hits = state.get(key)
        if hits is None:
            if len(state) >= _MAX_CORRELATION_KEYS:
                evicted, _ = state.popitem(last=False)
                watermarks.pop(evicted, None)
            hits = []
            state[key] = hits
        else:
            state.move_to_end(key)
            if key in watermarks:
                watermarks.move_to_end(key)

        watermark = watermarks.get(key)
        if watermark is None:
            watermark = hits[-1][0] if hits else timestamp
        if timestamp < watermark - _MAX_CORRELATION_LATENESS_SECONDS:
            return None

        insort(hits, (timestamp, distinct_value))
        watermark = max(watermark, timestamp)
        watermarks[key] = watermark
        watermarks.move_to_end(key)
        retention_cutoff = watermark - window_seconds - _MAX_CORRELATION_LATENESS_SECONDS
        first_retained = bisect_left(hits, (retention_cutoff, ""))
        if first_retained:
            del hits[:first_retained]
        if len(hits) > _MAX_CORRELATION_HITS_PER_KEY:
            del hits[: len(hits) - _MAX_CORRELATION_HITS_PER_KEY]

        lower_bound = bisect_left(hits, (timestamp - window_seconds, ""))
        upper_bound = bisect_right(hits, (timestamp, "\U0010ffff"))
        recent = hits[lower_bound:upper_bound]
        if len({value for _, value in recent}) < threshold:
            return None
        del hits[lower_bound:upper_bound]
        return recent


def _field(event: Event, *names: str) -> str | None:
    for name in names:
        value = event_field_value(event, name)
        if value not in (None, ""):
            return str(value)
    return None


def _canonical_ip(value: Any) -> str | None:
    if value in (None, ""):
        return None
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


def _source_ip(event: Event) -> str | None:
    return _canonical_ip(_field(
        event,
        "src_ip",
        "source_ip",
        "source-ip",
        "src-ip",
        "ip_address",
        "IpAddress",
        "SourceNetworkAddress",
        "SourceIp",
        "SourceAddress",
        "ClientIp",
        "ClientAddress",
        "client_addr",
        "RemoteIp",
        "RemoteAddress",
        "remote_addr",
    ))


def _target_ip(event: Event) -> str | None:
    return _canonical_ip(_field(
        event,
        "dst_ip",
        "destination_ip",
        "destination-ip",
        "dest_ip",
        "dest-ip",
        "DestinationIp",
        "DestinationAddress",
        "DestinationNetworkAddress",
        "TargetIp",
        "TargetAddress",
    ))


def _host_ip(event: Event) -> str | None:
    return _canonical_ip(_field(event, "host_ip", "agent_ip", "local_ip", "HostIp", "HostIP"))


def _rule_evidence(rule: dict[str, Any], event: Event) -> str:
    metadata = rule.get("metadata", {})
    mitre = rule.get("mitre") or metadata.get("mitre") or {}
    technique = mitre.get("id", "unmapped") if isinstance(mitre, dict) else "unmapped"
    names = list(rule.get("required_fields", []))
    names.extend(
        (
            "EventID",
            "Channel",
            "Image",
            "ParentImage",
            "CommandLine",
            "User",
            "TargetUserName",
            "IpAddress",
            "SourceIp",
            "SourceAddress",
            "DestinationIp",
            "AlertSignature",
            "AlertCategory",
        )
    )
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
    threat_intel_matches: list[dict[str, Any]] | None = None,
    alert_confidence: str | None = None,
) -> int:
    ip = _canonical_ip(ip) or _source_ip(ev)
    target_ip = _target_ip(ev) or _host_ip(ev)
    event_id = str(ev.event_id) if ev.event_id is not None else ""
    synthetic = bool(getattr(ev, "synthetic", False))
    user_name = getattr(ev, "user", None)
    if user_name is None and getattr(ev, "fields", None):
        user_name = ev.fields.get("SubjectUserName") or ev.fields.get("TargetUserName")
    if user_name is None:
        user_name = _field(ev, "user", "SubjectUserName", "TargetUserName")
    matches = (
        threat_intel_matches
        if threat_intel_matches is not None
        else match_event_indicators(ev)
    )
    if matches:
        summarized = ", ".join(
            f'{item["type"]}:{item["value"]} ({item["source"]}, confidence={item["confidence"]})'
            for item in matches[:5]
        )
        evidence = f"{evidence}; ThreatIntelMatches={summarized}"
    if ip:
        evidence_fields = evidence.split("; Message=", 1)[0]
        source_ip_pattern = re.compile(
            r"(?:^|; )(?:SourceIP|IpAddress|SourceIp|SourceAddress|"
            r"SourceNetworkAddress|src_ip|source_ip|ip_address)="
            + re.escape(ip)
            + r"(?:;|$)",
            re.IGNORECASE,
        )
        if not source_ip_pattern.search(evidence_fields):
            evidence = f"{evidence}; SourceIP={ip}"
    if is_alert_suppressed(batch.hostname, rule_id, ip, ev.ts, user_name):
        return 0
    rule = _RULES_BY_ID.get(int(rule_id), {})
    metadata = rule.get("metadata") or {}
    mitre = metadata.get("mitre") or rule.get("mitre")
    mitre_technique = (
        mitre.get("id")
        if isinstance(mitre, dict)
        else mitre
        if isinstance(mitre, str)
        else None
    )
    required_fields = metadata.get("required_fields") or rule.get(
        "required_fields", []
    )
    matched_fields = {
        str(field): value
        for field in required_fields
        if (value := event_field_value(ev, str(field))) is not None
    }
    if ip:
        matched_fields["source_ip"] = ip
    if target_ip:
        matched_fields["destination_ip"] = target_ip
    host_ip = _host_ip(ev)
    if host_ip:
        matched_fields["host_ip"] = host_ip
    matched_event = {
        "event_id": str(ev.event_id) if ev.event_id is not None else None,
        "event_time": _event_time_utc(ev.ts),
        "hostname": batch.hostname,
        "source": ev.source,
        "source_type": ev.source_type or ev.source,
        "source_ip": ip,
        "target_ip": target_ip,
    }
    if host_ip:
        matched_event["host_ip"] = host_ip
    matched_events = [matched_event]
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
        user_name,
        matches,
        mitre_technique,
        matched_fields,
        matched_events,
        alert_confidence or metadata.get("confidence"),
    )
    return 1


def _emit_parent_rollups(
    batch: Batch,
    ev: Event,
    child_rule_id: int,
    *,
    alert_sink: Callable[..., None],
) -> int:
    fired = 0
    for parent in PARENT_ROLLUPS:
        if child_rule_id not in parent["metadata"].get("rollup_children", []):
            continue
        if not rule_repository.is_enabled(parent["id"]):
            continue
        if rule_repository.is_allowlisted(parent["id"], ev):
            continue
        evidence = parent["evidence_builder"](ev)
        fired += _emit_alert(
            batch,
            ev,
            parent["id"],
            parent["level"],
            parent["desc"],
            _source_ip(ev),
            evidence,
            alert_sink=alert_sink,
        )
    return fired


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
    failure_event_id = str(correlation.get("failure_event_id", "4625"))
    success_event_id = str(correlation.get("success_event_id", "4624"))
    if event_id not in {failure_event_id, success_event_id}:
        return 0

    group_fields = correlation.get("group_fields") or [
        "IpAddress",
        "TargetUserName",
        "LogonType",
    ]
    grouped: dict[str, str] = {}
    for field in group_fields:
        name = str(field).casefold()
        if name in {"ipaddress", "sourceip", "srcip"}:
            value = _source_ip(ev)
        elif name == "targetusername":
            value = _field(ev, "TargetUserName", "user")
        else:
            value = _field(ev, str(field))
        if not value:
            return 0
        grouped[name] = value
    ip = grouped.get("ipaddress") or _source_ip(ev)
    username = grouped.get("targetusername") or _field(ev, "TargetUserName", "user")
    logon_type = grouped.get("logontype") or _field(ev, "LogonType")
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
    timestamp = float(ev.ts)
    tuning = rule_repository.tuning_for(correlation_id)
    window = int(tuning.get("window_seconds", correlation["window"]))
    threshold = int(tuning.get("threshold", correlation["count"]))

    if event_id == failure_event_id:
        _window_state(
            _windows_logon_failures,
            key,
            timestamp,
            window,
            _windows_logon_watermarks,
            append=True,
        )
        return 0

    failures = _take_window_state(
        _windows_logon_failures,
        key,
        timestamp,
        window,
        _windows_logon_watermarks,
        threshold,
    )
    if not failures:
        return 0

    failure_count = len(failures)
    failure_evidence = ", ".join(
        f"{failure_event_id} failure {index} at {_event_time_utc(failure_time)}"
        for index, failure_time in enumerate(failures, start=1)
    )
    mitre = correlation.get("mitre") or {}
    mitre_id = mitre.get("id", "T1110.001") if isinstance(mitre, dict) else "T1110.001"
    evidence = (
        f"FailureCount={failure_count}; LogonType={logon_type}; "
        f"TargetUserName={username}; MITRE={mitre_id}; "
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
    timestamp = float(ev.ts)
    tuning = rule_repository.tuning_for(rule["id"])
    window = int(tuning.get("window_seconds", aggregation["window"]))
    threshold = int(tuning.get("threshold", aggregation["count"]))
    distinct_field = aggregation.get("distinct_field")
    if distinct_field:
        distinct_value = event_field_value(ev, distinct_field)
        if distinct_value in (None, ""):
            return 0
        hits = _distinct_window_state(
            _sigma_distinct_hits,
            key,
            timestamp,
            window,
            _sigma_distinct_watermarks,
            str(distinct_value),
            threshold,
        )
    else:
        _window_state(
            _sigma_hits,
            key,
            timestamp,
            window,
            _sigma_watermarks,
            append=True,
        )
        hits = _take_window_state(
            _sigma_hits,
            key,
            timestamp,
            window,
            _sigma_watermarks,
            threshold,
        )
    if not hits:
        return 0

    evidence = (
        f"{rule['evidence_builder'](ev)}; CorrelationField={field}; "
        f"CorrelationValue={value}; Count={len(hits)}"
    )
    if distinct_field:
        distinct_values = sorted({item for _, item in hits})
        evidence += (
            f"; DistinctField={distinct_field}; DistinctCount={len(distinct_values)}; "
            f"DistinctValues={','.join(distinct_values)}"
        )
    emitted = _emit_alert(
        batch,
        ev,
        rule["id"],
        rule["level"],
        rule["desc"],
        _source_ip(ev),
        evidence,
        alert_sink=alert_sink,
    )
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
    timestamp = float(ev.ts)
    tuning = rule_repository.tuning_for(correlation["id"])
    window = int(tuning.get("window_seconds", correlation["window"]))
    threshold = int(tuning.get("threshold", correlation["count"]))
    _window_state(
        _hits,
        key,
        timestamp,
        window,
        _hit_watermarks,
        append=True,
    )
    hits = _take_window_state(
        _hits,
        key,
        timestamp,
        window,
        _hit_watermarks,
        threshold,
    )
    if not hits:
        return 0

    evidence = f"{len(hits)} events in {window}s from {ip}"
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
    return emitted


def _emit_correlation_signals(
    batch: Batch,
    ev: Event,
    rule_id: int,
    *,
    alert_sink: Callable[..., None],
) -> int:
    active_rule_ids = {
        rule["id"]
        for rule in correlation_engine.rules
        if rule_repository.is_enabled(rule["id"])
    }
    window_overrides = {}
    for rule in correlation_engine.rules:
        if rule["type"] != "sequence":
            continue
        tuned_window = rule_repository.tuning_for(rule["id"]).get("window_seconds")
        if tuned_window is not None:
            window_overrides[rule["id"]] = tuned_window
    signals = correlation_engine.observe_rule(
        rule_id,
        batch.hostname,
        float(ev.ts),
        ev,
        synthetic=bool(getattr(ev, "synthetic", False)),
        active_rule_ids=active_rule_ids,
        window_overrides=window_overrides,
    )
    emitted = 0
    for signal in signals:
        if rule_repository.is_allowlisted(signal.rule_id, ev):
            continue
        emitted += _emit_alert(
            batch,
            ev,
            signal.rule_id,
            signal.level,
            signal.title,
            _source_ip(ev),
            f"{signal.title}; {signal.evidence}; MITRE={','.join(signal.mitre)}",
            alert_sink=alert_sink,
        )
    return emitted


def _analyze_event(
    batch: Batch,
    ev: Event,
    *,
    alert_sink: Callable[..., None] | None = None,
) -> int:
    """Run one event through the rules and correlation windows."""
    if not getattr(ev, "alert_eligible", True):
        return 0
    save = alert_sink or save_alert
    threat_intel_matches = match_event_indicators(ev)
    intel_fired = 0
    if (
        threat_intel_matches
        and rule_repository.is_enabled(THREAT_INTEL_RULE["id"])
        and not rule_repository.is_allowlisted(THREAT_INTEL_RULE["id"], ev)
    ):
        confidence = max(int(match["confidence"]) for match in threat_intel_matches)
        tuning = rule_repository.tuning_for(THREAT_INTEL_RULE["id"])
        minimum_confidence = tuning.get(
            "min_confidence",
            THREAT_INTEL_RULE["metadata"]["default_min_confidence"],
        )
        if (
            not isinstance(minimum_confidence, int)
            or isinstance(minimum_confidence, bool)
            or not 0 <= minimum_confidence <= 100
        ):
            raise ValueError("Threat-intelligence min_confidence tuning is invalid")
        if confidence >= minimum_confidence:
            source_ip = _source_ip(ev)
            matched_level = THREAT_INTEL_RULE["level_rules"][-1]
            for candidate in THREAT_INTEL_RULE["level_rules"]:
                if confidence >= candidate["minimum_confidence"]:
                    matched_level = candidate
                    break
            intel_fired += _emit_alert(
                batch,
                ev,
                THREAT_INTEL_RULE["id"],
                matched_level["level"],
                THREAT_INTEL_RULE["title"],
                source_ip,
                THREAT_INTEL_RULE["evidence"],
                alert_sink=save,
                threat_intel_matches=threat_intel_matches,
                alert_confidence=matched_level["id"],
            )
    fired = intel_fired + _correlate_windows_logon(batch, ev, alert_sink=save)

    for rule in RULES:
        if not rule_repository.is_enabled(rule["id"]):
            continue
        source_matches = rule["source"] == ev.source or (
            rule["source"] == "firewall" and ev.source_type == "firewall"
        )
        if not source_matches:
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
        if rule_repository.is_allowlisted(rule["id"], ev):
            continue

        aggregation = rule.get("aggregation")
        if aggregation:
            correlated = _correlate_sigma_rule(
                batch, ev, rule, alert_sink=save
            )
            fired += correlated
            if correlated:
                fired += _emit_parent_rollups(
                    batch, ev, rule["id"], alert_sink=save
                )
            fired += _emit_correlation_signals(
                batch, ev, rule["id"], alert_sink=save
            )
            continue

        evidence_builder = rule.get("evidence_builder")
        evidence = evidence_builder(ev) if evidence_builder else _rule_evidence(rule, ev)
        ip = _source_ip(ev)
        if ip is None and regex_match is not None:
            ip = regex_match.groupdict().get("ip")
        if ip is None and rule.get("group_regex") is not None:
            grouped = rule["group_regex"].search(ev.log)
            ip = grouped.groupdict().get("ip") if grouped else None
        emitted = _emit_alert(
            batch,
            ev,
            rule["id"],
            rule["level"],
            rule["desc"],
            ip,
            evidence,
            alert_sink=save,
        )
        fired += emitted
        if emitted:
            fired += _emit_parent_rollups(
                batch, ev, rule["id"], alert_sink=save
            )
        fired += _correlate_rule_group(
            batch, ev, rule, ip, alert_sink=save
        )
        fired += _emit_correlation_signals(
            batch, ev, rule["id"], alert_sink=save
        )
        break
    return fired


def analyze(
    batch: Batch,
    ev: Event,
    *,
    alert_sink: Callable[..., None] | None = None,
) -> int:
    """Run one event through detection and retain bounded process-local metrics."""
    started = perf_counter()
    try:
        return _analyze_event(batch, ev, alert_sink=alert_sink)
    finally:
        record_detection(
            perf_counter() - started,
            synthetic=bool(getattr(ev, "synthetic", False)),
        )


def get_runtime_metrics() -> dict[str, Any]:
    with _CORRELATION_STATE_LOCK:
        state_entries = (
            (_hits, _hit_watermarks),
            (_windows_logon_failures, _windows_logon_watermarks),
            (_sigma_hits, _sigma_watermarks),
            (_sigma_distinct_hits, _sigma_distinct_watermarks),
        )
        key_count = sum(len(state) for state, _ in state_entries)
        hit_count = sum(
            len(hits)
            for state, _ in state_entries
            for hits in state.values()
        )
        state_bytes = sum(
            sys.getsizeof(state)
            + sys.getsizeof(watermarks)
            + sum(
                sys.getsizeof(key) + sys.getsizeof(value)
                + sum(sys.getsizeof(item) for item in value)
                for key, value in state.items()
            )
            + sum(sys.getsizeof(key) + sys.getsizeof(value) for key, value in watermarks.items())
            for state, watermarks in state_entries
        )
    custom_state = correlation_engine.state_usage()
    state_bytes += custom_state["shallow_estimate_bytes"]
    return runtime_snapshot({
        "builtin_window_keys": key_count,
        "builtin_hit_timestamps": hit_count,
        "builtin_max_keys_per_window": _MAX_CORRELATION_KEYS,
        "builtin_max_hits_per_key": _MAX_CORRELATION_HITS_PER_KEY,
        "correlation_engine": custom_state,
        "shallow_estimate_bytes": state_bytes,
    })
