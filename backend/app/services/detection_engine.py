from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import re
from time import perf_counter
from typing import Any, Callable

from ..models.detection import Batch, Event
from ..repositories.database import save_alert
from ..repositories import rule_repository
from ..rules.rule import CORRELATION, PARENT_ROLLUPS, RULES
from ..rules.sigma_loader import event_field_value, load_converted_rules
from .correlation_engine import correlation_engine, validate_correlation_sources
from .operational_metrics import record_detection, runtime_snapshot
from .ssh_attempts import (
    attempt_count,
    connection_attempt,
    new_attempts,
    pam_source_ip,
    unmatched_ssh_kind,
)
from .threat_intel_matching import match_event_indicators

_MAX_CORRELATION_HITS_PER_KEY = 100
_MAX_CORRELATION_LATENESS_SECONDS = 120
_SSH_GROUP = "ssh_fail"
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


_active_rules_cache: tuple[Any, frozenset[int], tuple[dict[str, Any], ...]] | None = None


def _active_rules(enabled: frozenset[int]) -> tuple[dict[str, Any], ...]:
    """Return the enabled matcher rules in catalog order, cached per enabled set."""
    global _active_rules_cache
    cached = _active_rules_cache
    if cached and cached[0] is RULES and cached[1] == enabled:
        return cached[2]
    active = tuple(rule for rule in RULES if rule["id"] in enabled)
    _active_rules_cache = (RULES, enabled, active)
    return active


def runnable_rule_ids(environment: str | None = None) -> set[int]:
    """Return the enabled rules that can fire.

    Correlations and roll-ups only see events that another rule matched, so an
    enabled one is left out when the rules that feed it are disabled.
    """
    enabled = rule_repository.enabled_rule_ids(environment)
    matchers = [rule for rule in RULES if rule["id"] in enabled]
    matcher_ids = {rule["id"] for rule in matchers}
    groups = {rule.get("group") for rule in matchers}
    runnable = set(matcher_ids)
    runnable.update(
        rule["id"] for rule in PARENT_ROLLUPS
        if rule["id"] in enabled
        and matcher_ids.intersection(rule["metadata"]["rollup_children"])
    )
    runnable.update(
        rule["id"] for group, rule in CORRELATION.items()
        if rule["id"] in enabled and (group == "windows_logon" or group in groups)
    )
    for rule in correlation_engine.rules:
        if rule["id"] not in enabled:
            continue
        if rule["type"] == "sequence":
            can_fire = matcher_ids.issuperset(rule["stages"])
        else:
            can_fire = bool(matcher_ids.intersection(rule["source_rule_ids"]))
        if can_fire:
            runnable.add(rule["id"])
    if THREAT_INTEL_RULE["id"] in enabled:
        runnable.add(THREAT_INTEL_RULE["id"])
    return runnable


def is_alert_suppressed(hostname: Any, rule_id: Any, ip: Any, ts: Any, user_name: Any = None) -> bool:
    from ..repositories import database

    return database.is_alert_suppressed(int(rule_id), str(hostname), str(user_name or ""))


def _event_time_utc(timestamp: float) -> str:
    return (
        datetime.fromtimestamp(timestamp, timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def _event_idempotency_token(
    event: Event,
    supplied: str | None,
) -> str:
    if supplied:
        return supplied
    identity = {
        "source": event.source,
        "event_id": event.event_id,
        "timestamp": float(event.ts),
        "log": event.log,
        "fields": getattr(event, "fields", None),
    }
    encoded = json.dumps(identity, default=str, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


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


def _is_scan_source(event: Event) -> bool:
    source_ip = _source_ip(event)
    if not source_ip:
        return False
    try:
        address = ipaddress.ip_address(source_ip)
    except ValueError:
        return False
    return not (
        address.is_loopback
        or address.is_unspecified
        or address.is_multicast
        or address.is_link_local
    )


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
    occurrences: int = 1,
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
    # Sinks that predate repeat counts need not accept the argument.
    repeats = {"occurrences": occurrences} if occurrences > 1 else {}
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
        **repeats,
    )
    return 1


def _emit_parent_rollups(
    batch: Batch,
    ev: Event,
    child_rule_id: int,
    *,
    enabled: frozenset[int],
    alert_sink: Callable[..., None],
) -> int:
    fired = 0
    for parent in PARENT_ROLLUPS:
        if child_rule_id not in parent["metadata"].get("rollup_children", []):
            continue
        if parent["id"] not in enabled:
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
    enabled: frozenset[int],
    alert_sink: Callable[..., None],
    idempotency_token: str,
) -> int:
    correlation = CORRELATION["windows_logon"]
    correlation_id = correlation["id"]
    if correlation_id not in enabled or rule_repository.is_allowlisted(correlation_id, ev):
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
        correlation_engine.state.update_window(
            "window",
            ("windows_logon_failures", key),
            timestamp,
            window,
            idempotency_token,
            {"event_id": event_id},
            max_items=_MAX_CORRELATION_HITS_PER_KEY,
            max_lateness_seconds=_MAX_CORRELATION_LATENESS_SECONDS,
        )
        return 0

    result = correlation_engine.state.take_window(
        "window",
        ("windows_logon_failures", key),
        timestamp,
        window,
        threshold,
        idempotency_token,
        max_lateness_seconds=_MAX_CORRELATION_LATENESS_SECONDS,
    )
    if not result.triggered:
        return 0

    failures = [score for score, _ in result.entries]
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
    idempotency_token: str,
) -> int:
    if rule["id"] in {5210, 5211, 5212} and not _is_scan_source(ev):
        return 0
    aggregation = rule["aggregation"]
    group_fields = aggregation.get("group_by") or [aggregation["field"]]
    group_values: list[tuple[str, str]] = []
    for field in group_fields:
        value = event_field_value(ev, field)
        if value in (None, ""):
            return 0
        group_values.append((field, str(value)))
    required_fields = rule["metadata"]["required_fields"]
    if any(event_field_value(ev, required) in (None, "") for required in required_fields):
        return 0

    synthetic = bool(getattr(ev, "synthetic", False))
    group_identity = tuple((name, value.casefold()) for name, value in group_values)
    key = (rule["id"], batch.hostname.casefold(), group_identity, synthetic)
    timestamp = float(ev.ts)
    tuning = rule_repository.tuning_for(rule["id"])
    window = int(tuning.get("window_seconds", aggregation["window"]))
    threshold = int(tuning.get("threshold", aggregation["count"]))
    distinct_field = aggregation.get("distinct_field")
    if distinct_field:
        distinct_value = event_field_value(ev, distinct_field)
        if distinct_value in (None, ""):
            return 0
        result = correlation_engine.state.update_window(
            "window",
            ("sigma", key),
            timestamp,
            window,
            idempotency_token,
            {"distinct": str(distinct_value)},
            threshold=threshold,
            distinct_field="distinct",
            max_items=_MAX_CORRELATION_HITS_PER_KEY,
            max_lateness_seconds=_MAX_CORRELATION_LATENESS_SECONDS,
        )
    else:
        result = correlation_engine.state.update_window(
            "window",
            ("sigma", key),
            timestamp,
            window,
            idempotency_token,
            {"event_id": str(ev.event_id or "")},
            threshold=threshold,
            max_items=_MAX_CORRELATION_HITS_PER_KEY,
            max_lateness_seconds=_MAX_CORRELATION_LATENESS_SECONDS,
        )
    if not result.triggered:
        return 0

    if len(group_values) == 1:
        field, value = group_values[0]
        evidence = (
            f"{rule['evidence_builder'](ev)}; CorrelationField={field}; "
            f"CorrelationValue={value}; Count={len(result.entries)}"
        )
    else:
        group_desc = ",".join(f"{name}={value}" for name, value in group_values)
        evidence = (
            f"{rule['evidence_builder'](ev)}; CorrelationGroup={group_desc}; "
            f"Count={len(result.entries)}"
        )
    if distinct_field:
        distinct_values = sorted(
            {item["distinct"] for _, item in result.entries}
        )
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
    group: str | None,
    ip: str | None,
    *,
    enabled: frozenset[int],
    alert_sink: Callable[..., None],
    idempotency_token: str,
) -> int:
    if not group or not ip:
        return 0
    correlation = CORRELATION[group]
    if correlation["id"] not in enabled or rule_repository.is_allowlisted(correlation["id"], ev):
        return 0
    synthetic = bool(getattr(ev, "synthetic", False))
    key = (group, batch.hostname.casefold(), ip.casefold(), synthetic)
    timestamp = float(ev.ts)
    tuning = rule_repository.tuning_for(correlation["id"])
    window = int(tuning.get("window_seconds", correlation["window"]))
    threshold = int(tuning.get("threshold", correlation["count"]))
    is_ssh = group == _SSH_GROUP
    result = correlation_engine.state.update_window(
        "window",
        ("rule_group", key),
        timestamp,
        window,
        idempotency_token,
        connection_attempt(ev, idempotency_token)
        if is_ssh
        else {"event_id": str(ev.event_id or "")},
        threshold=threshold,
        max_items=_MAX_CORRELATION_HITS_PER_KEY,
        max_lateness_seconds=_MAX_CORRELATION_LATENESS_SECONDS,
        count_items=new_attempts if is_ssh else None,
    )
    if not result.triggered:
        return 0

    counted = "failed logins" if is_ssh else "events"
    evidence = f"{result.count} {counted} in {window}s from {ip}"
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


def _correlate_unmatched_ssh(
    batch: Batch,
    ev: Event,
    *,
    enabled: frozenset[int],
    alert_sink: Callable[..., None],
    idempotency_token: str,
) -> int:
    """Count SSH lines that no rule reports: PAM failures and successful logins.

    sshd logs its own line about the same attempt, so an alert for the PAM line
    would report one login twice.
    """
    if getattr(ev, "platform", None) != "linux" or unmatched_ssh_kind(ev.log) is None:
        return 0
    if not any(rule.get("group") == _SSH_GROUP for rule in _active_rules(enabled)):
        return 0
    return _correlate_rule_group(
        batch,
        ev,
        _SSH_GROUP,
        _source_ip(ev) or _canonical_ip(pam_source_ip(ev.log)),
        enabled=enabled,
        alert_sink=alert_sink,
        idempotency_token=idempotency_token,
    )


def _emit_correlation_signals(
    batch: Batch,
    ev: Event,
    rule_id: int,
    *,
    enabled: frozenset[int],
    alert_sink: Callable[..., None],
    idempotency_token: str,
) -> int:
    active_rule_ids = {
        rule["id"]
        for rule in correlation_engine.rules
        if rule["id"] in enabled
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
        idempotency_token=f"{idempotency_token}:source:{rule_id}",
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
    idempotency_key: str | None = None,
) -> int:
    """Run one event through the rules and correlation windows."""
    if not getattr(ev, "alert_eligible", True):
        return 0
    save = alert_sink or save_alert
    enabled = rule_repository.enabled_rule_ids()
    event_token = _event_idempotency_token(ev, idempotency_key)
    threat_intel_matches = match_event_indicators(ev)
    intel_fired = 0
    if (
        threat_intel_matches
        and THREAT_INTEL_RULE["id"] in enabled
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
    fired = intel_fired + _correlate_windows_logon(
        batch,
        ev,
        enabled=enabled,
        alert_sink=save,
        idempotency_token=f"{event_token}:windows-logon",
    )
    fired += _correlate_unmatched_ssh(
        batch,
        ev,
        enabled=enabled,
        alert_sink=save,
        idempotency_token=f"{event_token}:group:{_SSH_GROUP}",
    )

    for rule in _active_rules(enabled):
        source_matches = ev.source in {
            rule["source"],
            *rule.get("source_aliases", ()),
        } or (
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
                batch,
                ev,
                rule,
                alert_sink=save,
                idempotency_token=f"{event_token}:sigma:{rule['id']}",
            )
            fired += correlated
            if correlated:
                fired += _emit_parent_rollups(
                    batch, ev, rule["id"], enabled=enabled, alert_sink=save
                )
            fired += _emit_correlation_signals(
                batch,
                ev,
                rule["id"],
                enabled=enabled,
                alert_sink=save,
                idempotency_token=event_token,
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
            occurrences=attempt_count(ev.log) if rule.get("platform") == "linux" else 1,
        )
        fired += emitted
        if emitted:
            fired += _emit_parent_rollups(
                batch, ev, rule["id"], enabled=enabled, alert_sink=save
            )
        fired += _correlate_rule_group(
            batch,
            ev,
            rule.get("group"),
            ip,
            enabled=enabled,
            alert_sink=save,
            idempotency_token=f"{event_token}:group:{rule.get('group')}",
        )
        fired += _emit_correlation_signals(
            batch,
            ev,
            rule["id"],
            enabled=enabled,
            alert_sink=save,
            idempotency_token=event_token,
        )
        break
    return fired


def analyze(
    batch: Batch,
    ev: Event,
    *,
    alert_sink: Callable[..., None] | None = None,
    idempotency_key: str | None = None,
) -> int:
    """Run one event through detection with an optional queue idempotency key."""
    started = perf_counter()
    try:
        return _analyze_event(
            batch,
            ev,
            alert_sink=alert_sink,
            idempotency_key=idempotency_key,
        )
    finally:
        record_detection(
            perf_counter() - started,
            synthetic=bool(getattr(ev, "synthetic", False)),
        )


def get_runtime_metrics() -> dict[str, Any]:
    custom_state = correlation_engine.state_usage()
    return runtime_snapshot({
        "redis_window_keys": custom_state["window_keys"],
        "redis_window_hits": custom_state["window_hits"],
        "builtin_max_hits_per_key": _MAX_CORRELATION_HITS_PER_KEY,
        "correlation_engine": custom_state,
    })
