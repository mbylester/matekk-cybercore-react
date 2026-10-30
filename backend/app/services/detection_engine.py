from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Callable

from ..repositories.database import is_alert_suppressed, save_alert
from ..models.detection import Event, Batch
from ..rules.rule import RULES, CORRELATION
from ..rules.sigma_loader import event_field_value

_hits: dict = defaultdict(deque)
_windows_logon_failures: dict = defaultdict(deque)
_sigma_hits: dict = defaultdict(deque)

def analyze(
    batch: Batch,
    ev: Event,
    *,
    alert_sink: Callable[..., None] | None = None,
) -> int:
    """Run one event through the rules. Returns the number of alerts raised."""
    save = alert_sink or save_alert
    windows_logon_alerts = _correlate_windows_logon(batch, ev, save)
    if windows_logon_alerts:
        return windows_logon_alerts

    fired = 0
    for rule in RULES:
        if rule["source"] != ev.source:
            continue
        if rule.get("platform") and rule["platform"] != ev.platform:
            continue

        matcher = rule.get("matcher")
        if matcher:
            if not matcher(ev):
                continue
            ip = None
            evidence_builder = rule.get("evidence_builder")
            evidence = (
                evidence_builder(ev)
                if evidence_builder
                else _process_evidence(ev)
            )
        else:
            m = rule["_rx"].search(ev.log)
            if not m:
                continue
            ip = m.groupdict().get("ip")
            evidence = ev.log
        evidence = (
            f"Host={batch.hostname}; Synthetic={ev.synthetic}; "
            f"EventTimeUTC={getattr(ev, 'event_time', None)}; {evidence}"
        )

        aggregation = rule.get("aggregation")
        if aggregation:
            correlation_key = event_field_value(ev, aggregation["field"])
            if correlation_key is None or not str(correlation_key).strip():
                continue
            key = (
                rule["id"],
                batch.hostname.casefold(),
                str(correlation_key).casefold(),
                ev.synthetic,
            )
            window = aggregation["window"]
            hits = _sigma_hits[key]
            hits = deque(
                (ts, hit_evidence)
                for ts, hit_evidence in hits
                if 0 <= ev.ts - ts <= window
            )
            hits.append((ev.ts, evidence))
            _sigma_hits[key] = hits
            if len(hits) < aggregation["count"]:
                break
            evidence = (
                f"{evidence}; CorrelationField={aggregation['field']}; "
                f"CorrelationValue={correlation_key}; Count={len(hits)}; "
                f"WindowSeconds={window}; PriorEvidence="
                + " | ".join(hit_evidence for _, hit_evidence in list(hits)[:-1])
            )
            _sigma_hits.pop(key, None)

        user_name = _event_user(ev)
        source_ip = ip or _event_source_ip(ev)
        if not ev.synthetic and is_alert_suppressed(
            rule["id"], batch.hostname, user_name
        ):
            break
        save(
            batch.agent_id,
            batch.hostname,
            ev.ts,
            rule["id"],
            rule["level"],
            rule["desc"],
            source_ip,
            evidence,
            ev.event_id,
            ev.synthetic,
            user_name,
        )
        fired += 1

        group = rule.get("group")
        if group and source_ip:
            fired += _correlate(batch, ev, group, source_ip, save)
        break  # first match wins
    return fired


def _correlate_windows_logon(
    batch: Batch,
    ev: Event,
    save: Callable[..., None],
) -> int:
    if ev.platform != "windows" or ev.source != "log":
        return 0
    if ev.event_id not in {"4624", "4625"}:
        return 0

    logon_type = getattr(ev, "logon_type", None)
    source_ip = getattr(ev, "ip_address", None)
    username = getattr(ev, "target_user_name", None)
    if logon_type not in {"3", "10"} or not source_ip or source_ip in {"-", "::1", "127.0.0.1"}:
        return 0
    if not username or username in {"-", "ANONYMOUS LOGON"}:
        return 0

    key = (
        batch.hostname.casefold(),
        source_ip.casefold(),
        username.casefold(),
        logon_type,
        ev.synthetic,
    )
    failures = _windows_logon_failures[key]
    corr = CORRELATION["windows_logon"]
    window = corr["window"]
    failures = deque(
        (ts, evidence)
        for ts, evidence in failures
        if 0 <= ev.ts - ts <= window
    )

    if ev.event_id == "4625":
        failures.append((ev.ts, ev.log))
        while len(failures) > corr["count"]:
            failures.popleft()
        _windows_logon_failures[key] = failures
        return 0

    if len(failures) < corr["count"]:
        _windows_logon_failures[key] = failures
        return 0

    failed_evidence = "\n".join(
        f"4625 failure {index} at {_utc_iso(ts)}: {entry}"
        for index, (ts, entry) in enumerate(failures, 1)
    )
    evidence = (
        f"Host={batch.hostname}; MITRE=T1110.001; "
        f"EventTimeUTC={_utc_iso(ev.ts)}; TargetUserName={username}; "
        f"IpAddress={source_ip}; LogonType={logon_type}; "
        f"WindowSeconds={window}; FailureCount={len(failures)}; "
        f"SuccessEventID=4624; Success={ev.log}; Failures={failed_evidence}"
    )
    if not ev.synthetic and is_alert_suppressed(corr["id"], batch.hostname, username):
        del _windows_logon_failures[key]
        return 0
    save(
        batch.agent_id,
        batch.hostname,
        ev.ts,
        corr["id"],
        corr["level"],
        corr["desc"],
        source_ip,
        evidence,
        ev.event_id,
        ev.synthetic,
        username,
    )
    del _windows_logon_failures[key]
    return 1


def _process_evidence(ev: Event) -> str:
    image = getattr(ev, "process_name", None)
    parent_image = getattr(ev, "parent_process_name", None)
    if ev.event_id not in {"1", "4688"} or not image or not parent_image:
        return ev.log

    fields = [
        f"ParentImage={parent_image}",
        f"Image={image}",
        f"CommandLine={getattr(ev, 'command_line', None) or ''}",
    ]
    for label, value in (
        ("ParentCommandLine", getattr(ev, "parent_command_line", None)),
        ("User", getattr(ev, "user", None)),
        ("ProcessId", getattr(ev, "pid", None)),
        ("ParentProcessId", getattr(ev, "parent_process_id", None)),
        ("ProcessGuid", getattr(ev, "process_guid", None)),
        ("ParentProcessGuid", getattr(ev, "parent_process_guid", None)),
    ):
        if value is not None:
            fields.append(f"{label}={value}")
    return f"Windows process creation Event ID {ev.event_id}: {'; '.join(fields)}"


def _event_user(ev: Event) -> str | None:
    if ev.event_id in {"4624", "4625"}:
        candidates = [getattr(ev, "target_user_name", None)]
    elif ev.event_id in {"4720", "4732"}:
        candidates = [
            getattr(ev, "subject_user_name", None),
            getattr(ev, "user", None),
        ]
    else:
        candidates = [
            getattr(ev, "user", None),
            getattr(ev, "target_user_name", None),
            getattr(ev, "subject_user_name", None),
        ]
    candidates.extend(
        event_field_value(ev, field)
        for field in ("User", "SubjectUserName", "TargetUserName")
    )
    for candidate in candidates:
        if candidate is None:
            continue
        value = str(candidate).strip()
        if value and value not in {"-", "ANONYMOUS LOGON"}:
            return value
    return None


def _event_source_ip(ev: Event) -> str | None:
    for field in ("IpAddress", "SourceNetworkAddress", "SourceIp", "src_endpoint.ip"):
        value = event_field_value(ev, field)
        if value is not None and str(value).strip() not in {"", "-"}:
            return str(value).strip()
    return None


def _utc_iso(timestamp: float) -> str:
    return (
        datetime.fromtimestamp(timestamp, timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def _correlate(
    batch: Batch,
    ev: Event,
    group: str,
    ip: str,
    save: Callable[..., None],
) -> int:
    corr = CORRELATION[group]
    key = (group, ip, batch.hostname.casefold(), ev.synthetic)
    q = _hits[key]
    q.append(ev.ts)
    while q and ev.ts - q[0] > corr["window"]:
        q.popleft()
    if len(q) < corr["count"]:
        return 0
    save(
        batch.agent_id,
        batch.hostname,
        ev.ts,
        corr["id"],
        corr["level"],
        corr["desc"],
        ip,
        f"{len(q)} events in {corr['window']}s from {ip}",
        ev.event_id,
        ev.synthetic,
    )
    q.clear()
    return 1