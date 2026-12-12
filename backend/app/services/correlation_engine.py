"""Redis-backed state for sequence and first-seen correlation rules."""
import math
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from .redis_correlation_state import RedisCorrelationState
from ..rules.sigma_loader import event_field_value, load_converted_rules

_RULE_PATH = Path(__file__).resolve().parents[1] / "rules" / "correlation_rules.yml"
_MAX_EVENTS_PER_HOST = 100
_DEFAULT_MAX_LATENESS_SECONDS = 120
_MAX_SEQUENCE_WINDOW_SECONDS = 86_400
_FIRST_SEEN_TTL_SECONDS = 30 * 86_400


class CorrelationRuleError(ValueError):
    """A custom correlation rule is invalid or unsupported."""


@dataclass(frozen=True)
class CorrelationSignal:
    rule_id: int
    title: str
    level: int
    evidence: str
    mitre: tuple[str, ...]


@dataclass(frozen=True)
class _Observation:
    timestamp: float
    sequence: int
    rule_id: int
    event_id: str
    event_context: str


def _event_context(event: Any) -> str:
    parts = []
    for field in (
        "EventRecordID",
        "RecordID",
        "ProcessGuid",
        "ScriptBlockId",
        "TaskName",
        "Image",
        "ParentImage",
    ):
        value = event_field_value(event, field)
        if value in (None, ""):
            continue
        part = f"{field}={str(value)[:72]}"
        if sum(len(item) + 1 for item in parts) + len(part) > 160:
            break
        parts.append(part)
    return ";".join(parts)


def _validate_rule(
    rule: Any, label: str, used_ids: set[int]
) -> None:
    if not isinstance(rule, dict):
        raise CorrelationRuleError(f"{label}: each rule must be a mapping")
    kind = rule.get("type")
    required = (
        {"id", "type", "title", "description", "stages", "within_seconds", "group_by", "level", "mitre"}
        if kind == "sequence"
        else {"id", "type", "title", "description", "source_rule_ids", "field", "scope", "level", "mitre"}
        if kind == "first_seen"
        else set()
    )
    if not required or not required <= set(rule):
        raise CorrelationRuleError(f"{label}: unsupported or incomplete correlation rule {rule!r}")
    rule_id = rule["id"]
    if type(rule_id) is not int or rule_id < 9000 or rule_id in used_ids:
        raise CorrelationRuleError(f"{label}: correlation rule IDs must be unique integers >= 9000")
    used_ids.add(rule_id)
    if not isinstance(rule["title"], str) or not rule["title"].strip():
        raise CorrelationRuleError(f"{label}: correlation rule title must be non-empty")
    if not isinstance(rule["description"], str) or not rule["description"].strip():
        raise CorrelationRuleError(f"{label}: correlation rule description must be non-empty")
    if type(rule["level"]) is not int or not 0 <= rule["level"] <= 15:
        raise CorrelationRuleError(f"{label}: correlation rule level must be in 0..15")
    if set(rule) != required:
        raise CorrelationRuleError(
            f"{label}: unsupported field(s) in rule {rule_id}: "
            f"{', '.join(sorted(set(rule) - required))}"
        )
    if (
        not isinstance(rule["mitre"], list)
        or not rule["mitre"]
        or not all(isinstance(item, str) and item for item in rule["mitre"])
    ):
        raise CorrelationRuleError(f"{label}: mitre must be a non-empty list of technique IDs")
    if kind == "sequence":
        stages = rule["stages"]
        window = rule["within_seconds"]
        if (
            not isinstance(stages, list)
            or len(stages) < 2
            or not all(type(item) is int and item > 0 for item in stages)
            or type(window) is not int
            or not 1 <= window <= _MAX_SEQUENCE_WINDOW_SECONDS
            or rule["group_by"] != "hostname"
        ):
            raise CorrelationRuleError(f"{label}: invalid sequence stages, window, or group_by")
    else:
        source_ids = rule["source_rule_ids"]
        if (
            not isinstance(source_ids, list)
            or not source_ids
            or not all(type(item) is int and item > 0 for item in source_ids)
            or not isinstance(rule["field"], str)
            or not rule["field"].strip()
            or rule["scope"] != "hostname"
        ):
            raise CorrelationRuleError(f"{label}: invalid first_seen source IDs, field, or scope")


def load_correlation_rules(path: Path | None = None) -> list[dict[str, Any]]:
    """Load correlation rules from converted Sigma YAML, or a legacy DSL file."""
    if path is None:
        rules = load_converted_rules()["correlation_rules"]
        used_ids: set[int] = set()
        for rule in rules:
            _validate_rule(rule, "sigma_converted", used_ids)
        return rules

    yaml = YAML(typ="safe")
    try:
        with path.open(encoding="utf-8") as stream:
            data = yaml.load(stream)
    except (OSError, UnicodeError, YAMLError) as exc:
        raise CorrelationRuleError(f"{path}: could not read correlation rules: {exc}") from exc
    if not isinstance(data, dict) or data.get("version") != 1:
        raise CorrelationRuleError(f"{path}: expected correlation DSL version 1")
    rules = data.get("rules")
    if not isinstance(rules, list):
        raise CorrelationRuleError(f"{path}: rules must be a list")
    used_ids = set()
    for rule in rules:
        _validate_rule(rule, str(path), used_ids)
    return rules


def validate_correlation_sources(
    rules: list[dict[str, Any]],
    available_rule_ids: set[int],
) -> None:
    for rule in rules:
        source_ids = (
            rule["stages"]
            if rule["type"] == "sequence"
            else rule["source_rule_ids"]
        )
        missing = sorted(set(source_ids) - available_rule_ids)
        if missing:
            raise CorrelationRuleError(
                f"correlation rule {rule['id']} references unknown source "
                f"rule IDs: {', '.join(map(str, missing))}"
            )


class CorrelationEngine:
    def __init__(
        self,
        rules: list[dict[str, Any]] | None = None,
        *,
        max_events_per_host: int = _MAX_EVENTS_PER_HOST,
        max_lateness_seconds: int = _DEFAULT_MAX_LATENESS_SECONDS,
        redis_client: Any = None,
    ) -> None:
        self.rules = rules if rules is not None else load_correlation_rules()
        self.max_events_per_host = max_events_per_host
        self.max_lateness_seconds = max_lateness_seconds
        self.state = RedisCorrelationState(client=redis_client)

    def reset(self) -> None:
        self.state.reset()

    def reset_sequences(self) -> None:
        self.state.reset_sequences()

    def state_usage(self) -> dict[str, int]:
        return {
            **self.state.state_usage(),
            "max_events_per_host": self.max_events_per_host,
            "max_lateness_seconds": self.max_lateness_seconds,
        }

    def observe_rule(
        self,
        rule_id: int,
        hostname: str,
        timestamp: float,
        event: Any,
        *,
        synthetic: bool,
        active_rule_ids: set[int] | None = None,
        window_overrides: dict[int, int] | None = None,
        idempotency_token: str | None = None,
    ) -> list[CorrelationSignal]:
        return self._observe_rule(
            rule_id,
            hostname,
            timestamp,
            event,
            synthetic=synthetic,
            active_rule_ids=active_rule_ids,
            window_overrides=window_overrides,
            idempotency_token=idempotency_token,
        )

    def _observe_rule(
        self,
        rule_id: int,
        hostname: str,
        timestamp: float,
        event: Any,
        *,
        synthetic: bool,
        active_rule_ids: set[int] | None,
        window_overrides: dict[int, int] | None,
        idempotency_token: str | None,
    ) -> list[CorrelationSignal]:
        if (
            not hostname
            or not isinstance(timestamp, (int, float))
            or not math.isfinite(timestamp)
        ):
            return []
        active_ids = (
            {rule["id"] for rule in self.rules}
            if active_rule_ids is None
            else active_rule_ids
        )
        active_sequences = [
            rule
            for rule in self.rules
            if rule["type"] == "sequence" and rule["id"] in active_ids
        ]
        active_sequence_ids = tuple(sorted(rule["id"] for rule in active_sequences))
        key = (hostname.casefold(), synthetic, active_sequence_ids)
        signals = []
        sequence_source_ids = {
            stage for rule in active_sequences for stage in rule["stages"]
        }
        event_token = idempotency_token or uuid.uuid4().hex
        effective_windows = window_overrides or {}
        for rule in active_sequences:
            window = effective_windows.get(rule["id"], rule["within_seconds"])
            if type(window) is not int or not 1 <= window <= _MAX_SEQUENCE_WINDOW_SECONDS:
                raise CorrelationRuleError(
                    f"rule {rule['id']}: tuned window_seconds must be in "
                    f"1..{_MAX_SEQUENCE_WINDOW_SECONDS}"
                )
        if rule_id in sequence_source_ids:
            max_window = max(
                effective_windows.get(rule["id"], rule["within_seconds"])
                for rule in active_sequences
            )
            result = self.state.update_window(
                "sequence",
                key,
                float(timestamp),
                max_window,
                f"{event_token}:source:{rule_id}",
                {
                    "rule_id": int(rule_id),
                    "event_id": str(getattr(event, "event_id", "") or ""),
                    "event_context": _event_context(event),
                },
                max_items=self.max_events_per_host,
                max_lateness_seconds=self.max_lateness_seconds,
                include_future=True,
                assign_order=True,
            )
            if not result.late:
                history = [
                    _Observation(
                        score,
                        int(item["order"]),
                        int(item["rule_id"]),
                        str(item["event_id"]),
                        str(item["event_context"]),
                    )
                    for score, item in result.entries
                ]
                signals.extend(
                    self._sequence_signals(
                        key,
                        history,
                        active_ids,
                        effective_windows,
                        f"{event_token}:source:{rule_id}",
                    )
                )
        signals.extend(
            self._first_seen_signals(
                rule_id,
                hostname,
                timestamp,
                event,
                synthetic,
                active_ids,
                event_token,
            )
        )
        return signals

    def _sequence_signals(
        self,
        key: tuple[str, bool],
        history: list[_Observation],
        active_rule_ids: set[int],
        window_overrides: dict[int, int],
        idempotency_token: str,
    ) -> list[CorrelationSignal]:
        signals = []
        for rule in self.rules:
            if rule["type"] != "sequence" or rule["id"] not in active_rule_ids:
                continue
            stages = rule["stages"]
            window_seconds = window_overrides.get(
                rule["id"], rule["within_seconds"]
            )
            start: float | None = None
            matched: list[_Observation] = []
            for observation in history:
                if start is not None and observation.timestamp - start > window_seconds:
                    start = None
                    matched = []
                expected = stages[len(matched)] if matched else stages[0]
                if observation.rule_id != expected:
                    if observation.rule_id == stages[0]:
                        start = observation.timestamp
                        matched = [observation]
                    continue
                if not matched:
                    start = observation.timestamp
                matched.append(observation)
                if len(matched) != len(stages):
                    continue
                signature = (
                    rule["id"],
                    key,
                    tuple((item.rule_id, item.timestamp, item.event_id) for item in matched),
                )
                if self.state.claim_sequence_signal(
                    signature,
                    idempotency_token,
                    ttl_seconds=window_seconds + self.max_lateness_seconds,
                ):
                    signals.append(
                        CorrelationSignal(
                            rule_id=rule["id"],
                            title=rule["title"],
                            level=rule["level"],
                            evidence=(
                                f"Correlation={rule['id']}; Stages={','.join(map(str, stages))}; "
                                f"MatchedRuleIDs={','.join(str(item.rule_id) for item in matched)}; "
                                "MatchedEvents="
                                + ",".join(
                                    f"{item.rule_id}@{item.timestamp}#{item.event_id}"
                                    f"[{item.event_context}]"
                                    for item in matched
                                )
                                + "; "
                                    f"WindowSeconds={window_seconds}; "
                                f"StartTime={start}; EndTime={observation.timestamp}"
                            ),
                            mitre=tuple(rule["mitre"]),
                        )
                    )
                start = None
                matched = []
        return signals

    def _first_seen_signals(
        self,
        rule_id: int,
        hostname: str,
        timestamp: float,
        event: Any,
        synthetic: bool,
        active_rule_ids: set[int],
        idempotency_token: str,
    ) -> list[CorrelationSignal]:
        signals = []
        for rule in self.rules:
            if (
                rule["type"] != "first_seen"
                or rule["id"] not in active_rule_ids
                or rule_id not in rule["source_rule_ids"]
            ):
                continue
            value = event_field_value(event, rule["field"])
            if value in (None, ""):
                continue
            is_first = self.state.first_seen(
                (hostname.casefold(), str(value).casefold(), synthetic, rule["id"]),
                float(timestamp),
                f"{idempotency_token}:first-seen:{rule['id']}",
                ttl_seconds=_FIRST_SEEN_TTL_SECONDS,
            )
            if not is_first:
                continue
            signals.append(
                CorrelationSignal(
                    rule_id=rule["id"],
                    title=rule["title"],
                    level=rule["level"],
                    evidence=(
                        f"Correlation={rule['id']}; FirstSeenHost={hostname}; "
                        f"Field={rule['field']}; Value={value}; SourceRule={rule_id}; "
                        f"EventTime={timestamp}"
                    ),
                    mitre=tuple(rule["mitre"]),
                )
            )
        return signals

    def record_telemetry(self, hostname: str, timestamp: float) -> None:
        """Record latest endpoint telemetry timestamp and clear any silence latch."""
        key = hostname.strip().casefold()
        if not key:
            return
        rule = load_converted_rules()["heartbeat"]
        ttl = int(rule["silence_threshold"] + rule["heartbeat_max_age"])
        self.state.record_telemetry(key, float(timestamp), ttl_seconds=max(1, ttl))

    def check_heartbeat(
        self,
        hostname: str,
        now_ts: float,
        *,
        silence_threshold: float | None = None,
        heartbeat_max_age: float | None = None,
    ) -> CorrelationSignal | None:
        """Emit a YAML-defined watchdog signal when telemetry goes silent."""
        key = hostname.strip().casefold()
        if not key:
            return None
        rule = load_converted_rules()["heartbeat"]
        resolved_silence = float(
            rule["silence_threshold"]
            if silence_threshold is None
            else silence_threshold
        )
        resolved_heartbeat_age = float(
            rule["heartbeat_max_age"]
            if heartbeat_max_age is None
            else heartbeat_max_age
        )
        last_tel, prev_hb, should_alert = self.state.check_heartbeat(
            key,
            float(now_ts),
            silence_threshold=resolved_silence,
            heartbeat_max_age=resolved_heartbeat_age,
        )
        if last_tel is None or prev_hb is None:
            return None
        if (now_ts - prev_hb) > resolved_heartbeat_age or not should_alert:
            return None
        silence_seconds = now_ts - last_tel
        return CorrelationSignal(
            rule_id=rule["id"],
            title=rule["title"],
            level=rule["level"],
            evidence=rule["evidence_template"].format(
                rule_id=rule["id"],
                hostname=hostname,
                silence_seconds=int(silence_seconds),
                heartbeat_age=int(now_ts - prev_hb),
            ),
            mitre=rule["mitre"],
        )


correlation_engine = CorrelationEngine()
