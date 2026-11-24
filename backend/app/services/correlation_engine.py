"""Bounded in-process state for sequence and first-seen correlation rules."""
from bisect import bisect_right
from collections import OrderedDict
from dataclasses import dataclass
import math
from pathlib import Path
import sys
from threading import RLock
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from ..rules.sigma_loader import event_field_value, load_converted_rules

_RULE_PATH = Path(__file__).resolve().parents[1] / "rules" / "correlation_rules.yml"
_MAX_HOST_STATES = 5_000
_MAX_EVENTS_PER_HOST = 100
_MAX_FIRST_SEEN_KEYS = 50_000
_MAX_EMITTED_SEQUENCES = 25_000
_DEFAULT_MAX_LATENESS_SECONDS = 120
_MAX_SEQUENCE_WINDOW_SECONDS = 86_400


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
        max_host_states: int = _MAX_HOST_STATES,
        max_events_per_host: int = _MAX_EVENTS_PER_HOST,
        max_first_seen_keys: int = _MAX_FIRST_SEEN_KEYS,
        max_lateness_seconds: int = _DEFAULT_MAX_LATENESS_SECONDS,
        max_emitted_sequences: int = _MAX_EMITTED_SEQUENCES,
    ) -> None:
        self.rules = rules if rules is not None else load_correlation_rules()
        self.max_host_states = max_host_states
        self.max_events_per_host = max_events_per_host
        self.max_first_seen_keys = max_first_seen_keys
        self.max_lateness_seconds = max_lateness_seconds
        self.max_emitted_sequences = max_emitted_sequences
        self._observations: OrderedDict[tuple[str, bool], list[_Observation]] = OrderedDict()
        self._watermarks: dict[tuple[str, bool], float] = {}
        self._first_seen: OrderedDict[tuple[str, str, bool], float] = OrderedDict()
        self._emitted_sequences: OrderedDict[tuple[Any, ...], None] = OrderedDict()
        self._telemetry_last_seen: OrderedDict[str, float] = OrderedDict()
        self._heartbeat_last_seen: OrderedDict[str, float] = OrderedDict()
        self._silence_alerted: set[str] = set()
        self._active_sequence_ids: tuple[int, ...] | None = None
        self._sequence_number = 0
        self._lock = RLock()

    def reset(self) -> None:
        with self._lock:
            self._observations.clear()
            self._watermarks.clear()
            self._first_seen.clear()
            self._emitted_sequences.clear()
            self._telemetry_last_seen.clear()
            self._heartbeat_last_seen.clear()
            self._silence_alerted.clear()
            self._active_sequence_ids = None
            self._sequence_number = 0

    def reset_sequences(self) -> None:
        with self._lock:
            self._observations.clear()
            self._watermarks.clear()
            self._emitted_sequences.clear()
            self._telemetry_last_seen.clear()
            self._heartbeat_last_seen.clear()
            self._silence_alerted.clear()
            self._active_sequence_ids = None

    def state_usage(self) -> dict[str, int]:
        with self._lock:
            observation_count = sum(len(items) for items in self._observations.values())
            estimated_bytes = (
                sys.getsizeof(self._observations)
                + sys.getsizeof(self._watermarks)
                + sys.getsizeof(self._first_seen)
                + sys.getsizeof(self._emitted_sequences)
                + sum(
                    sys.getsizeof(key) + sys.getsizeof(items)
                    + sum(sys.getsizeof(item) for item in items)
                    for key, items in self._observations.items()
                )
                + sum(
                    sys.getsizeof(key) + sys.getsizeof(value)
                    for mapping in (self._watermarks, self._first_seen, self._emitted_sequences)
                    for key, value in mapping.items()
                )
            )
            return {
                "host_states": len(self._observations),
                "observations": observation_count,
                "first_seen_keys": len(self._first_seen),
                "emitted_sequences": len(self._emitted_sequences),
                "max_host_states": self.max_host_states,
                "max_events_per_host": self.max_events_per_host,
                "max_first_seen_keys": self.max_first_seen_keys,
                "max_emitted_sequences": self.max_emitted_sequences,
                "shallow_estimate_bytes": estimated_bytes,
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
    ) -> list[CorrelationSignal]:
        with self._lock:
            return self._observe_rule(
                rule_id,
                hostname,
                timestamp,
                event,
                synthetic=synthetic,
                active_rule_ids=active_rule_ids,
                window_overrides=window_overrides,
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
        if self._active_sequence_ids != active_sequence_ids:
            self._observations.clear()
            self._watermarks.clear()
            self._emitted_sequences.clear()
            self._active_sequence_ids = active_sequence_ids

        key = (hostname.casefold(), synthetic)
        signals = []
        sequence_source_ids = {
            stage for rule in active_sequences for stage in rule["stages"]
        }
        effective_windows = window_overrides or {}
        for rule in active_sequences:
            window = effective_windows.get(rule["id"], rule["within_seconds"])
            if type(window) is not int or not 1 <= window <= _MAX_SEQUENCE_WINDOW_SECONDS:
                raise CorrelationRuleError(
                    f"rule {rule['id']}: tuned window_seconds must be in "
                    f"1..{_MAX_SEQUENCE_WINDOW_SECONDS}"
                )
        watermark = self._watermarks.get(key)
        if rule_id in sequence_source_ids:
            if watermark is None or timestamp >= watermark - self.max_lateness_seconds:
                self._sequence_number += 1
                observation = _Observation(
                    float(timestamp),
                    self._sequence_number,
                    int(rule_id),
                    str(getattr(event, "event_id", "") or ""),
                    _event_context(event),
                )
                history = self._observations.get(key)
                if history is None:
                    if len(self._observations) >= self.max_host_states:
                        evicted, _ = self._observations.popitem(last=False)
                        self._watermarks.pop(evicted, None)
                    history = []
                    self._observations[key] = history
                else:
                    self._observations.move_to_end(key)
                insert_at = bisect_right(
                    [(item.timestamp, item.sequence) for item in history],
                    (observation.timestamp, observation.sequence),
                )
                history.insert(insert_at, observation)
                new_watermark = max(
                    timestamp, timestamp if watermark is None else watermark
                )
                self._watermarks[key] = new_watermark
                max_window = max(
                    effective_windows.get(rule["id"], rule["within_seconds"])
                    for rule in active_sequences
                )
                cutoff = new_watermark - max_window - self.max_lateness_seconds
                history[:] = [item for item in history if item.timestamp >= cutoff]
                if len(history) > self.max_events_per_host:
                    del history[: len(history) - self.max_events_per_host]
                signals.extend(
                    self._sequence_signals(
                        key, history, active_ids, effective_windows
                    )
                )
        signals.extend(
            self._first_seen_signals(
                rule_id, hostname, timestamp, event, synthetic, active_ids
            )
        )
        return signals

    def _sequence_signals(
        self,
        key: tuple[str, bool],
        history: list[_Observation],
        active_rule_ids: set[int],
        window_overrides: dict[int, int],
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
                if signature not in self._emitted_sequences:
                    self._emitted_sequences[signature] = None
                    while len(self._emitted_sequences) > self.max_emitted_sequences:
                        self._emitted_sequences.popitem(last=False)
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
            key = (hostname.casefold(), str(value).casefold(), synthetic)
            previous = self._first_seen.get(key)
            if previous is not None and timestamp >= previous:
                self._first_seen.move_to_end(key)
                continue
            if previous is None and len(self._first_seen) >= self.max_first_seen_keys:
                self._first_seen.popitem(last=False)
            self._first_seen[key] = float(timestamp)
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
        with self._lock:
            if key not in self._telemetry_last_seen and len(self._telemetry_last_seen) >= self.max_host_states:
                evicted, _ = self._telemetry_last_seen.popitem(last=False)
                self._silence_alerted.discard(evicted)
            self._telemetry_last_seen[key] = float(timestamp)
            self._telemetry_last_seen.move_to_end(key)
            self._silence_alerted.discard(key)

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
        with self._lock:
            if key not in self._heartbeat_last_seen and len(self._heartbeat_last_seen) >= self.max_host_states:
                self._heartbeat_last_seen.popitem(last=False)
            prev_hb = self._heartbeat_last_seen.get(key)
            self._heartbeat_last_seen[key] = float(now_ts)
            self._heartbeat_last_seen.move_to_end(key)
            last_tel = self._telemetry_last_seen.get(key)
            if last_tel is None or prev_hb is None:
                return None
            if (now_ts - prev_hb) > resolved_heartbeat_age:
                return None
            silence_seconds = now_ts - last_tel
            if silence_seconds < resolved_silence or key in self._silence_alerted:
                return None
            self._silence_alerted.add(key)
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
