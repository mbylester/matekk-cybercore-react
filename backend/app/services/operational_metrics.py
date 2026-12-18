"""Bounded process-local metrics for detection throughput and evaluation latency."""
from collections import deque
import os
from threading import Lock
from time import monotonic
from typing import Any

from prometheus_client import Gauge

from ..repositories import rule_repository
from ..rules.rule_lifecycle import rule_statuses

_MAX_SAMPLES = 10_000
_WINDOW_SECONDS = 60.0
_samples: deque[tuple[float, float]] = deque(maxlen=_MAX_SAMPLES)
_lock = Lock()
_enabled_rule_count = Gauge(
    "matekk_enabled_detection_rules",
    "Detection rules enabled for each deployment environment",
    ("environment",),
)
MIN_PROD_RULES = max(1, int(os.getenv("MIN_PROD_RULES", "1")))


def enabled_rules(environment: str) -> list[int]:
    """Return the rule IDs enabled after lifecycle defaults and overrides."""
    selected = rule_repository.normalize_environment(environment)
    return [
        rule_id
        for rule_id in rule_statuses()
        if rule_repository.is_enabled(rule_id, selected)
    ]


def set_enabled_rules(environment: str, count: int) -> None:
    selected = rule_repository.normalize_environment(environment)
    _enabled_rule_count.labels(environment=selected).set(max(0, int(count)))


def record_detection(duration_seconds: float, *, synthetic: bool) -> None:
    if synthetic:
        return
    with _lock:
        _samples.append((monotonic(), max(0.0, duration_seconds)))


def _percentile(values: list[float], percentile: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = min(len(ordered) - 1, int((len(ordered) - 1) * percentile))
    return round(ordered[index] * 1000, 3)


def runtime_snapshot(state_usage: dict[str, Any]) -> dict[str, Any]:
    now = monotonic()
    with _lock:
        recent = [duration for stamp, duration in _samples if now - stamp <= _WINDOW_SECONDS]
        latencies = [duration for _, duration in _samples]
        sample_count = len(_samples)
    return {
        "scope": "process_local_operational_events",
        "window_seconds": int(_WINDOW_SECONDS),
        "events_per_second": round(len(recent) / _WINDOW_SECONDS, 3),
        "events_evaluated_60s": len(recent),
        "latency_samples": sample_count,
        "evaluation_latency_ms": {
            "p50": _percentile(latencies, 0.50),
            "p95": _percentile(latencies, 0.95),
            "p99": _percentile(latencies, 0.99),
        },
        "state": state_usage,
    }
