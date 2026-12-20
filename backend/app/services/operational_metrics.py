"""Bounded process-local metrics for detection throughput and evaluation latency."""
from collections import deque
from threading import Lock
from time import monotonic
from typing import Any

_MAX_SAMPLES = 10_000
_WINDOW_SECONDS = 60.0
_samples: deque[tuple[float, float]] = deque(maxlen=_MAX_SAMPLES)
_lock = Lock()
MIN_PROD_RULES = 1
_enabled_rules: dict[str, list[str]] = {}


def enabled_rules(environment: str) -> list[str]:
    cached = _enabled_rules.get(environment)
    if cached is not None:
        return cached
    try:
        from ..rules.sigma_loader import load_all_sigma_rules
        rules = load_all_sigma_rules()
        cached = [
            str(rule["id"])
            for rule in rules
            if not rule.get("metadata", {}).get("rollup_children")
        ]
    except Exception:
        cached = []
    _enabled_rules[environment] = cached
    return cached


def set_enabled_rules(environment: str, count: int) -> None:
    _enabled_rules[environment] = [str(index) for index in range(count)]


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
