"""Bounded metrics for detection throughput and evaluation latency."""
import logging
import time
from collections import deque
from threading import Lock
from time import monotonic
from typing import Any

from redis.exceptions import RedisError

_MAX_SAMPLES = 10_000
_WINDOW_SECONDS = 60.0
_SHARED_SAMPLE_TTL_SECONDS = 600
_samples: deque[tuple[float, float]] = deque(maxlen=_MAX_SAMPLES)
_lock = Lock()
_logger = logging.getLogger(__name__)
_last_shared_metrics_warning = 0.0


def _shared_metrics_stream():
    from app.queue.redis_stream import (
        REDIS_EVENT_QUEUE_ENABLED,
        STREAM_PREFIX,
        get_redis_client,
    )

    if not REDIS_EVENT_QUEUE_ENABLED:
        return None
    return get_redis_client(), f"{STREAM_PREFIX}:detection_metric_samples"


def _warn_shared_metrics_failure(error: RedisError) -> None:
    global _last_shared_metrics_warning
    now = monotonic()
    with _lock:
        if now - _last_shared_metrics_warning < 60:
            return
        _last_shared_metrics_warning = now
    _logger.warning(
        "Shared detection metrics unavailable; using process-local samples (%s)",
        type(error).__name__,
    )


def record_detection(duration_seconds: float, *, synthetic: bool) -> None:
    if synthetic:
        return
    duration = max(0.0, duration_seconds)
    sample_time = monotonic()
    with _lock:
        _samples.append((sample_time, duration))

    try:
        shared_stream = _shared_metrics_stream()
        if shared_stream is None:
            return
        client, stream_name = shared_stream
        pipeline = client.pipeline(transaction=False)
        pipeline.xadd(
            stream_name,
            {"duration_seconds": f"{duration:.9f}"},
            maxlen=_MAX_SAMPLES,
            approximate=True,
        )
        pipeline.expire(stream_name, _SHARED_SAMPLE_TTL_SECONDS)
        pipeline.execute()
    except RedisError as exc:
        _warn_shared_metrics_failure(exc)


def _percentile(values: list[float], percentile: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = min(len(ordered) - 1, int((len(ordered) - 1) * percentile))
    return round(ordered[index] * 1000, 3)


def runtime_snapshot(state_usage: dict[str, Any]) -> dict[str, Any]:
    now = monotonic()
    shared = None
    try:
        shared_stream = _shared_metrics_stream()
        if shared_stream is not None:
            client, stream_name = shared_stream
            shared = client.xrevrange(
                stream_name,
                max="+",
                min="-",
                count=_MAX_SAMPLES,
            )
    except RedisError as exc:
        _warn_shared_metrics_failure(exc)

    if shared is None:
        with _lock:
            recent = [
                duration
                for stamp, duration in _samples
                if now - stamp <= _WINDOW_SECONDS
            ]
            latencies = [duration for _, duration in _samples]
            sample_count = len(_samples)
        scope = "process_local_operational_events"
    else:
        current_time_ms = int(time.time() * 1000)
        cutoff_ms = current_time_ms - int(_WINDOW_SECONDS * 1000)
        shared_samples = [
            (
                int(sample_id.split("-", 1)[0]),
                float(fields["duration_seconds"]),
            )
            for sample_id, fields in shared
        ]
        recent = [
            duration
            for timestamp_ms, duration in shared_samples
            if timestamp_ms >= cutoff_ms
        ]
        latencies = [duration for _, duration in shared_samples]
        sample_count = len(shared_samples)
        scope = "shared_redis_operational_events"

    return {
        "scope": scope,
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
