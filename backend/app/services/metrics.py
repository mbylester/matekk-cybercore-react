"""Low-cardinality Prometheus metrics for API and worker operations."""

from __future__ import annotations

from datetime import datetime, timezone

from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest

API_REQUESTS = Counter(
    "matekk_api_requests_total",
    "Completed API requests",
    ("method", "route", "status"),
)
API_LATENCY = Histogram(
    "matekk_api_request_duration_seconds",
    "API request latency in seconds",
    ("method", "route"),
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10),
)
INGEST_EVENTS = Counter(
    "matekk_ingest_events_total", "Events accepted by the ingest API", ("outcome",)
)
FLUENT_BIT_REJECTED_EVENTS = Counter(
    "matekk_fluent_bit_rejected_events_total",
    "Fluent Bit event records rejected before or during persistence",
)
INCOMPLETE_EVENTS = Counter(
    "matekk_incomplete_events_total",
    "Accepted events that lack fields their detection rules read",
    ("source_type",),
)
INGEST_DELAY = Histogram(
    "matekk_ingest_delay_seconds",
    "Delay between queue enqueue time and event processing",
    buckets=(0.1, 0.5, 1, 5, 15, 60, 300, 900, 3600),
)
QUEUE_BACKLOG = Gauge("matekk_redis_queue_backlog", "Redis event stream backlog")
QUEUE_OLDEST_AGE = Gauge(
    "matekk_redis_queue_oldest_job_age_seconds", "Age of oldest queued event"
)
DEAD_LETTERS = Gauge(
    "matekk_redis_dead_letter_messages", "Event batches in the dead-letter streams"
)
BACKGROUND_JOBS = Counter(
    "matekk_background_jobs_total",
    "Background jobs completed",
    ("queue", "outcome"),
)
EVENT_PARTITIONS_MISSING = Gauge(
    "matekk_event_partitions_missing",
    "Daily event partitions missing from today through two days ahead",
)
SEARCH_LATENCY = Histogram(
    "matekk_search_duration_seconds",
    "Search API request latency in seconds",
    buckets=(0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10),
)
EVIDENCE_ACTIONS = Counter(
    "matekk_evidence_actions_total",
    "Evidence upload/download attempts",
    ("action", "outcome"),
)
STORAGE_ERRORS = Counter(
    "matekk_evidence_storage_errors_total", "Evidence object-storage errors"
)
API_READY = Gauge("matekk_api_ready", "Whether the API dependencies are ready")


def record_request(method: str, route: str, status: int, duration: float) -> None:
    labels = (method, route, str(status))
    API_REQUESTS.labels(*labels).inc()
    API_LATENCY.labels(method, route).observe(max(0.0, duration))
    if route.endswith("/search"):
        SEARCH_LATENCY.observe(max(0.0, duration))


def record_ingest(count: int, outcome: str = "success", delay: float | None = None) -> None:
    if count > 0:
        INGEST_EVENTS.labels(outcome).inc(count)
    if delay is not None:
        INGEST_DELAY.observe(max(0.0, delay))


def record_rejected_fluent_bit_events(count: int) -> None:
    if count > 0:
        FLUENT_BIT_REJECTED_EVENTS.inc(count)


def record_incomplete_events(source_type: str) -> None:
    INCOMPLETE_EVENTS.labels(source_type).inc()


def record_ingest_delay(delay: float) -> None:
    INGEST_DELAY.observe(max(0.0, delay))


def record_job(queue: str, outcome: str, count: int = 1) -> None:
    if count > 0:
        BACKGROUND_JOBS.labels(queue, outcome).inc(count)


def record_evidence_action(action: str, outcome: str) -> None:
    EVIDENCE_ACTIONS.labels(action, outcome).inc()


def record_storage_error() -> None:
    STORAGE_ERRORS.inc()


def refresh_queue_metrics(queue) -> None:
    """Update backlog/age gauges without using case, user, or URL labels."""
    stream_name = queue.name
    group_name = queue.group
    stream_length = int(queue.client.xlen(stream_name))
    if not stream_length:
        QUEUE_BACKLOG.set(0)
        QUEUE_OLDEST_AGE.set(0)
        return
    groups = queue.client.xinfo_groups(stream_name)
    groups = [
        {_redis_text(key): value for key, value in item.items()}
        for item in groups
    ]
    group = next(
        (
            item
            for item in groups
            if _redis_text(item.get("name")) == group_name
        ),
        None,
    )
    if group is None:
        backlog = stream_length
        oldest_ids = _first_entry_ids(queue)
    else:
        pending_count = int(group.get("pending", 0) or 0)
        lag = group.get("lag")
        if lag is None:
            # Redis cannot tell once consumed entries have been deleted.
            lag = stream_length - pending_count
        unread_count = max(0, int(lag))
        backlog = pending_count + unread_count
        oldest_ids = []
        pending = queue.stream.pending_range(group_name, count=1)
        if pending and pending[0].get("message_id") is not None:
            oldest_ids.append(_redis_text(pending[0]["message_id"]))
        last_delivered = _redis_text(group.get("last-delivered-id", "0-0"))
        unread = queue.client.xrange(
            stream_name, min=f"({last_delivered}", max="+", count=1
        )
        if unread:
            oldest_ids.append(_redis_text(unread[0][0]))

    QUEUE_BACKLOG.set(backlog)
    oldest_age = 0.0
    if oldest_ids:
        oldest_id = min(
            oldest_ids,
            key=lambda value: tuple(int(part) for part in value.split("-", 1)),
        )
        milliseconds = int(oldest_id.split("-", 1)[0])
        oldest_age = max(
            0.0,
            datetime.now(timezone.utc).timestamp() - milliseconds / 1000,
        )
    QUEUE_OLDEST_AGE.set(oldest_age)


def _redis_text(value) -> str:
    return value.decode() if isinstance(value, bytes) else str(value)


def _first_entry_ids(queue) -> list[str]:
    entries = queue.client.xrange(queue.name, min="-", max="+", count=1)
    return [_redis_text(entries[0][0])] if entries else []


def render_metrics() -> tuple[bytes, str]:
    return generate_latest(), CONTENT_TYPE_LATEST
