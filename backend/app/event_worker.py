"""Standalone Redis event-queue worker entry point."""

import importlib
import logging
import signal
import threading

from .queue.redis_stream import (
    REDIS_EVENT_QUEUE_ENABLED,
    ping_redis,
    run_event_queue_worker,
)


logger = logging.getLogger("app.event_worker")


def _validate_processing_runtime() -> None:
    importlib.import_module("app.ingestion.normalization")
    importlib.import_module("app.services.detection_engine")


def main() -> None:
    if not REDIS_EVENT_QUEUE_ENABLED:
        raise RuntimeError("The standalone event worker requires Redis queue mode")
    _validate_processing_runtime()
    if not ping_redis():
        raise ConnectionError("Redis is unavailable; event worker cannot start")

    stop_event = threading.Event()
    signal.signal(signal.SIGINT, lambda *_args: stop_event.set())
    signal.signal(signal.SIGTERM, lambda *_args: stop_event.set())
    logger.info("Starting standalone Redis event worker")
    run_event_queue_worker(stop_event=stop_event)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    main()
