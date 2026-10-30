import asyncio
import os
import threading
from contextlib import asynccontextmanager, suppress
from datetime import datetime, timezone
import logging

from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse

from .api.routes.dashboard import broadcast
from .api.routes.router import router
from .core.config import EVENT_RETENTION_DAYS
from .data.mock_store import state
from .queue.redis_stream import (
    REDIS_EVENT_QUEUE_ENABLED,
    ping_redis,
    queue_status,
    run_event_queue_worker,
)
from .repositories import database

# REDIS_EVENT_QUEUE_ENABLED is defined in app.queue.redis_stream

logger = logging.getLogger(__name__)


async def _feed_loop():
    index = 0
    while True:
        await asyncio.sleep(2.2)
        feed_lines = state["feedLines"]
        line = feed_lines[index % len(feed_lines)]
        index += 1
        ts = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        await broadcast("feed", {**line, "ts": ts})


async def _event_retention_loop():
    while True:
        try:
            deleted = await asyncio.to_thread(
                database.cleanup_ingested_events, EVENT_RETENTION_DAYS
            )
            if deleted:
                logger.info("Removed %s ingested events past retention", deleted)
        except Exception:
            logger.exception("Ingested-event retention cleanup failed")
        await asyncio.sleep(24 * 60 * 60)


async def _soar_worker_loop():
    """Poll the PostgreSQL transactional outbox for durable workflow jobs."""
    from .services.soar import process_one_queued_workflow

    schema_warning = False
    while True:
        try:
            schema_ready = await asyncio.to_thread(database.soar_outbox_schema_available)
            if not schema_ready:
                if not schema_warning:
                    logger.warning(
                        "SOAR worker is waiting for the SOAR schema; run 'alembic upgrade heads'"
                    )
                    schema_warning = True
                await asyncio.sleep(15)
                continue
            schema_warning = False
            handled = await process_one_queued_workflow("api-worker")
            if not handled:
                await asyncio.sleep(0.5)
        except Exception:
            logger.exception("SOAR worker iteration failed")
            await asyncio.sleep(2)


async def _soar_expiry_loop():
    """Queue firewall rollback work for approved blocks after their TTL."""
    from .services.safety import expire_due_blocks

    while True:
        try:
            await asyncio.to_thread(expire_due_blocks)
        except Exception:
            logger.exception("SOAR block expiry check failed")
        await asyncio.sleep(30)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    tasks = [
        asyncio.create_task(_feed_loop()),
        asyncio.create_task(_event_retention_loop()),
        asyncio.create_task(_soar_worker_loop()),
        asyncio.create_task(_soar_expiry_loop()),
    ]
    worker_stop = threading.Event()
    worker_thread = None
    if REDIS_EVENT_QUEUE_ENABLED:
        if not ping_redis():
            logger.error("Redis queue is enabled but Redis is unavailable; worker not started")
        else:
            worker_thread = threading.Thread(
                target=run_event_queue_worker,
                kwargs={"stop_event": worker_stop},
                daemon=True,
                name="matekk-event-queue-worker",
            )
            worker_thread.start()
    try:
        yield
    finally:
        worker_stop.set()
        if worker_thread is not None:
            worker_thread.join(timeout=5)
        for task in tasks:
            task.cancel()
        for task in tasks:
            with suppress(asyncio.CancelledError):
                await task


app = FastAPI(title="MATEKK CYBERCORE API", lifespan=lifespan)
app.include_router(router)


@app.get("/health")
@app.get("/api/health")
def health():
    database_available = False
    try:
        database_available = database.ping_database()
    except Exception:  # noqa: BLE001
        database_available = False

    dependencies_ready = database_available
    response = {
        "ok": True,
        "ready": dependencies_ready,
        "database_available": database_available,
    }
    if REDIS_EVENT_QUEUE_ENABLED:
        queue = queue_status()
        response["queue"] = queue
        queue_ready = bool(queue.get("redis_available")) and bool(
            queue.get("worker_alive")
        )
        dependencies_ready = dependencies_ready and queue_ready
        response["ready"] = dependencies_ready

    return response


@app.get("/ready")
@app.get("/api/ready")
def readiness():
    """Report whether required database and queue dependencies are ready."""
    status = health()
    return JSONResponse(
        status_code=200 if status["ready"] else 503,
        content=status,
    )


@app.exception_handler(HTTPException)
async def http_error_response(_request, exc: HTTPException):
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": exc.detail},
        headers=exc.headers,
    )
