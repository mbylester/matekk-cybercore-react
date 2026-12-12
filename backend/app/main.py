import asyncio
import hmac
import os
import gzip
import zlib
import threading
from contextlib import asynccontextmanager, suppress
from datetime import datetime, timezone
import logging
from time import perf_counter

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response

from .api.routes.dashboard import broadcast
from .api.routes.admin import router as admin_router
from .api.routes.router import router
from .api.routes.ui_foundation import router as ui_foundation_router
from .core.config import (
    CORS_ALLOW_ORIGINS,
    DETECTION_ENVIRONMENT,
    EVENT_RETENTION_DAYS,
    METRICS_TOKEN,
    SLA_ESCALATION_SCAN_SECONDS,
    SIMULATED_ATTACKS_ENABLED,
)
from .core.identity_directory import get_keycloak_assignment_directory
from .core.observability import (
    configure_json_logging,
    configure_optional_observability,
    request_context,
    request_id_context,
    trace_id_context,
)
from .core.rate_limit import (
    AUTH_RATE_LIMIT_ENABLED,
    auth_attempt_identity,
    auth_rate_limiter,
    client_identity,
)
from .data.mock_store import state
from .queue.redis_stream import (
    EVENT_QUEUE_WORKER_ENABLED,
    REDIS_EVENT_QUEUE_ENABLED,
    STREAM_PREFIX,
    get_event_queue,
    ping_redis,
    queue_status,
    run_event_queue_worker,
)
from .repositories import database
from .services.simulator import (
    SIMULATED_ATTACKER_IP,
    SIMULATED_ATTACKER_IPS,
    SIMULATED_TARGET_IP,
    SIMULATION_HOSTNAME,
    SIMULATION_INTERVAL_SECONDS,
    run_simulated_attack_cycle,
    scenario_count,
)
from .services.search_query import SearchRequest, execute_search
from .repositories.evidence_repository import purge_expired_evidence
from .api.routes.reports import cleanup_expired_reports, run_due_report_schedules
from .services.metrics import (
    API_READY,
    CONTENT_TYPE_LATEST,
    record_job,
    record_request,
    refresh_queue_metrics,
    render_metrics,
)
from .services.operations_dashboard import run_source_health_check

# REDIS_EVENT_QUEUE_ENABLED is defined in app.queue.redis_stream

logger = logging.getLogger(__name__)
_metrics_auth_warning_logged = False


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
    from .core.config import NON_ALERT_EVENT_RETENTION_MINUTES

    while True:
        try:
            deleted = await asyncio.to_thread(
                database.cleanup_ingested_events,
                EVENT_RETENTION_DAYS,
                NON_ALERT_EVENT_RETENTION_MINUTES,
            )
            if deleted:
                logger.info("Removed %s ingested event logs past retention", deleted)
            processed_messages_deleted = await asyncio.to_thread(
                database.cleanup_processed_queue_messages
            )
            if processed_messages_deleted:
                logger.info(
                    "Removed %s processed queue markers past retention",
                    processed_messages_deleted,
                )
            expired_risk = await asyncio.to_thread(database.cleanup_entity_risk_states)
            if expired_risk:
                logger.info("Removed %s expired entity risk records", expired_risk)
            expired_indicators = await asyncio.to_thread(
                database.cleanup_expired_threat_intel_indicators
            )
            if expired_indicators:
                logger.info(
                    "Removed %s expired threat-intelligence indicators",
                    expired_indicators,
                )
            record_job("retention", "success")
        except Exception:
            record_job("retention", "failure")
            logger.exception("Ingested-event retention cleanup failed")
        await asyncio.sleep(60)


async def _event_partition_maintenance_loop():
    while True:
        await asyncio.sleep(24 * 60 * 60)
        try:
            created = await asyncio.to_thread(
                database.ensure_ingested_event_partitions
            )
            if created:
                logger.info("Created %s daily ingested-event partitions", created)
            record_job("event_partition_maintenance", "success")
        except Exception:
            record_job("event_partition_maintenance", "failure")
            logger.exception("Daily ingested-event partition maintenance failed")


async def _simulated_attack_loop():
    scenario_index = 0
    while True:
        try:
            result = await asyncio.to_thread(
                run_simulated_attack_cycle, scenario_index
            )
            logger.info(
                "Synthetic-only detection cycle completed: %s events, %s alerts, "
                "scenario=%s, attacker=%s, target=%s",
                result["events"],
                result["alerts"],
                result["scenario"],
                result["attacker"],
                result["target"],
            )
        except Exception:
            logger.exception("Synthetic detection cycle failed")
        else:
            scenario_index = (scenario_index + 1) % scenario_count()
        await asyncio.sleep(SIMULATION_INTERVAL_SECONDS)


async def _evidence_retention_scheduler():
    """Schedule evidence purges through Redis tasks when the queue is enabled."""
    while True:
        try:
            await asyncio.to_thread(cleanup_expired_reports)
            await asyncio.to_thread(run_due_report_schedules)
            if REDIS_EVENT_QUEUE_ENABLED:
                queue = get_event_queue(
                    name="tasks",
                    group="matekk-maintenance",
                    consumer="retention-scheduler",
                )
                day = datetime.now(timezone.utc).date().isoformat()
                lock_key = f"{STREAM_PREFIX}:schedule:evidence-retention:{day}"
                if queue.client.set(lock_key, "1", nx=True, ex=48 * 60 * 60):
                    try:
                        queue.publish({"job_type": "purge_expired_evidence"})
                    except Exception:
                        queue.client.delete(lock_key)
                        raise
            else:
                await asyncio.to_thread(purge_expired_evidence)
                record_job("maintenance", "success")
        except Exception as exc:
            record_job("maintenance", "failure")
            logger.warning("Evidence retention scheduling failed (%s)", type(exc).__name__)
        await asyncio.sleep(60 if REDIS_EVENT_QUEUE_ENABLED else 24 * 60 * 60)


def _process_evidence_retention_message(queue, message) -> None:
    try:
        payload = message.payload
        if not isinstance(payload, dict) or payload.get(
            "job_type"
        ) != "purge_expired_evidence":
            raise ValueError("unknown maintenance task")
        purge_expired_evidence()
        queue.ack("matekk-maintenance", message.id)
        record_job("maintenance", "success")
    except Exception as exc:
        record_job("maintenance", "failure")
        queue.handle_failure(message, exc, group="matekk-maintenance")


def _run_evidence_retention_worker(stop_event: threading.Event) -> None:
    queue = None
    recovery_start_id = "0-0"
    while not stop_event.is_set():
        try:
            if queue is None:
                queue = get_event_queue(
                    name="tasks",
                    group="matekk-maintenance",
                    consumer=f"evidence-retention-worker-{os.getpid()}",
                )
                queue.ensure_group(start_id="0")
            recovery_start_id, pending = queue.recover_pending(
                count=10,
                start_id=recovery_start_id,
            )
            for message in pending:
                if queue.retry_is_ready(message):
                    _process_evidence_retention_message(queue, message)
            messages = queue.consume(count=1, block_ms=1000)
            for message in messages:
                _process_evidence_retention_message(queue, message)
        except Exception as exc:
            logger.warning("Evidence retention worker iteration failed (%s)", type(exc).__name__)
            stop_event.wait(5)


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
            expired = await asyncio.to_thread(expire_due_blocks)
            record_job("response_expiry", "success", expired)
        except Exception:
            record_job("response_expiry", "failure")
            logger.exception("SOAR block expiry check failed")
        await asyncio.sleep(30)


async def _case_sla_escalation_loop():
    while True:
        try:
            notifications = await asyncio.to_thread(
                database.run_case_sla_escalations
            )
            for notification in notifications:
                await broadcast("feed", {
                    "tag": "SLA",
                    "level": notification["severity"],
                    "text": notification["message"],
                    "notification_id": notification["notificationKey"],
                    "recipient_sub": notification["recipientSub"],
                    "recipient_team": notification["recipientTeam"],
                    "ts": notification["createdAt"],
                })
        except Exception:
            logger.exception("Case, task, and detection-action SLA scan failed")
        await asyncio.sleep(SLA_ESCALATION_SCAN_SECONDS)


async def _saved_search_scheduler_loop():
    directory_checked_at = 0.0
    enabled_owner_subs: set[str] = set()
    directory_available = False
    warned_directory_missing = False
    system_actor = {
        "sub": "system:saved-search-scheduler",
        "preferred_username": "saved-search-scheduler",
    }
    while True:
        try:
            now = perf_counter()
            if now - directory_checked_at >= 60:
                directory = await asyncio.to_thread(get_keycloak_assignment_directory)
                directory_checked_at = now
                directory_available = directory is not None
                enabled_owner_subs = {
                    str(user.get("sub"))
                    for user in (directory or {}).get("users", [])
                    if user.get("sub") and user.get("enabled") is True
                }
                if directory_available:
                    warned_directory_missing = False
            if not directory_available:
                if not warned_directory_missing:
                    logger.warning(
                        "Scheduled searches are paused because the Keycloak user directory is not configured"
                    )
                    warned_directory_missing = True
                await asyncio.sleep(30)
                continue

            due_searches = await asyncio.to_thread(database.claim_due_saved_searches)
            for saved in due_searches:
                owner_sub = str(saved.get("owner_sub", ""))
                if owner_sub not in enabled_owner_subs:
                    schedule = saved.get("schedule", {})
                    await asyncio.to_thread(
                        database.update_saved_search,
                        owner_sub,
                        saved["id"],
                        {
                            "schedule": {
                                "enabled": False,
                                "interval_minutes": schedule.get("interval_minutes", 15),
                                "threshold": schedule.get("threshold", 1),
                                "pause_reason": "owner_disabled",
                            }
                        },
                        system_actor,
                    )
                    continue
                try:
                    query = saved["query"]
                    payload = query if isinstance(query, dict) else {"query": query}
                    request = SearchRequest.model_validate(payload)
                    result = await asyncio.to_thread(
                        execute_search,
                        request,
                        timeout_seconds=10,
                    )
                    await asyncio.to_thread(
                        database.complete_scheduled_search,
                        saved["id"],
                        owner_sub,
                        result_count=result["total"],
                    )
                except Exception as exc:
                    await asyncio.to_thread(
                        database.complete_scheduled_search,
                        saved["id"],
                        owner_sub,
                        result_count=None,
                        error=f"{type(exc).__name__}: {exc}",
                    )
                    logger.warning(
                        "Scheduled search %s failed (%s)",
                        saved.get("id"),
                        type(exc).__name__,
                    )
        except Exception:
            logger.exception("Saved-search scheduler iteration failed")
        await asyncio.sleep(30)


async def _source_health_monitor_loop():
    try:
        interval = int(os.getenv("DETECTION_SOURCE_HEALTH_INTERVAL_SECONDS", "60"))
        if not 15 <= interval <= 3600:
            raise ValueError(
                "DETECTION_SOURCE_HEALTH_INTERVAL_SECONDS must be in 15..3600"
            )
    except ValueError:
        logger.exception("Invalid source-health monitor interval; monitor not started")
        return
    while True:
        try:
            transitions = await asyncio.to_thread(run_source_health_check)
            for transition in transitions:
                message = (
                    "Telemetry source health %s: source=%s status=%s previous_status=%s",
                    transition["event_type"],
                    transition["source_id"],
                    transition["status"],
                    transition["previous_status"],
                )
                if transition["event_type"] == "recovered":
                    logger.info(*message)
                else:
                    logger.warning(*message)
            record_job("source_health", "success")
        except Exception:
            record_job("source_health", "failure")
            logger.exception("Scheduled telemetry source-health check failed")
        await asyncio.sleep(interval)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    try:
        created_partitions = await asyncio.to_thread(
            database.ensure_ingested_event_partitions
        )
        if created_partitions:
            logger.info(
                "Created %s daily ingested-event partitions at startup",
                created_partitions,
            )
        record_job("event_partition_maintenance", "success")
    except Exception:
        record_job("event_partition_maintenance", "failure")
        logger.exception("Startup ingested-event partition maintenance failed")

    tasks = [
        asyncio.create_task(_feed_loop()),
        asyncio.create_task(_event_partition_maintenance_loop()),
        asyncio.create_task(_event_retention_loop()),
        asyncio.create_task(_evidence_retention_scheduler()),
        asyncio.create_task(_soar_worker_loop()),
        asyncio.create_task(_soar_expiry_loop()),
        asyncio.create_task(_case_sla_escalation_loop()),
        asyncio.create_task(_saved_search_scheduler_loop()),
        asyncio.create_task(_source_health_monitor_loop()),
    ]
    if SIMULATED_ATTACKS_ENABLED:
        tasks.append(asyncio.create_task(_simulated_attack_loop()))
    worker_stop = threading.Event()
    worker_thread = None
    maintenance_thread = None
    if REDIS_EVENT_QUEUE_ENABLED:
        if not ping_redis():
            logger.error("Redis queue is enabled but Redis is unavailable; workers not started")
        else:
            if EVENT_QUEUE_WORKER_ENABLED:
                worker_thread = threading.Thread(
                    target=run_event_queue_worker,
                    kwargs={"stop_event": worker_stop},
                    daemon=True,
                    name="matekk-event-queue-worker",
                )
                worker_thread.start()
            maintenance_thread = threading.Thread(
                target=_run_evidence_retention_worker,
                args=(worker_stop,),
                daemon=True,
                name="matekk-evidence-retention-worker",
            )
            maintenance_thread.start()
    try:
        yield
    finally:
        worker_stop.set()
        if worker_thread is not None:
            worker_thread.join(timeout=5)
        if maintenance_thread is not None:
            maintenance_thread.join(timeout=5)
        for task in tasks:
            task.cancel()
        for task in tasks:
            with suppress(asyncio.CancelledError):
                await task


app = FastAPI(
    title="MATEKK CYBERCORE API",
    lifespan=lifespan,
    docs_url="/docs" if DETECTION_ENVIRONMENT == "dev" else None,
    redoc_url="/redoc" if DETECTION_ENVIRONMENT == "dev" else None,
    openapi_url="/openapi.json" if DETECTION_ENVIRONMENT == "dev" else None,
)
if CORS_ALLOW_ORIGINS:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(CORS_ALLOW_ORIGINS),
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "X-API-Key",
            "X-Request-ID",
        ],
        expose_headers=["Content-Disposition", "X-Request-ID"],
        max_age=600,
    )
app.include_router(router)
app.include_router(ui_foundation_router, prefix="/api")
app.include_router(admin_router, prefix="/api")
configure_json_logging()
configure_optional_observability(app)


@app.middleware("http")
async def decode_gzip_request(request: Request, call_next):
    if request.headers.get("content-encoding", "").casefold() != "gzip":
        return await call_next(request)
    try:
        decompressed = gzip.decompress(await request.body())
    except (gzip.BadGzipFile, EOFError, zlib.error):
        return JSONResponse(
            status_code=400,
            content={"detail": "Invalid gzip request body"},
        )
    request._body = decompressed
    request.scope["headers"] = [
        (name, value)
        for name, value in request.scope["headers"]
        if name.lower() not in {b"content-encoding", b"content-length"}
    ] + [(b"content-length", str(len(decompressed)).encode("ascii"))]
    return await call_next(request)


@app.middleware("http")
async def auth_rate_limit(request: Request, call_next):
    """Reject locked-out clients before auth work runs; count 401s as failures."""
    if not AUTH_RATE_LIMIT_ENABLED or request.url.path in {"/health", "/api/health", "/ready", "/api/ready"}:
        return await call_next(request)
    attempt = auth_attempt_identity(request)
    client = client_identity(request)
    wait = auth_rate_limiter.retry_after(attempt)
    if wait:
        logger.warning("Auth rate limit lockout active client=%s retry_after=%ss", client, wait)
        return JSONResponse(
            status_code=429,
            content={"error": "Too many failed authentication attempts"},
            headers={"Retry-After": str(wait)},
        )
    response = await call_next(request)
    if response.status_code == 401:
        lockout = auth_rate_limiter.record_failure(attempt)
        if lockout:
            logger.warning(
                "Auth rate limit triggered client=%s lockout=%ss", client, lockout
            )
    elif response.status_code < 400:
        auth_rate_limiter.record_success(attempt)
    return response


@app.middleware("http")
async def request_context_and_metrics(request: Request, call_next):
    request_id, trace_id = request_context(request)
    request_token = request_id_context.set(request_id)
    trace_token = trace_id_context.set(trace_id)
    request.state.request_id = request_id
    started = asyncio.get_running_loop().time()
    status_code = 500
    try:
        response = await call_next(request)
        status_code = response.status_code
        response.headers["X-Request-ID"] = request_id
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        forwarded_proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
        if request.url.scheme == "https" or forwarded_proto == "https":
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        return response
    finally:
        elapsed = asyncio.get_running_loop().time() - started
        route = request.scope.get("route")
        route_template = getattr(route, "path", "unmatched")
        record_request(request.method, route_template, status_code, elapsed)
        logger.info(
            "HTTP request completed method=%s route=%s status=%s duration_ms=%.3f",
            request.method,
            route_template,
            status_code,
            elapsed * 1000,
        )
        if route_template == "/api/events" and status_code >= 400:
            from .services.metrics import record_ingest

            record_ingest(1, "failure")
        request_id_context.reset(request_token)
        trace_id_context.reset(trace_token)


@app.get("/health")
@app.get("/api/health")
def health():
    database_available = False
    try:
        database_available = database.ping_database()
    except Exception:  # noqa: BLE001
        database_available = False

    # TODO: add OpenSearch readiness when the search backend becomes active.
    dependencies_ready = database_available
    response = {
        "ok": True,
        "ready": dependencies_ready,
        "database_available": database_available,
        "simulation": {
            "enabled": SIMULATED_ATTACKS_ENABLED,
            "interval_seconds": SIMULATION_INTERVAL_SECONDS,
            "mode": "synthetic events only",
            "attacker_ip": SIMULATED_ATTACKER_IP,
            "attacker_ips": SIMULATED_ATTACKER_IPS,
            "target_hostname": SIMULATION_HOSTNAME,
            "target_ip": SIMULATED_TARGET_IP,
        },
    }
    if REDIS_EVENT_QUEUE_ENABLED:
        raw_queue = queue_status()
        queue = {
            "redis_available": bool(raw_queue.get("redis_available")),
            "worker_alive": bool(raw_queue.get("worker_alive")),
            "events_queue_length": int(raw_queue.get("events_queue_length", 0) or 0),
        }
        response["queue"] = queue
        queue_ready = bool(queue.get("redis_available")) and bool(
            queue.get("worker_alive")
        )
        dependencies_ready = dependencies_ready and queue_ready
        response["ready"] = dependencies_ready

    API_READY.set(1 if dependencies_ready else 0)
    return response


@app.get("/metrics", include_in_schema=False)
def metrics(request: Request):
    global _metrics_auth_warning_logged
    token = request.headers.get("authorization", "")
    supplied = token[7:] if token.lower().startswith("bearer ") else ""
    if not METRICS_TOKEN:
        if not _metrics_auth_warning_logged:
            logger.warning(
                "Metrics authentication is not configured; the endpoint remains disabled"
            )
            _metrics_auth_warning_logged = True
        raise HTTPException(
            status_code=503,
            detail={
                "code": "metrics_auth_not_configured",
                "detail": "The metrics endpoint is disabled until METRICS_TOKEN is configured.",
            },
        )
    if not hmac.compare_digest(supplied, METRICS_TOKEN):
        raise HTTPException(
            status_code=401,
            detail={
                "code": "invalid_metrics_token",
                "detail": "A valid metrics bearer token is required.",
            },
        )

    health()
    if REDIS_EVENT_QUEUE_ENABLED:
        try:
            refresh_queue_metrics(get_event_queue())
        except Exception as exc:
            logger.warning("Queue metrics refresh failed (%s)", type(exc).__name__)
    body, media_type = render_metrics()
    return Response(content=body, media_type=media_type or CONTENT_TYPE_LATEST)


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
