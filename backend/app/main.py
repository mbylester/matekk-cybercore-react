import asyncio
import hmac
import os
import zlib
import httpx
import threading
from contextlib import asynccontextmanager, suppress
from datetime import datetime, timezone
import logging
from time import perf_counter

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from fastapi.security import HTTPAuthorizationCredentials
from starlette.exceptions import HTTPException as StarletteHTTPException

from .api.routes.dashboard import broadcast
from .api.routes.admin import router as admin_router
from .api.routes.agents import router as agents_router
from .api.routes.router import router
from .api.routes.ui_foundation import router as ui_foundation_router
from .core.config import (
    APP_ENV,
    CORS_ALLOW_ORIGINS,
    METRICS_TOKEN,
    SCHEDULER_ENABLED,
    SIMULATED_ATTACKS_ENABLED,
    EVIDENCE_S3_ENDPOINT_URL,
    OIDC_JWKS_URL,
    OIDC_ISSUER_URL,
)
from .core import oidc
from .core.oidc import require_admin, token_roles, verify_access_token
from .core.identity_directory import get_keycloak_assignment_directory
from .core.observability import (
    actor_sub_context,
    configure_json_logging,
    configure_optional_observability,
    request_context,
    request_id_context,
    trace_id_context,
)
from .core.rate_limit import (
    AUTH_RATE_LIMIT_ENABLED,
    acquire_resource_concurrency,
    auth_rate_limiter,
    client_identity,
    release_resource_concurrency,
    resource_rate_allowed,
)
from .core.security import require_agent_key
from .queue.redis_stream import (
    EVENT_QUEUE_WORKER_ENABLED,
    REDIS_EVENT_QUEUE_ENABLED,
    STREAM_PREFIX,
    get_event_queue,
    ping_redis,
    queue_status,
    run_event_queue_worker,
)
from .repositories import database, rule_repository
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
    DEAD_LETTERS,
    EVENT_PARTITIONS_MISSING,
    record_job,
    record_request,
    refresh_queue_metrics,
    render_metrics,
)
from .services.operational_metrics import MIN_PROD_RULES, enabled_rules

# REDIS_EVENT_QUEUE_ENABLED is defined in app.queue.redis_stream

logger = logging.getLogger(__name__)
_metrics_auth_warning_logged = False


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
                new_queue = get_event_queue(
                    name="tasks",
                    group="matekk-maintenance",
                    consumer=f"evidence-retention-worker-{os.getpid()}",
                )
                new_queue.ensure_group(start_id="0")
                queue = new_queue
            recovery_start_id, pending = queue.recover_pending(
                count=10,
                start_id=recovery_start_id,
            )
            for message in pending:
                if queue.retry_is_ready(message):
                    _process_evidence_retention_message(queue, message)
            messages = queue.consume(count=1, block_ms=1000, raise_errors=True)
            for message in messages:
                _process_evidence_retention_message(queue, message)
        except Exception as exc:
            logger.warning("Evidence retention worker iteration failed (%s)", type(exc).__name__)
            queue = None  # Recreate the consumer group if Redis lost it.
            stop_event.wait(5)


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

    tasks: list[asyncio.Task] = []
    if SCHEDULER_ENABLED:
        from . import scheduler as _scheduler

        tasks.extend([
            asyncio.create_task(_scheduler._event_partition_maintenance_loop()),
            asyncio.create_task(_scheduler._event_retention_loop()),
            asyncio.create_task(_scheduler._evidence_retention_scheduler()),
            asyncio.create_task(_scheduler._soar_worker_loop()),
            asyncio.create_task(_scheduler._soar_response_worker_loop()),
            asyncio.create_task(_scheduler._soar_resume_worker_loop()),
            asyncio.create_task(_scheduler._soar_expiry_loop()),
            asyncio.create_task(_scheduler._case_sla_escalation_loop()),
            asyncio.create_task(_scheduler._saved_search_scheduler_loop()),
            asyncio.create_task(_scheduler._source_health_monitor_loop()),
        ])
    if SIMULATED_ATTACKS_ENABLED:
        tasks.append(asyncio.create_task(_simulated_attack_loop()))
    worker_stop = threading.Event()
    worker_thread = None
    maintenance_thread = None
    if REDIS_EVENT_QUEUE_ENABLED:
        if not ping_redis():
            logger.error("Redis queue is enabled but Redis is unavailable; workers will wait")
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
    docs_url="/docs" if APP_ENV == "dev" else None,
    redoc_url="/redoc" if APP_ENV == "dev" else None,
    openapi_url="/openapi.json" if APP_ENV == "dev" else None,
)


@app.middleware("http")
async def apply_request_agent_scope(request: Request, call_next):
    """Limit everyone except admins to the agents they own.

    The scope is carried into sync ORM work executed by FastAPI threads.
    """
    if not request.url.path.startswith("/api/"):
        return await call_next(request)
    claims = None
    authorization = request.headers.get("authorization", "")
    if authorization.lower().startswith("bearer "):
        try:
            claims = verify_access_token(authorization[7:].strip())
        except HTTPException:
            claims = None
    elif oidc._demo_auth_enabled():
        claims = oidc._dev_claims()
    scope_token = None
    if claims and not oidc.sees_all_agents(claims):
        agent_ids = database.get_agent_ids_for_owner(str(claims.get("sub") or ""))
        scope_token = database.set_agent_scope(agent_ids)
    try:
        return await call_next(request)
    finally:
        if scope_token is not None:
            database.reset_agent_scope(scope_token)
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
            "X-Agent-Key",
            "X-Request-ID",
            "X-SOAR-Signature",
            "X-SOAR-Delivery-ID",
            "X-SOAR-Timestamp",
        ],
        expose_headers=["Content-Disposition", "X-Request-ID"],
        max_age=600,
    )
for _api_prefix in ("/api", "/api/v1"):
    app.include_router(router, prefix=_api_prefix)
    app.include_router(ui_foundation_router, prefix=_api_prefix)
    app.include_router(admin_router, prefix=_api_prefix)
    app.include_router(agents_router, prefix=_api_prefix)
configure_json_logging()
configure_optional_observability(app)


# A gzip body can expand by 1000x or more, so cap what it may expand to.
# Fluent Bit flushes are far below this; nginx already caps the compressed size.
GZIP_MAX_DECOMPRESSED_BYTES = int(
    os.getenv("GZIP_MAX_DECOMPRESSED_BYTES", str(64 * 1024 * 1024))
)


class _GzipBodyTooLarge(Exception):
    pass


_GZIP_OUTPUT_CHUNK_BYTES = 64 * 1024
# Routes that authenticate collectors with an agent key instead of a user token.
_AGENT_KEY_PATHS = {
    f"{prefix}{path}"
    for prefix in ("/api", "/api/v1")
    for path in ("/events", "/events/fluent-bit", "/agents/heartbeat")
}


async def _gunzip_stream(chunks, limit: int) -> bytes:
    """Decompress gzip ``chunks`` piece by piece, stopping just past ``limit`` bytes."""
    output = bytearray()
    decompressor = None
    async for chunk in chunks:
        while chunk:
            if decompressor is None:
                decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
            piece = decompressor.decompress(chunk, _GZIP_OUTPUT_CHUNK_BYTES)
            output += piece
            if len(output) > limit:
                raise _GzipBodyTooLarge()
            # A full piece can leave more output buffered with no input left.
            while (
                len(piece) == _GZIP_OUTPUT_CHUNK_BYTES
                and not decompressor.eof
                and not decompressor.unconsumed_tail
            ):
                piece = decompressor.decompress(b"", _GZIP_OUTPUT_CHUNK_BYTES)
                output += piece
                if len(output) > limit:
                    raise _GzipBodyTooLarge()
            if decompressor.eof:
                chunk = decompressor.unused_data
                decompressor = None
            else:
                chunk = decompressor.unconsumed_tail
    if decompressor is not None:
        raise EOFError("truncated gzip body")
    return bytes(output)


def _authenticate_gzip_request(request: Request) -> None:
    """Check the caller's credentials before any of a gzip body is read.

    The route still applies its own role check. Signed SOAR callbacks are
    refused here, because their signature covers the decompressed body.
    """
    headers = request.headers
    authorization = headers.get("authorization", "")
    if request.url.path.rstrip("/") in _AGENT_KEY_PATHS:
        require_agent_key(
            request,
            x_api_key=headers.get("x-api-key", ""),
            x_agent_key=headers.get("x-agent-key", ""),
            authorization=authorization,
        )
        return
    scheme, _, token = authorization.partition(" ")
    oidc.require_viewer(
        HTTPAuthorizationCredentials(scheme=scheme, credentials=token.strip())
        if token
        else None
    )


@app.middleware("http")
async def decode_gzip_request(request: Request, call_next):
    if request.headers.get("content-encoding", "").casefold() != "gzip":
        return await call_next(request)
    try:
        await asyncio.to_thread(_authenticate_gzip_request, request)
    except HTTPException as exc:
        return await http_error_response(request, exc)
    try:
        decompressed = await _gunzip_stream(
            request.stream(), GZIP_MAX_DECOMPRESSED_BYTES
        )
    except _GzipBodyTooLarge:
        return JSONResponse(
            status_code=413,
            content={"detail": "Decompressed request body is too large"},
        )
    except (EOFError, zlib.error):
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
    client = client_identity(request)
    wait = auth_rate_limiter.retry_after(client)
    if wait:
        logger.warning("Auth rate limit lockout active client=%s retry_after=%ss", client, wait)
        return JSONResponse(
            status_code=429,
            content={"error": "Too many failed authentication attempts"},
            headers={"Retry-After": str(wait)},
        )
    response = await call_next(request)
    if response.status_code == 401:
        credential_present = any((
            request.headers.get("authorization", "").strip(),
            request.headers.get("x-api-key", "").strip(),
            request.headers.get("x-agent-key", "").strip(),
            request.headers.get("x-event-read-key", "").strip(),
        ))
        if not credential_present:
            return response
        logger.warning(
            "Authentication denied sub=%s path=%s",
            actor_sub_context.get(),
            request.url.path,
        )
        lockout = auth_rate_limiter.record_failure(client)
        if lockout:
            logger.warning(
                "Auth rate limit triggered client=%s lockout=%ss", client, lockout
            )
    elif response.status_code == 403:
        logger.warning(
            "Authorization denied sub=%s path=%s",
            actor_sub_context.get(),
            request.url.path,
        )
    elif response.status_code < 400:
        auth_rate_limiter.record_success(client)
    return response


@app.middleware("http")
async def protected_resource_rate_limit(request: Request, call_next):
    normalized_path = request.url.path
    if normalized_path.startswith("/api/v1/"):
        normalized_path = "/api/" + normalized_path[len("/api/v1/"):]
    protected = (
        "/api/search",
        "/api/reports",
        "/api/threat-intel",
        "/api/detection/validation",
        "/api/pipeline-validation",
        "/api/detection/pipeline-validation",
    )
    if not normalized_path.startswith(protected):
        return await call_next(request)
    resource = next(path for path in protected if normalized_path.startswith(path))
    identity = client_identity(request)
    limit = 120 if resource == "/api/reports" else 30
    if not resource_rate_allowed(resource, identity, limit=limit):
        return JSONResponse(status_code=429, content={"error":{"code":"rate_limited","message":"Resource rate limit exceeded","request_id":getattr(request.state,"request_id","")}})
    if not acquire_resource_concurrency(resource, identity, max_concurrent=5):
        return JSONResponse(status_code=429, content={"error":{"code":"concurrency_limit_exceeded","message":"Too many concurrent requests","request_id":getattr(request.state,"request_id","")}})
    try:
        return await call_next(request)
    finally:
        release_resource_concurrency(resource, identity)


@app.middleware("http")
async def request_context_and_metrics(request: Request, call_next):
    request_id, trace_id = request_context(request)
    request_token = request_id_context.set(request_id)
    trace_token = trace_id_context.set(trace_id)
    sub_token = actor_sub_context.set("unknown")
    request.state.request_id = request_id
    started = asyncio.get_running_loop().time()
    status_code = 500
    try:
        response = await call_next(request)
        status_code = response.status_code
        response.headers["X-Request-ID"] = request_id
        return response
    finally:
        elapsed = asyncio.get_running_loop().time() - started
        route = request.scope.get("route")
        route_template = getattr(route, "path", "unmatched")
        record_request(request.method, route_template, status_code, elapsed)
        logger.info(
            "HTTP request completed method=%s route=%s status=%s sub=%s duration_ms=%.3f",
            request.method,
            route_template,
            status_code,
            actor_sub_context.get(),
            elapsed * 1000,
        )
        if route_template == "/api/events" and status_code >= 400:
            from .services.metrics import record_ingest

            record_ingest(1, "failure")
        actor_sub_context.reset(sub_token)
        request_id_context.reset(request_token)
        trace_id_context.reset(trace_token)


@app.get("/health")
@app.get("/api/health")
@app.get("/api/v1/health")
def health():
    database_available = False
    try:
        database_available = database.ping_database()
    except Exception:  # noqa: BLE001
        database_available = False
    return {
        "status": "ok",
        "ok": True,
        "ready": database_available,
        "database_available": database_available,
    }


def _health_details() -> dict:
    database_available = False
    try:
        database_available = database.ping_database()
    except Exception:  # noqa: BLE001
        database_available = False

    # TODO: add OpenSearch readiness when the search backend becomes active.
    # Detections keep correlation state in Redis, so it is needed even when the
    # event queue is disabled.
    raw_queue = queue_status()
    redis_available = bool(raw_queue.get("redis_available"))
    dependencies_ready = database_available and redis_available
    response = {
        "ok": True,
        "ready": dependencies_ready,
        "database_available": database_available,
        "redis_available": redis_available,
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
        dead_letter_count = int(raw_queue.get("dead_letter_count", 0) or 0)
        DEAD_LETTERS.set(dead_letter_count)
        queue = {
            "redis_available": redis_available,
            "worker_alive": bool(raw_queue.get("worker_alive")),
            "events_queue_length": int(raw_queue.get("events_queue_length", 0) or 0),
            "dead_letter_count": dead_letter_count,
        }
        response["queue"] = queue
        queue_ready = bool(queue.get("redis_available")) and bool(
            queue.get("worker_alive")
        )
        dependencies_ready = dependencies_ready and queue_ready
        response["ready"] = dependencies_ready
    degraded = []
    for name, url in (
        ("s3", EVIDENCE_S3_ENDPOINT_URL),
        ("oidc", OIDC_JWKS_URL or (f"{OIDC_ISSUER_URL}/protocol/openid-connect/certs" if OIDC_ISSUER_URL else "")),
        ("opensearch", os.getenv("OPENSEARCH_URL", "")),
    ):
        if not url:
            if name != "opensearch":
                degraded.append(name)
            continue
        try:
            with httpx.Client(timeout=1.5) as client:
                http_response = client.get(url.rstrip("/") + ("/" if name == "opensearch" else ""))
                if http_response.status_code >= 500:
                    degraded.append(name)
        except Exception:
            degraded.append(name)
    if degraded:
        response["degraded"] = degraded

    API_READY.set(1 if dependencies_ready else 0)
    return response


@app.get("/api/health/details")
@app.get("/api/v1/health/details")
def health_details(actor: dict = Depends(require_admin)):
    return _health_details()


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

    _health_details()
    if REDIS_EVENT_QUEUE_ENABLED:
        try:
            refresh_queue_metrics(get_event_queue())
        except Exception as exc:
            logger.warning("Queue metrics refresh failed (%s)", type(exc).__name__)
    try:
        # Checked here, not in the scheduler, so a stopped scheduler still shows.
        # Daily maintenance keeps at least two days ahead between runs.
        EVENT_PARTITIONS_MISSING.set(
            len(database.missing_ingested_event_partitions(days_ahead=2))
        )
    except Exception as exc:
        logger.warning("Event partition check failed (%s)", type(exc).__name__)
    body, media_type = render_metrics()
    return Response(content=body, media_type=media_type or CONTENT_TYPE_LATEST)


@app.get("/ready")
@app.get("/api/ready")
@app.get("/api/v1/ready")
def readiness():
    """Report whether required database and queue dependencies are ready."""
    status = _health_details()
    if APP_ENV == "prod" and status["ready"]:
        active_rules = len(enabled_rules(rule_repository.current_environment()))
        if active_rules < MIN_PROD_RULES:
            return JSONResponse(status_code=503, content={"ready": False, "active_rules": active_rules})
    return JSONResponse(
        status_code=200 if status["ready"] else 503,
        content=status,
    )


@app.exception_handler(HTTPException)
async def http_error_response(_request, exc: HTTPException):
    request_id = getattr(_request.state, "request_id", "")
    if isinstance(exc.detail, dict):
        code = str(exc.detail.get("code") or exc.detail.get("error") or "http_error")
        detail = str(exc.detail.get("detail") or exc.detail.get("message") or exc.detail)
        nested_detail = exc.detail.get("detail") if isinstance(exc.detail, dict) else None
        envelope = {"code":code,"message":detail,"request_id":request_id}
        if nested_detail:
            envelope["detail"] = str(nested_detail)
        return JSONResponse(status_code=exc.status_code, content={"error":envelope,"detail":detail}, headers=exc.headers)
    detail = exc.detail if isinstance(exc.detail, str) else str(exc.detail)
    code = {400:"bad_request",401:"unauthorized",403:"forbidden",404:"not_found",409:"conflict",422:"validation_error",429:"rate_limited",503:"service_unavailable"}.get(exc.status_code, "http_error")
    return JSONResponse(status_code=exc.status_code, content={"error":{"code":code,"message":detail,"request_id":request_id}}, headers=exc.headers)


@app.exception_handler(RequestValidationError)
async def validation_error_response(request: Request, exc: RequestValidationError):
    request_id = getattr(request.state, "request_id", "")
    details = []
    for error in exc.errors():
        safe_error = dict(error)
        if "ctx" in safe_error:
            safe_error["ctx"] = {
                str(key): str(value)
                for key, value in safe_error["ctx"].items()
            }
        safe_error["input"] = str(safe_error.get("input")) if safe_error.get("input") is not None else None
        details.append(safe_error)
    primary_message = "Invalid request"
    if details:
        primary_message = str(details[0].get("msg") or primary_message)
    return JSONResponse(status_code=422, content={"error":{"code":"validation_error","message":primary_message,"request_id":request_id,"details":details},"detail":primary_message})


@app.exception_handler(StarletteHTTPException)
async def starlette_error_response(request: Request, exc: StarletteHTTPException):
    request_id = getattr(request.state, "request_id", "")
    message = str(exc.detail)
    return JSONResponse(status_code=exc.status_code, content={"error":{"code":"http_error","message":message,"request_id":request_id},"detail":message})


@app.exception_handler(Exception)
async def unhandled_error_response(request: Request, exc: Exception):
    request_id = getattr(request.state, "request_id", "")
    logger.exception("Unhandled API exception", exc_info=exc)
    return JSONResponse(status_code=500, content={"error":{"code":"internal_error","message":"Internal server error","request_id":request_id}})
