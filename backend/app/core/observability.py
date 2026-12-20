"""Request context, structured logs, and optional tracing/error reporting."""

from __future__ import annotations

import json
import logging
import re
import uuid
from contextvars import ContextVar
from datetime import datetime, timezone

from fastapi import FastAPI

from .config import (
    OTEL_ENABLED,
    OTEL_EXPORTER_OTLP_ENDPOINT,
    OTEL_SERVICE_NAME,
    SENTRY_DSN,
)

request_id_context: ContextVar[str] = ContextVar("request_id", default="-")
trace_id_context: ContextVar[str] = ContextVar("trace_id", default="-")
actor_sub_context: ContextVar[str] = ContextVar("actor_sub", default="unknown")
_TRACEPARENT = re.compile(r"^[\da-fA-F]{2}-([\da-fA-F]{32})-[\da-fA-F]{16}-[\da-fA-F]{2}$")
_SAFE_ID = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_SENSITIVE = re.compile(
    r"(?i)(authorization|cookie|password|secret|token|signature|credential)"
    r"(\s*[:=]\s*|\s+)(bearer\s+)?([^\s,;&]+)"
)
_SIGNED_QUERY = re.compile(
    r"(?i)([?&](?:x-amz-[^=]+|token|signature|credential)=)[^&\s]+"
)


def request_context(request) -> tuple[str, str]:
    proposed = request.headers.get("x-request-id", "")
    request_id = proposed if _SAFE_ID.fullmatch(proposed) else uuid.uuid4().hex
    parent = request.headers.get("traceparent", "")
    match = _TRACEPARENT.fullmatch(parent)
    trace_id = match.group(1).lower() if match else "-"
    return request_id, trace_id


class JsonLogFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        message = _SIGNED_QUERY.sub(r"\1[REDACTED]", record.getMessage())
        message = _SENSITIVE.sub(r"\1\2[REDACTED]", message)
        document = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": message,
            "request_id": request_id_context.get(),
            "trace_id": trace_id_context.get(),
        }
        if record.exc_info:
            document["exception_type"] = record.exc_info[0].__name__
        return json.dumps(document, ensure_ascii=True)


def configure_json_logging() -> None:
    root = logging.getLogger()
    if not root.handlers:
        root.addHandler(logging.StreamHandler())
    for handler in root.handlers:
        handler.setFormatter(JsonLogFormatter())
    root.setLevel(logging.INFO)
    for logger_name in ("uvicorn", "uvicorn.error"):
        for handler in logging.getLogger(logger_name).handlers:
            handler.setFormatter(JsonLogFormatter())
    logging.getLogger("uvicorn.access").disabled = True
    logging.getLogger("httpx").setLevel(logging.WARNING)


def _scrub_sentry_event(event, _hint):
    event.pop("request", None)
    event.pop("user", None)
    sensitive = re.compile(
        r"(?i)(authorization|cookie|header|password|secret|token|credential|"
        r"signed.?url|body|data|payload)"
    )

    def scrub(value):
        if isinstance(value, dict):
            return {
                key: scrub(item)
                for key, item in value.items()
                if not sensitive.search(str(key))
            }
        if isinstance(value, list):
            return [scrub(item) for item in value]
        if isinstance(value, str):
            return _SIGNED_QUERY.sub(r"\1[REDACTED]", value)
        return value

    return scrub(event)


def configure_optional_observability(app: FastAPI) -> None:
    if SENTRY_DSN:
        try:
            import sentry_sdk
        except ImportError as exc:
            raise RuntimeError(
                "Install the observability extra to enable SENTRY_DSN"
            ) from exc
        sentry_sdk.init(
            dsn=SENTRY_DSN,
            send_default_pii=False,
            before_send=_scrub_sentry_event,
        )

    if OTEL_ENABLED:
        try:
            from opentelemetry import trace
            from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import (
                OTLPSpanExporter,
            )
            from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
            from opentelemetry.sdk.resources import Resource
            from opentelemetry.sdk.trace import TracerProvider
            from opentelemetry.sdk.trace.export import BatchSpanProcessor
        except ImportError as exc:
            raise RuntimeError(
                "Install the observability extra to enable OpenTelemetry"
            ) from exc
        provider = TracerProvider(
            resource=Resource.create({"service.name": OTEL_SERVICE_NAME})
        )
        provider.add_span_processor(
            BatchSpanProcessor(
                OTLPSpanExporter(
                    endpoint=OTEL_EXPORTER_OTLP_ENDPOINT,
                    insecure=OTEL_EXPORTER_OTLP_ENDPOINT.startswith("http://"),
                )
            )
        )
        trace.set_tracer_provider(provider)
        FastAPIInstrumentor.instrument_app(app)
