"""Redis Streams setup for MATEKK CYBERCORE backend queues.

This module provides a small, reusable Redis Streams layer for the backend's
asynchronous work queues (event ingestion, detection processing, alert
fan-out, and background tasks). It supports:

* durable streams with optional consumer groups,
* JSON serialization for arbitrary Python payloads,
* acknowledgements, retries, and dead-letter streams,
* sync and async Redis clients,
* sensible defaults driven by environment variables.

Usage example::

    from app.queue.redis_stream import get_redis_client, RedisStreamQueue

    client = get_redis_client()  # or pass a fakeredis.FakeRedis() in tests
    queue = RedisStreamQueue("events", client=client)
    queue.ensure_group("matekk-consumers")
    message_id = queue.publish({"agent_id": "endpoint-001", "events": [...]})
    messages = queue.consume(group="matekk-consumers", consumer="worker-1", count=10)
    for message in messages:
        try:
            handle(message.payload)
            queue.ack("matekk-consumers", message.id)
        except Exception as exc:  # noqa: BLE001
            queue.handle_failure(message, exc, group="matekk-consumers")

The module is intentionally transport-focused: it does not import the FastAPI
application or the detection engine, so it can be used from workers, tests,
and request handlers alike.
"""

from __future__ import annotations

import json
import hashlib
import logging
import os
import base64
import zlib
import time
import socket
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Mapping, Sequence

logger = logging.getLogger(__name__)
_COMPRESSED_PAYLOAD_PREFIX = "__MATEKK_ZLIB1__:"
_PAYLOAD_COMPRESSION_THRESHOLD = 1024

try:  # pragma: no cover - import guard for optional dependency
    import redis
except ImportError as exc:  # pragma: no cover
    raise ImportError(
        "The 'redis' package is required for app.queue.redis_stream. "
        "Install it with 'python -m pip install redis'."
    ) from exc

from redis import exceptions as redis_exceptions
from sqlalchemy import exc as sqlalchemy_exc

try:
    from redis.exceptions import ResponseError as RedisResponseError
except Exception:  # noqa: BLE001, pragma: no cover
    RedisResponseError = Exception  # type: ignore[misc,assignment]

try:  # Optional async client support; redis.asyncio ships with redis>=4.2
    import redis.asyncio as redis_async
except ImportError:  # pragma: no cover
    redis_async = None  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

STREAM_PREFIX = os.getenv("REDIS_STREAM_PREFIX", "matekk")
DEFAULT_REDIS_URL = os.getenv("REDIS_URL", "")
DEFAULT_REDIS_HOST = os.getenv("REDIS_HOST", "localhost")
DEFAULT_REDIS_PORT = int(os.getenv("REDIS_PORT", "6379"))
DEFAULT_REDIS_DB = int(os.getenv("REDIS_DB", "0"))
DEFAULT_REDIS_PASSWORD = os.getenv("REDIS_PASSWORD") or None
DEFAULT_REDIS_USERNAME = os.getenv("REDIS_USERNAME") or None
DEFAULT_REDIS_TLS = os.getenv("REDIS_TLS", "false").strip().lower() in {"1", "true", "yes", "on"}
DEFAULT_REDIS_SSL_CERT_REQS = os.getenv("REDIS_SSL_CERT_REQS", "required")
DEFAULT_REDIS_CA_CERTS = os.getenv("REDIS_CA_CERTS") or None
DEFAULT_REDIS_CERTFILE = os.getenv("REDIS_CERTFILE") or None
DEFAULT_REDIS_KEYFILE = os.getenv("REDIS_KEYFILE") or None
DEFAULT_REDIS_MAX_CONNECTIONS = int(os.getenv("REDIS_MAX_CONNECTIONS", "0")) or None

# Reuse one sync client and its connection pool throughout the API process.
# Creating a fresh Redis client for every HTTP request causes unnecessary TLS
# handshakes and can exhaust the low connection limits on managed/free tiers.
_sync_client: Any = None
_sync_client_lock = threading.Lock()

DEFAULT_CONSUMER_GROUP = os.getenv("REDIS_CONSUMER_GROUP", "matekk-consumers")
DEFAULT_CONSUMER_NAME = os.getenv(
    "REDIS_CONSUMER_NAME", f"{socket.gethostname()}-{os.getpid()}"
)
DEFAULT_MAXLEN = int(os.getenv("REDIS_STREAM_MAXLEN", "1000"))
DEFAULT_BLOCK_MS = int(os.getenv("REDIS_BLOCK_MS", "1000"))
DEFAULT_MAX_RETRIES = int(os.getenv("REDIS_MAX_RETRIES", "3"))
# Temporary failures wait 1, 2, 4, 8 and then 15 minutes between attempts, so the
# default allows about an hour before a message is dead-lettered. Time during which
# Redis or the database is unreachable uses up no attempts.
DEFAULT_TRANSIENT_MAX_RETRIES = int(os.getenv("REDIS_TRANSIENT_MAX_RETRIES", "8"))
TRANSIENT_RETRY_BASE_SECONDS = 60
TRANSIENT_RETRY_MAX_SECONDS = 900
OUTAGE_RETRY_MAX_SECONDS = 30
PENDING_RECOVERY_IDLE_MS = 60000
DEFAULT_DLQ_SUFFIX = os.getenv("REDIS_DLQ_SUFFIX", ":dlq")
WORKER_HEARTBEAT_TTL_SECONDS = 60
WORKER_HEARTBEAT_REFRESH_INTERVAL_SECONDS = 15
REDIS_EVENT_QUEUE_ENABLED = os.getenv(
    "REDIS_EVENT_QUEUE_ENABLED", "false"
).strip().lower() in {"1", "true", "yes", "on"}
EVENT_QUEUE_WORKER_ENABLED = os.getenv(
    "EVENT_QUEUE_WORKER_ENABLED", "true"
).strip().lower() in {"1", "true", "yes", "on"}
EVENT_QUEUE_SHARD_COUNT = int(os.getenv("EVENT_QUEUE_SHARD_COUNT", "1"))
EVENT_QUEUE_SHARD_INDEX = int(os.getenv("EVENT_QUEUE_SHARD_INDEX", "0"))
if EVENT_QUEUE_SHARD_COUNT < 1:
    raise ValueError("EVENT_QUEUE_SHARD_COUNT must be at least 1")
if not 0 <= EVENT_QUEUE_SHARD_INDEX < EVENT_QUEUE_SHARD_COUNT:
    raise ValueError("EVENT_QUEUE_SHARD_INDEX must be within the configured shard count")

# Logical queue name -> concrete Redis stream key. Add entries here as new
# backend queues are introduced.
STREAMS: dict[str, str] = {
    "events": f"{STREAM_PREFIX}:events",
    "alerts": f"{STREAM_PREFIX}:alerts",
    "normalized_events": f"{STREAM_PREFIX}:normalized_events",
    "detections": f"{STREAM_PREFIX}:detections",
    "tasks": f"{STREAM_PREFIX}:tasks",
    "dead_letters": f"{STREAM_PREFIX}:dead_letters",
}


def resolve_stream_name(name: str) -> str:
    """Resolve a logical queue name to its concrete Redis stream key."""
    return STREAMS.get(name, name)


def get_redis_url() -> str:
    """Return the configured Redis URL, building one from host/port if needed."""
    if DEFAULT_REDIS_URL:
        return DEFAULT_REDIS_URL
    auth = ""
    if DEFAULT_REDIS_USERNAME and DEFAULT_REDIS_PASSWORD:
        auth = f"{DEFAULT_REDIS_USERNAME}:{DEFAULT_REDIS_PASSWORD}@"
    elif DEFAULT_REDIS_PASSWORD:
        auth = f":{DEFAULT_REDIS_PASSWORD}@"
    return f"redis://{auth}{DEFAULT_REDIS_HOST}:{DEFAULT_REDIS_PORT}/{DEFAULT_REDIS_DB}"


def _redis_tls_kwargs(url: str) -> dict[str, Any]:
    kwargs: dict[str, Any] = {}
    use_tls = DEFAULT_REDIS_TLS or url.startswith("rediss://")
    if use_tls:
        kwargs["ssl"] = True
        kwargs["ssl_cert_reqs"] = DEFAULT_REDIS_SSL_CERT_REQS
        if DEFAULT_REDIS_CA_CERTS:
            kwargs["ssl_ca_certs"] = DEFAULT_REDIS_CA_CERTS
        if DEFAULT_REDIS_CERTFILE:
            kwargs["ssl_certfile"] = DEFAULT_REDIS_CERTFILE
        if DEFAULT_REDIS_KEYFILE:
            kwargs["ssl_keyfile"] = DEFAULT_REDIS_KEYFILE
    if DEFAULT_REDIS_MAX_CONNECTIONS:
        kwargs["max_connections"] = DEFAULT_REDIS_MAX_CONNECTIONS
    kwargs.setdefault("socket_connect_timeout", 2)
    kwargs.setdefault("socket_timeout", 2)
    kwargs.setdefault("retry_on_timeout", False)
    return kwargs


def get_redis_client(
    url: str | None = None,
    *,
    decode_responses: bool = True,
    **kwargs: Any,
) -> "redis.Redis":
    """Return the shared sync client, or create an isolated custom client.

    The default client is shared so API requests, health checks, and the queue
    worker reuse one connection pool. Passing an explicit URL or options
    returns a separate client for callers that need custom connection settings.
    """
    global _sync_client

    target = url or get_redis_url()
    if url is not None or kwargs or not decode_responses:
        return redis.Redis.from_url(
            target, decode_responses=decode_responses, **_redis_tls_kwargs(target), **kwargs
        )

    if _sync_client is None:
        with _sync_client_lock:
            if _sync_client is None:
                _sync_client = redis.Redis.from_url(
                    target,
                    decode_responses=decode_responses,
                    **_redis_tls_kwargs(target),
                )
    return _sync_client


def get_async_redis_client(
    url: str | None = None,
    *,
    decode_responses: bool = True,
    **kwargs: Any,
) -> Any:
    """Create an async Redis client from configuration or an explicit URL."""
    if redis_async is None:  # pragma: no cover
        raise RuntimeError("redis.asyncio is not available in this redis version")
    target = url or get_redis_url()
    return redis_async.Redis.from_url(
        target, decode_responses=decode_responses, **_redis_tls_kwargs(target), **kwargs
    )


def ping_redis(client: Any = None) -> bool:
    """Return True when the Redis server responds to PING."""
    client = client or get_redis_client()
    last_error: Exception | None = None
    for _ in range(3):
        try:
            if client.ping():
                return True
            last_error = RuntimeError("PING returned false")
        except Exception as exc:  # noqa: BLE001
            last_error = exc
        time.sleep(0.2)
    if last_error is not None:
        # Log the exception type without echoing connection details or credentials.
        logger.warning("Redis PING failed after retries (%s)", type(last_error).__name__)
    return False


_OUTAGE_ERRORS = (
    ConnectionError,
    TimeoutError,
    redis_exceptions.ConnectionError,
    redis_exceptions.TimeoutError,
    redis_exceptions.ReadOnlyError,
    redis_exceptions.OutOfMemoryError,
    sqlalchemy_exc.OperationalError,
    sqlalchemy_exc.InterfaceError,
    sqlalchemy_exc.TimeoutError,
)


def is_outage_error(error: BaseException | None) -> bool:
    """Return True when Redis or the database failed, rather than the event data."""
    while error is not None:
        if isinstance(error, _OUTAGE_ERRORS) or getattr(
            error, "connection_invalidated", False
        ):
            return True
        error = error.__cause__
    return False


def _redis_available(client: Any) -> bool:
    try:
        return bool(client.ping())
    except Exception:  # noqa: BLE001
        return False


def _dependencies_available(client: Any) -> bool:
    from app.repositories import database

    return _redis_available(client) and database.ping_database()


def _pause(stop_event: Any, seconds: float) -> None:
    if stop_event is not None:
        stop_event.wait(seconds)
    else:
        time.sleep(seconds)


def _is_stopping(stop_event: Any) -> bool:
    return stop_event is not None and stop_event.is_set()


def _wait_until_available(
    client: Any, stop_event: Any, available: Callable[[Any], bool]
) -> None:
    """Hold the worker until ``available`` succeeds or the worker is stopped."""
    delay = min(1.0, OUTAGE_RETRY_MAX_SECONDS)
    if _is_stopping(stop_event) or available(client):
        return
    logger.warning("Event worker paused: Redis or the database is unavailable")
    while not _is_stopping(stop_event):
        _pause(stop_event, delay)
        if available(client):
            logger.info("Event worker resumed: Redis and the database are available")
            return
        delay = min(delay * 2, OUTAGE_RETRY_MAX_SECONDS)


def queue_status(client: Any = None) -> dict[str, Any]:
    """Return a small status payload for health checks."""
    client = client or get_redis_client()
    status: dict[str, Any] = {"redis_available": False}
    try:
        status["redis_available"] = bool(client.ping())
    except Exception as exc:  # noqa: BLE001
        status["error"] = str(exc)
        return status

    try:
        shard_names = event_queue_stream_names()
        status["events_queue_length"] = sum(
            RedisStream(name, client=client).length() for name in shard_names
        )
        status["dead_letter_count"] = sum(dead_letter_counts(client).values())
    except Exception as exc:  # noqa: BLE001
        status["events_queue_error"] = str(exc)

    try:
        heartbeat_keys = (
            [f"{STREAM_PREFIX}:worker:heartbeat"]
            if EVENT_QUEUE_SHARD_COUNT == 1
            else [
                f"{STREAM_PREFIX}:worker:heartbeat:{index}"
                for index in range(EVENT_QUEUE_SHARD_COUNT)
            ]
        )
        heartbeats = [client.get(key) for key in heartbeat_keys]
        status["worker_heartbeats"] = heartbeats
        status["worker_heartbeat"] = heartbeats[0] if len(heartbeats) == 1 else None
        status["worker_alive"] = all(heartbeat is not None for heartbeat in heartbeats)
    except Exception as exc:  # noqa: BLE001
        status["worker_heartbeat_error"] = str(exc)
    return status


# ---------------------------------------------------------------------------
# Serialization helpers
# ---------------------------------------------------------------------------


def _to_redis_value(value: Any) -> str:
    """Convert a Python value into a Redis stream field value (string)."""
    if value is None:
        return ""
    if isinstance(value, (str, int, float, bool)):
        if isinstance(value, bool):
            return "1" if value else "0"
        return str(value)
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    try:
        return json.dumps(value, default=str, ensure_ascii=False)
    except (TypeError, ValueError):
        return str(value)


def _parse_scalar(value: Any) -> Any:
    """Best-effort JSON decoding of a single stream field value."""
    if not isinstance(value, str):
        return value
    text = value.strip()
    if not text:
        return value
    if text[0] in "{[\"":
        try:
            return json.loads(text)
        except (json.JSONDecodeError, ValueError):
            return value
    if text.lower() in {"true", "false"}:
        return text.lower() == "true"
    return value


def _parse_fields(fields: Mapping[str, Any] | None) -> dict[str, Any]:
    """Decode a Redis stream field mapping into a friendlier Python dict."""
    if not fields:
        return {}
    result: dict[str, Any] = {}
    for key, value in fields.items():
        key = key.decode("utf-8", errors="replace") if isinstance(key, (bytes, bytearray)) else str(key)
        if isinstance(value, (bytes, bytearray)):
            value = value.decode("utf-8", errors="replace")
        result[key] = _parse_scalar(value)
    return result


def _stream_id_key(value: Any) -> tuple[int, int] | None:
    """Parse a Redis stream ID for numeric ordering."""
    if isinstance(value, (bytes, bytearray)):
        value = value.decode("utf-8", errors="replace")
    try:
        major, minor = str(value).split("-", 1)
        return int(major), int(minor)
    except (TypeError, ValueError):
        return None


def _serialize_payload(payload: Any) -> str:
    if isinstance(payload, str):
        # Keep strings as-is when they are already JSON, otherwise encode.
        try:
            json.loads(payload)
            serialized = payload
        except (json.JSONDecodeError, ValueError):
            serialized = json.dumps(payload, ensure_ascii=False)
    else:
        serialized = json.dumps(payload, default=str, ensure_ascii=False)

    encoded = serialized.encode("utf-8")
    if len(encoded) < _PAYLOAD_COMPRESSION_THRESHOLD:
        return serialized
    compressed = base64.b64encode(zlib.compress(encoded)).decode("ascii")
    result = f"{_COMPRESSED_PAYLOAD_PREFIX}{compressed}"
    return result if len(result) < len(serialized) else serialized


def _deserialize_payload(payload: Any) -> Any:
    if not isinstance(payload, str) or not payload.startswith(_COMPRESSED_PAYLOAD_PREFIX):
        return payload
    compressed = base64.b64decode(
        payload[len(_COMPRESSED_PAYLOAD_PREFIX):],
        validate=True,
    )
    serialized = zlib.decompress(compressed).decode("utf-8")
    return json.loads(serialized)


# ---------------------------------------------------------------------------
# Message type
# ---------------------------------------------------------------------------


@dataclass
class StreamMessage(dict):
    """A decoded Redis Stream entry.

    It behaves like a dict (keys: ``id``, ``stream``, ``fields``, ``payload``,
    ``data``) while also exposing those values as attributes, so callers can
    use either ``message["id"]`` or ``message.id``.
    """

    id: str
    stream: str
    fields: dict[str, Any] = field(default_factory=dict)
    payload: Any = None
    data: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.fields:
            self.fields = {}
        if not self.data:
            self.data = _parse_fields(self.fields)
        if self.payload is None and "payload" in self.data:
            self.payload = self.data["payload"]
        self.payload = _deserialize_payload(self.payload)
        # Keep dict view in sync.
        dict.__init__(
            self,
            id=self.id,
            stream=self.stream,
            fields=self.fields,
            payload=self.payload,
            data=self.data,
        )

    def __getitem__(self, key: str) -> Any:  # type: ignore[override]
        if key in {"id", "stream", "fields", "payload", "data"}:
            return getattr(self, key)
        return self.fields.get(key)

    def get(self, key: str, default: Any = None) -> Any:  # type: ignore[override]
        if key in {"id", "stream", "fields", "payload", "data"}:
            value = getattr(self, key, default)
            return default if value is None and key not in ("payload",) else value
        return self.fields.get(key, default)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "stream": self.stream,
            "fields": self.fields,
            "payload": self.payload,
            "data": self.data,
        }


def _decode_entry(stream: str, entry: tuple[Any, Any]) -> StreamMessage:
    message_id, fields = entry
    message_id = (
        message_id.decode("utf-8", errors="replace")
        if isinstance(message_id, (bytes, bytearray))
        else str(message_id)
    )
    parsed_fields = _parse_fields(fields)
    payload = parsed_fields.get("payload")
    return StreamMessage(
        id=message_id,
        stream=stream,
        fields=parsed_fields,
        payload=payload,
        data=parsed_fields,
    )


def _decode_xread_result(result: Any) -> list[StreamMessage]:
    messages: list[StreamMessage] = []
    if not result:
        return messages
    for stream_name, entries in result:
        stream = (
            stream_name.decode("utf-8", errors="replace")
            if isinstance(stream_name, (bytes, bytearray))
            else str(stream_name)
        )
        for entry in entries or []:
            messages.append(_decode_entry(stream, entry))
    return messages


# ---------------------------------------------------------------------------
# Sync stream
# ---------------------------------------------------------------------------


class RedisStream:
    """Low-level wrapper around a single Redis Stream."""

    def __init__(
        self,
        name: str,
        client: Any = None,
        *,
        maxlen: int | None = None,
        approximate: bool = True,
    ) -> None:
        self.name = name
        self.client = client or get_redis_client()
        self.maxlen = maxlen if maxlen is not None else DEFAULT_MAXLEN
        self.approximate = approximate

    # -- metadata -----------------------------------------------------------
    def exists(self) -> bool:
        try:
            return bool(self.client.exists(self.name))
        except Exception:  # noqa: BLE001
            return False

    def length(self) -> int:
        try:
            return int(self.client.xlen(self.name))
        except Exception:  # noqa: BLE001
            return 0

    def info(self) -> dict[str, Any]:
        try:
            raw = self.client.xinfo_stream(self.name)
            return _parse_fields(raw) if isinstance(raw, Mapping) else dict(raw or {})
        except Exception as exc:  # noqa: BLE001
            return {"error": str(exc)}

    def delete(self, *message_ids: str) -> int:
        if not message_ids:
            return 0
        try:
            return int(self.client.xdel(self.name, *message_ids))
        except Exception:  # noqa: BLE001
            return 0

    def trim(
        self,
        maxlen: int | None = None,
        *,
        approximate: bool | None = None,
        minid: str | None = None,
    ) -> int:
        try:
            if minid is not None:
                return int(
                    self.client.xtrim(self.name, minid=minid, approximate=approximate)
                )
            return int(
                self.client.xtrim(
                    self.name,
                    maxlen=maxlen if maxlen is not None else self.maxlen,
                    approximate=self.approximate if approximate is None else approximate,
                )
            )
        except Exception:  # noqa: BLE001
            return 0

    def safe_trim(
        self,
        maxlen: int | None = None,
        *,
        group: str | None = None,
        approximate: bool | None = None,
    ) -> None:
        """Trim only records already passed by every consumer group.

        If group metadata is absent or cannot be read, do not trim. The length
        is advisory; retaining unread events takes precedence over the cap.
        """
        approx = self.approximate if approximate is None else approximate
        try:
            groups = self.client.xinfo_groups(self.name)
        except Exception:  # noqa: BLE001
            return
        if not groups:
            return

        boundaries: list[tuple[int, int]] = []
        for raw_group in groups:
            meta = _parse_fields(raw_group) if isinstance(raw_group, Mapping) else {}
            name = meta.get("name")
            cursor = _stream_id_key(meta.get("last-delivered-id"))
            if not name or cursor is None:
                return
            try:
                raw_pending = self.client.xpending(self.name, str(name))
            except Exception:  # noqa: BLE001
                return

            pending = _parse_fields(raw_pending) if isinstance(raw_pending, Mapping) else {}
            pending_id = _stream_id_key(pending.get("min"))
            if pending_id is None and isinstance(raw_pending, Sequence) and not isinstance(
                raw_pending, (str, bytes, bytearray)
            ) and len(raw_pending) > 1:
                pending_id = _stream_id_key(raw_pending[1])
            boundaries.append(min(cursor, pending_id) if pending_id else cursor)

        if not boundaries:
            return
        trim_before = min(boundaries)
        if trim_before == (0, 0):
            return
        try:
            # MINID removes IDs below the boundary, keeping unread records.
            self.client.xtrim(
                self.name,
                minid=f"{trim_before[0]}-{trim_before[1]}",
                approximate=approx,
            )
        except Exception:  # noqa: BLE001
            return

    def delete_consumed(self, group: str, message_ids: Sequence[str]) -> None:
        """Delete finished entries that :meth:`safe_trim` cannot reach.

        Trimming stops at the oldest pending entry, so one message waiting for a
        retry would otherwise keep every later entry and fill the queue.
        """
        if not message_ids:
            return
        try:
            if len(self.client.xinfo_groups(self.name)) != 1:
                return
            if self.pending_range(group, count=1):
                self.client.xdel(self.name, *message_ids)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Consumed queue entries not deleted (%s)", type(exc).__name__)

    # -- producer -----------------------------------------------------------
    def add(
        self,
        fields: Mapping[str, Any],
        *,
        id: str = "*",
        maxlen: int | None = None,
        approximate: bool | None = None,
        nomkstream: bool = False,
        trim: bool = False,
    ) -> str:
        payload = {str(k): _to_redis_value(v) for k, v in (fields or {}).items()}
        if not payload:
            payload = {"payload": "{}"}
        message_id = self.client.xadd(self.name, payload, id=id, nomkstream=nomkstream)
        decoded = (
            message_id.decode("utf-8", errors="replace")
            if isinstance(message_id, (bytes, bytearray))
            else str(message_id)
        )
        if trim:
            self.safe_trim(maxlen=maxlen, group=None, approximate=approximate)
        return decoded

    # -- consumer (plain) ---------------------------------------------------
    def read(
        self,
        *,
        count: int = 10,
        block: int = 0,
        last_id: str = "0-0",
    ) -> list[StreamMessage]:
        try:
            result = self.client.xread(
                {self.name: last_id}, count=count, block=None if block == 0 else block
            )
        except Exception:  # noqa: BLE001
            return []
        return _decode_xread_result(result)

    # -- consumer groups ----------------------------------------------------
    def create_group(
        self,
        group: str,
        *,
        id: str = "$",
        mkstream: bool = True,
    ) -> bool:
        try:
            self.client.xgroup_create(self.name, group, id=id, mkstream=mkstream)
            return True
        except RedisResponseError as exc:
            if "BUSYGROUP" in str(exc).upper():
                return False
            raise
        except (redis_exceptions.ConnectionError, redis_exceptions.TimeoutError):
            # The group may not exist. Hiding that would leave a stream unread.
            raise
        except Exception:  # noqa: BLE001
            return False

    def destroy_group(self, group: str) -> bool:
        try:
            self.client.xgroup_destroy(self.name, group)
            return True
        except Exception:  # noqa: BLE001
            return False

    def read_group(
        self,
        group: str,
        consumer: str,
        *,
        count: int = 10,
        block: int = 0,
        noack: bool = False,
        last_id: str = ">",
        raise_errors: bool = False,
    ) -> list[StreamMessage]:
        try:
            result = self.client.xreadgroup(
                group,
                consumer,
                {self.name: last_id},
                count=count,
                block=None if block == 0 else block,
                noack=noack,
            )
        except Exception:  # noqa: BLE001
            if raise_errors:
                raise
            return []
        return _decode_xread_result(result)

    def ack(self, group: str, *message_ids: str) -> int:
        if not message_ids:
            return 0
        try:
            return int(self.client.xack(self.name, group, *message_ids))
        except Exception:  # noqa: BLE001
            return 0

    def pending(self, group: str) -> Any:
        try:
            return self.client.xpending(self.name, group)
        except Exception:  # noqa: BLE001
            return None

    def pending_range(
        self,
        group: str,
        *,
        min_id: str = "-",
        max_id: str = "+",
        count: int = 10,
        consumer: str | None = None,
    ) -> list[dict[str, Any]]:
        try:
            if consumer is not None:
                raw = self.client.xpending_range(
                    self.name, group, min_id, max_id, count, consumername=consumer
                )
            else:
                raw = self.client.xpending_range(self.name, group, min_id, max_id, count)
        except Exception:  # noqa: BLE001
            return []
        result: list[dict[str, Any]] = []
        for item in raw or []:
            if isinstance(item, Mapping):
                result.append(dict(item))
            elif isinstance(item, Sequence) and not isinstance(item, (str, bytes)):
                result.append(
                    {
                        "message_id": item[0] if len(item) > 0 else None,
                        "consumer": item[1] if len(item) > 1 else None,
                        "idle_ms": item[2] if len(item) > 2 else None,
                        "delivery_count": item[3] if len(item) > 3 else None,
                    }
                )
            else:
                result.append({"raw": item})
        return result

    def claim(
        self,
        group: str,
        consumer: str,
        min_idle_time: int,
        *message_ids: str,
        idle: int | None = None,
        retrycount: int | None = None,
        force: bool = False,
        justid: bool = False,
    ) -> list[StreamMessage]:
        if not message_ids:
            return []
        try:
            result = self.client.xclaim(
                self.name,
                group,
                consumer,
                min_idle_time,
                message_ids,
                idle=idle,
                time=None,
                retrycount=retrycount,
                force=force,
                justid=justid,
            )
        except Exception:  # noqa: BLE001
            return []
        # xclaim returns entries similar to xread; normalize.
        if isinstance(result, Sequence) and result and isinstance(result[0], tuple):
            return [_decode_entry(self.name, entry) for entry in result]
        return []

    def auto_claim(
        self,
        group: str,
        consumer: str,
        min_idle_time: int,
        start_id: str = "0-0",
        *,
        count: int = 10,
    ) -> tuple[str, list[StreamMessage]]:
        try:
            result = self.client.xautoclaim(
                self.name, group, consumer, min_idle_time, start_id, count=count
            )
            if isinstance(result, Sequence) and len(result) >= 2:
                next_id, entries = result[0], result[1]
            else:
                next_id, entries = start_id, []
        except Exception:  # noqa: BLE001
            return start_id, []
        next_id = (
            next_id.decode("utf-8", errors="replace")
            if isinstance(next_id, (bytes, bytearray))
            else str(next_id)
        )
        messages = [_decode_entry(self.name, entry) for entry in (entries or [])]
        return next_id, messages

    def recover_pending(
        self,
        group: str,
        consumer: str,
        *,
        min_idle_time: int = 60000,
        count: int = 10,
        start_id: str = "0-0",
    ) -> tuple[str, list[StreamMessage]]:
        """Reclaim stale pending messages for ``consumer``.

        Thin wrapper around :meth:`auto_claim` with a clearer name for queue
        recovery use cases.
        """
        return self.auto_claim(group, consumer, min_idle_time, start_id, count=count)


# ---------------------------------------------------------------------------
# High-level queue
# ---------------------------------------------------------------------------


# Fields that only describe why and when a message failed.
_DEAD_LETTER_FIELDS = frozenset({
    "dead_letter_reason", "dead_lettered_at", "original_stream", "original_id",
    "last_error", "retried_at",
})


class RedisStreamQueue:
    """A higher-level queue built on top of :class:`RedisStream`.

    ``name`` may be either a logical queue name (resolved through
    :data:`STREAMS`) or an arbitrary stream key.
    """

    def __init__(
        self,
        name: str,
        client: Any = None,
        *,
        group: str | None = None,
        consumer: str | None = None,
        maxlen: int | None = None,
        max_retries: int | None = None,
        dlq_suffix: str | None = None,
        dlq_name: str | None = None,
        transient_max_retries: int | None = None,
    ) -> None:
        self.transient_max_retries = (
            DEFAULT_TRANSIENT_MAX_RETRIES
            if transient_max_retries is None
            else transient_max_retries
        )
        self.logical_name = name
        self.name = resolve_stream_name(name)
        self.client = client or get_redis_client()
        self.stream = RedisStream(self.name, client=self.client, maxlen=maxlen)
        self.group = group
        self.consumer = consumer or DEFAULT_CONSUMER_NAME
        self.maxlen = maxlen if maxlen is not None else DEFAULT_MAXLEN
        self.max_retries = max_retries if max_retries is not None else DEFAULT_MAX_RETRIES
        self.dlq_suffix = dlq_suffix if dlq_suffix is not None else DEFAULT_DLQ_SUFFIX
        self.dlq_name = dlq_name or f"{self.name}{self.dlq_suffix}"
        self.dlq_stream = RedisStream(self.dlq_name, client=self.client, maxlen=self.maxlen)
        self._last_id: str = "0-0"
        # Groups already known to exist for this queue instance. Re-issuing
        # XGROUP CREATE on every read produces a stream of BUSYGROUP errors.
        self._ensured_groups: set[str] = set()

    # -- properties / helpers ----------------------------------------------
    @property
    def dlq(self) -> RedisStream:
        return self.dlq_stream

    def ensure_group(self, group: str | None = None, *, start_id: str = "$") -> bool:
        group = group or self.group
        if group is None:
            raise ValueError("a consumer group name is required")
        self.group = group
        created = self.stream.create_group(group, id=start_id, mkstream=True)
        self._ensured_groups.add(group)
        return created

    def ensure_dlq_group(self, group: str | None = None, *, start_id: str = "$") -> bool:
        group = group or self.group
        if group is None:
            raise ValueError("a consumer group name is required")
        return self.dlq_stream.create_group(group, id=start_id, mkstream=True)

    # -- producer ----------------------------------------------------------
    def _message_fields(self, payload: Any, fields: Mapping[str, Any]) -> dict[str, Any]:
        data: dict[str, Any] = {}
        if payload is not None:
            data["payload"] = _serialize_payload(payload)
        for key, value in fields.items():
            data[key] = value
        data.setdefault("created_at", datetime.now(timezone.utc).isoformat())
        data.setdefault("attempts", "0")
        data.setdefault("source", self.logical_name)
        # Retried copies keep this stable ID even though Redis assigns each
        # append a fresh stream entry ID.
        data.setdefault("_queue_job_id", str(uuid.uuid4()))
        return data

    @staticmethod
    def _write_with_retry(write: Callable[[], Any]) -> Any:
        """Run ``write`` up to three times.

        Redis may apply a write and lose the reply. The repeated entry carries the
        same job ID, so the worker processes it once.
        """
        for remaining in (2, 1, 0):
            try:
                return write()
            except (redis_exceptions.ConnectionError, redis_exceptions.TimeoutError):
                if not remaining:
                    raise
                time.sleep(0.2)

    def publish(
        self,
        payload: Any = None,
        *,
        id: str = "*",
        maxlen: int | None = None,
        **fields: Any,
    ) -> str:
        data = self._message_fields(payload, fields)
        # Do not trim automatically: trimming unread backlog can lose events.
        # Capacity is enforced by callers (API) and retention is explicit.
        return self._write_with_retry(
            lambda: self.stream.add(data, id=id, maxlen=None, trim=False)
        )

    def publish_all(self, payloads: Sequence[Any], **fields: Any) -> list[str]:
        """Publish several messages together: either all are queued or none are."""
        entries = [
            {
                key: _to_redis_value(value)
                for key, value in self._message_fields(payload, fields).items()
            }
            for payload in payloads
        ]

        def write() -> list[Any]:
            with self.client.pipeline(transaction=True) as pipe:
                for entry in entries:
                    pipe.xadd(self.name, entry)
                return pipe.execute()

        return [
            message_id.decode("utf-8") if isinstance(message_id, bytes) else str(message_id)
            for message_id in self._write_with_retry(write)
        ]

    def enqueue(self, *args: Any, **kwargs: Any) -> str:
        return self.publish(*args, **kwargs)

    def publish_many(self, payloads: Iterable[Any], **common_fields: Any) -> list[str]:
        ids: list[str] = []
        for payload in payloads:
            ids.append(self.publish(payload, **common_fields))
        return ids

    def publish_raw(self, fields: Mapping[str, Any], **kwargs: Any) -> str:
        return self.stream.add(dict(fields), **kwargs)

    # -- consumer ----------------------------------------------------------
    def consume(
        self,
        *,
        group: str | None = None,
        consumer: str | None = None,
        count: int = 10,
        block_ms: int | None = None,
        noack: bool = False,
        last_id: str | None = None,
        raise_errors: bool = False,
    ) -> list[StreamMessage]:
        """Read new messages.

        A failed group read returns an empty list, or raises if ``raise_errors``
        is set, so that a worker can tell an idle queue from a lost one.
        """
        group = group or self.group
        consumer = consumer or self.consumer
        if block_ms is None:
            block_ms = DEFAULT_BLOCK_MS

        if group is None:
            lid = last_id or self._last_id
            messages = self.stream.read(count=count, block=block_ms, last_id=lid)
            if messages:
                self._last_id = messages[-1].id
            return messages

        if group not in self._ensured_groups:
            self.stream.create_group(group, id="$", mkstream=True)
            self._ensured_groups.add(group)
        messages = self.stream.read_group(
            group, consumer, count=count, block=block_ms, noack=noack,
            raise_errors=raise_errors,
        )
        return messages

    def read(self, *args: Any, **kwargs: Any) -> list[StreamMessage]:
        return self.consume(*args, **kwargs)

    def ack(self, group: str | None = None, *message_ids: str) -> int:
        group = group or self.group
        if group is None:
            raise ValueError("a consumer group name is required to acknowledge")
        return self.stream.ack(group, *message_ids)

    def ack_messages(self, group: str | None, messages: Iterable[StreamMessage]) -> int:
        ids = [m.id for m in messages]
        return self.ack(group, *ids)

    # -- failure handling ---------------------------------------------------
    def move_to_dlq(
        self,
        message: StreamMessage,
        *,
        reason: Any = None,
        group: str | None = None,
    ) -> str:
        fields = dict(message.fields or {})
        fields.setdefault("original_stream", message.stream or self.name)
        fields.setdefault("original_id", message.id)
        if reason is not None:
            fields["dead_letter_reason"] = _to_redis_value(reason)
        fields["dead_lettered_at"] = datetime.now(timezone.utc).isoformat()
        dlq_id = self.dlq_stream.add(
            fields,
            maxlen=max(getattr(self, "maxlen", 10000), 10000),
            approximate=True,
            trim=True,
        )
        if group or self.group:
            self.stream.ack(group or self.group, message.id)
        return dlq_id

    def replay_dead_letters(self, limit: int) -> int:
        """Move the oldest dead letters back to the queue with fresh attempts.

        Each move is one transaction, so a failure cannot lose a message. A message
        replayed twice keeps its job ID, so the worker processes it once.
        """
        replayed = 0
        for entry_id, fields in self.client.xrange(self.dlq_name, count=limit):
            fresh = {
                key: value for key, value in fields.items() if key not in _DEAD_LETTER_FIELDS
            }
            fresh["attempts"] = "0"
            fresh.setdefault("_queue_job_id", fields.get("original_id") or entry_id)
            with self.client.pipeline(transaction=True) as pipe:
                pipe.xadd(self.name, fresh)
                pipe.xdel(self.dlq_name, entry_id)
                pipe.execute()
            replayed += 1
        return replayed

    def retry_is_ready(self, message: StreamMessage) -> bool:
        retry_key = f"{message.stream or self.name}:retry-at:{message.id}"
        retry_at = self.client.get(retry_key)
        if retry_at is None:
            return True
        if float(retry_at) > time.time():
            return False
        self.client.delete(retry_key)
        return True

    def handle_failure(
        self,
        message: StreamMessage,
        error: Any,
        *,
        group: str | None = None,
        max_attempts: int | None = None,
    ) -> str:
        """Retry a failed message or move it to the dead-letter stream.

        Temporary errors are retried ``transient_max_retries`` times with growing
        delays. Other errors are requeued at once, up to ``max_attempts`` times.

        Returns ``"retried"`` or ``"dead_lettered"``.
        """
        group = group or self.group
        max_attempts = max_attempts if max_attempts is not None else self.max_retries
        fields = dict(message.fields or {})
        attempts = int(fields.get("attempts", 0) or 0)
        error_name = type(error).__name__.casefold()
        error_text = str(error).casefold()
        transient = (
            is_outage_error(error)
            or "timeout" in error_name
            or "connection" in error_name
            or "operational" in error_name
            or "timeout" in error_text
            or "connection" in error_text
            or "temporar" in error_text
            or "lock" in error_text
        )

        if attempts < max_attempts:
            fields["attempts"] = str(attempts + 1)
            fields["last_error"] = _to_redis_value(error)
            fields["retried_at"] = datetime.now(timezone.utc).isoformat()
            if transient:
                # Keep the original pending entry until XAUTOCLAIM recovers it
                # after an exponentially increasing retry delay.
                retry_key = f"{message.stream or self.name}:attempts:{message.id}"
                retry_count = int(self.client.incr(retry_key))
                self.client.expire(retry_key, 3600)
                if retry_count >= self.transient_max_retries:
                    self.move_to_dlq(message, reason=error, group=group)
                    return "dead_lettered"
                delay_seconds = min(
                    TRANSIENT_RETRY_BASE_SECONDS * (2 ** (retry_count - 1)),
                    TRANSIENT_RETRY_MAX_SECONDS,
                )
                self.client.set(
                    f"{message.stream or self.name}:retry-at:{message.id}",
                    str(time.time() + delay_seconds),
                    ex=3600,
                )
            else:
                self.stream.add(fields, id="*")
                if group is not None:
                    self.stream.ack(group, message.id)
            return "retried"

        self.move_to_dlq(message, reason=error, group=group)
        return "dead_lettered"

    def recover_pending(
        self,
        *,
        group: str | None = None,
        consumer: str | None = None,
        min_idle_time: int = 60000,
        count: int = 10,
        start_id: str = "0-0",
    ) -> tuple[str, list[StreamMessage]]:
        group = group or self.group
        consumer = consumer or self.consumer
        if group is None:
            raise ValueError("a consumer group name is required for recovery")
        return self.stream.recover_pending(
            group, consumer, min_idle_time=min_idle_time, count=count, start_id=start_id
        )

    # -- introspection ------------------------------------------------------
    def length(self) -> int:
        return self.stream.length()

    def dlq_length(self) -> int:
        return self.dlq_stream.length()

    def info(self) -> dict[str, Any]:
        return self.stream.info()

    def stats(self) -> dict[str, Any]:
        return {
            "stream": self.name,
            "length": self.length(),
            "dlq": self.dlq_name,
            "dlq_length": self.dlq_length(),
            "group": self.group,
            "consumer": self.consumer,
        }


# Backwards/alternative names.
RedisQueue = RedisStreamQueue
StreamQueue = RedisStreamQueue
RedisStreamConsumer = RedisStreamQueue
RedisStreamProducer = RedisStreamQueue
RedisStreamClient = RedisStream
RedisClient = RedisStream
Stream = RedisStream


# ---------------------------------------------------------------------------
# Async variants
# ---------------------------------------------------------------------------


class AsyncRedisStream:
    """Async wrapper around a single Redis Stream (redis.asyncio)."""

    def __init__(
        self,
        name: str,
        client: Any = None,
        *,
        maxlen: int | None = None,
        approximate: bool = True,
    ) -> None:
        self.name = name
        self.client = client or get_async_redis_client()
        self.maxlen = maxlen if maxlen is not None else DEFAULT_MAXLEN
        self.approximate = approximate

    async def add(
        self,
        fields: Mapping[str, Any],
        *,
        id: str = "*",
        maxlen: int | None = None,
        approximate: bool | None = None,
        nomkstream: bool = False,
        trim: bool = False,
    ) -> str:
        payload = {str(k): _to_redis_value(v) for k, v in (fields or {}).items()}
        if not payload:
            payload = {"payload": "{}"}
        message_id = await self.client.xadd(self.name, payload, id=id, nomkstream=nomkstream)
        decoded = (
            message_id.decode("utf-8", errors="replace")
            if isinstance(message_id, (bytes, bytearray))
            else str(message_id)
        )
        if trim:
            await self.safe_trim(maxlen=maxlen, group=None, approximate=approximate)
        return decoded

    async def safe_trim(
        self,
        maxlen: int | None = None,
        *,
        group: str | None = None,
        approximate: bool | None = None,
    ) -> None:
        approx = self.approximate if approximate is None else approximate
        try:
            groups = await self.client.xinfo_groups(self.name)
        except Exception:  # noqa: BLE001
            return
        if not groups:
            return

        boundaries: list[tuple[int, int]] = []
        for raw_group in groups:
            meta = _parse_fields(raw_group) if isinstance(raw_group, Mapping) else {}
            name = meta.get("name")
            cursor = _stream_id_key(meta.get("last-delivered-id"))
            if not name or cursor is None:
                return
            try:
                raw_pending = await self.client.xpending(self.name, str(name))
            except Exception:  # noqa: BLE001
                return

            pending = _parse_fields(raw_pending) if isinstance(raw_pending, Mapping) else {}
            pending_id = _stream_id_key(pending.get("min"))
            if pending_id is None and isinstance(raw_pending, Sequence) and not isinstance(
                raw_pending, (str, bytes, bytearray)
            ) and len(raw_pending) > 1:
                pending_id = _stream_id_key(raw_pending[1])
            boundaries.append(min(cursor, pending_id) if pending_id else cursor)

        if not boundaries:
            return
        trim_before = min(boundaries)
        if trim_before == (0, 0):
            return
        try:
            await self.client.xtrim(
                self.name,
                minid=f"{trim_before[0]}-{trim_before[1]}",
                approximate=approx,
            )
        except Exception:  # noqa: BLE001
            return

    async def read(
        self,
        *,
        count: int = 10,
        block: int = 0,
        last_id: str = "0-0",
    ) -> list[StreamMessage]:
        try:
            result = await self.client.xread(
                {self.name: last_id}, count=count, block=None if block == 0 else block
            )
        except Exception:  # noqa: BLE001
            return []
        return _decode_xread_result(result)

    async def create_group(
        self, group: str, *, id: str = "$", mkstream: bool = True
    ) -> bool:
        try:
            await self.client.xgroup_create(self.name, group, id=id, mkstream=mkstream)
            return True
        except RedisResponseError as exc:
            if "BUSYGROUP" in str(exc).upper():
                return False
            raise
        except Exception:  # noqa: BLE001
            return False

    async def read_group(
        self,
        group: str,
        consumer: str,
        *,
        count: int = 10,
        block: int = 0,
        noack: bool = False,
        last_id: str = ">",
    ) -> list[StreamMessage]:
        try:
            result = await self.client.xreadgroup(
                group,
                consumer,
                {self.name: last_id},
                count=count,
                block=None if block == 0 else block,
                noack=noack,
            )
        except Exception:  # noqa: BLE001
            return []
        return _decode_xread_result(result)

    async def ack(self, group: str, *message_ids: str) -> int:
        if not message_ids:
            return 0
        try:
            return int(await self.client.xack(self.name, group, *message_ids))
        except Exception:  # noqa: BLE001
            return 0

    async def auto_claim(
        self,
        group: str,
        consumer: str,
        min_idle_time: int,
        start_id: str = "0-0",
        *,
        count: int = 10,
    ) -> tuple[str, list[StreamMessage]]:
        try:
            result = await self.client.xautoclaim(
                self.name, group, consumer, min_idle_time, start_id, count=count
            )
            if isinstance(result, Sequence) and len(result) >= 2:
                next_id, entries = result[0], result[1]
            else:
                next_id, entries = start_id, []
        except Exception:  # noqa: BLE001
            return start_id, []
        next_id = (
            next_id.decode("utf-8", errors="replace")
            if isinstance(next_id, (bytes, bytearray))
            else str(next_id)
        )
        messages = [_decode_entry(self.name, entry) for entry in (entries or [])]
        return next_id, messages

    async def recover_pending(
        self,
        group: str,
        consumer: str,
        *,
        min_idle_time: int = 60000,
        count: int = 10,
        start_id: str = "0-0",
    ) -> tuple[str, list[StreamMessage]]:
        return await self.auto_claim(group, consumer, min_idle_time, start_id, count=count)

    async def length(self) -> int:
        try:
            return int(await self.client.xlen(self.name))
        except Exception:  # noqa: BLE001
            return 0


class AsyncRedisStreamQueue:
    """Async counterpart of :class:`RedisStreamQueue`."""

    def __init__(
        self,
        name: str,
        client: Any = None,
        *,
        group: str | None = None,
        consumer: str | None = None,
        maxlen: int | None = None,
        max_retries: int | None = None,
        dlq_suffix: str | None = None,
        dlq_name: str | None = None,
    ) -> None:
        self.logical_name = name
        self.name = resolve_stream_name(name)
        self.client = client or get_async_redis_client()
        self.stream = AsyncRedisStream(self.name, client=self.client, maxlen=maxlen)
        self.group = group
        self.consumer = consumer or DEFAULT_CONSUMER_NAME
        self.maxlen = maxlen if maxlen is not None else DEFAULT_MAXLEN
        self.max_retries = max_retries if max_retries is not None else DEFAULT_MAX_RETRIES
        self.dlq_suffix = dlq_suffix if dlq_suffix is not None else DEFAULT_DLQ_SUFFIX
        self.dlq_name = dlq_name or f"{self.name}{self.dlq_suffix}"
        self.dlq_stream = AsyncRedisStream(self.dlq_name, client=self.client, maxlen=self.maxlen)
        self._last_id: str = "0-0"

    async def ensure_group(self, group: str | None = None, *, start_id: str = "$") -> bool:
        group = group or self.group
        if group is None:
            raise ValueError("a consumer group name is required")
        self.group = group
        return await self.stream.create_group(group, id=start_id, mkstream=True)

    async def publish(
        self,
        payload: Any = None,
        *,
        id: str = "*",
        maxlen: int | None = None,
        **fields: Any,
    ) -> str:
        data: dict[str, Any] = {}
        if payload is not None:
            data["payload"] = _serialize_payload(payload)
        for key, value in fields.items():
            data[key] = value
        data.setdefault("created_at", datetime.now(timezone.utc).isoformat())
        data.setdefault("attempts", "0")
        data.setdefault("source", self.logical_name)
        data.setdefault("_queue_job_id", str(uuid.uuid4()))
        message_id = await self.stream.add(data, id=id, maxlen=None, trim=False)
        return message_id

    async def enqueue(self, *args: Any, **kwargs: Any) -> str:
        return await self.publish(*args, **kwargs)

    async def consume(
        self,
        *,
        group: str | None = None,
        consumer: str | None = None,
        count: int = 10,
        block_ms: int | None = None,
        noack: bool = False,
        last_id: str | None = None,
    ) -> list[StreamMessage]:
        group = group or self.group
        consumer = consumer or self.consumer
        if block_ms is None:
            block_ms = DEFAULT_BLOCK_MS

        if group is None:
            lid = last_id or self._last_id
            messages = await self.stream.read(count=count, block=block_ms, last_id=lid)
            if messages:
                self._last_id = messages[-1].id
            return messages

        await self.stream.create_group(group, id="$", mkstream=True)
        return await self.stream.read_group(
            group, consumer, count=count, block=block_ms, noack=noack
        )

    async def ack(self, group: str | None = None, *message_ids: str) -> int:
        group = group or self.group
        if group is None:
            raise ValueError("a consumer group name is required to acknowledge")
        return await self.stream.ack(group, *message_ids)

    async def move_to_dlq(
        self,
        message: StreamMessage,
        *,
        reason: Any = None,
        group: str | None = None,
    ) -> str:
        fields = dict(message.fields or {})
        fields.setdefault("original_stream", message.stream or self.name)
        fields.setdefault("original_id", message.id)
        if reason is not None:
            fields["dead_letter_reason"] = _to_redis_value(reason)
        fields["dead_lettered_at"] = datetime.now(timezone.utc).isoformat()
        dlq_id = await self.dlq_stream.add(
            fields,
            maxlen=max(getattr(self, "maxlen", 10000), 10000),
            approximate=True,
            trim=True,
        )
        grp = group or self.group
        if grp is not None:
            await self.stream.ack(grp, message.id)
        return dlq_id

    async def handle_failure(
        self,
        message: StreamMessage,
        error: Any,
        *,
        group: str | None = None,
        max_attempts: int | None = None,
    ) -> str:
        group = group or self.group
        max_attempts = max_attempts if max_attempts is not None else self.max_retries
        fields = dict(message.fields or {})
        attempts = int(fields.get("attempts", 0) or 0)

        if attempts < max_attempts:
            fields["attempts"] = str(attempts + 1)
            fields["last_error"] = _to_redis_value(error)
            fields["retried_at"] = datetime.now(timezone.utc).isoformat()
            await self.stream.add(fields, id="*")
            if group is not None:
                await self.stream.ack(group, message.id)
            return "retried"

        await self.move_to_dlq(message, reason=error, group=group)
        return "dead_lettered"

    async def length(self) -> int:
        return await self.stream.length()

    async def stats(self) -> dict[str, Any]:
        return {
            "stream": self.name,
            "length": await self.length(),
            "dlq": self.dlq_name,
            "dlq_length": await self.dlq_stream.length(),
            "group": self.group,
            "consumer": self.consumer,
        }


# ---------------------------------------------------------------------------
# Manager / setup helpers
# ---------------------------------------------------------------------------


class RedisStreamManager:
    """Manage multiple named queues sharing one Redis client."""

    def __init__(self, client: Any = None, *, async_client: bool = False) -> None:
        self.async_mode = async_client
        self.client = client
        self._queues: dict[str, RedisStreamQueue | AsyncRedisStreamQueue] = {}

    def _make_queue(self, name: str, **kwargs: Any) -> Any:
        if self.async_mode:
            return AsyncRedisStreamQueue(name, client=self.client, **kwargs)
        return RedisStreamQueue(name, client=self.client, **kwargs)

    def queue(self, name: str, **kwargs: Any) -> Any:
        if name not in self._queues:
            self._queues[name] = self._make_queue(name, **kwargs)
        return self._queues[name]

    def setup(
        self,
        queue_names: Iterable[str] | None = None,
        groups: Iterable[str] | None = None,
        *,
        start_id: str = "$",
    ) -> dict[str, list[str]]:
        """Create streams and consumer groups for the given queues."""
        names = list(queue_names) if queue_names is not None else list(STREAMS.keys())
        group_list = list(groups) if groups is not None else [DEFAULT_CONSUMER_GROUP]
        created: dict[str, list[str]] = {}
        for name in names:
            q = self.queue(name)
            stream = q.stream
            created[name] = []
            for group in group_list:
                try:
                    if self.async_mode:
                        # Sync fallback is not available for async clients; callers
                        # should await ensure_group instead. Keep best effort.
                        pass
                    else:
                        stream.create_group(group, id=start_id, mkstream=True)
                    created[name].append(group)
                except Exception:  # noqa: BLE001
                    created[name].append(group)
        return created

    def health(self) -> bool:
        if self.client is None:
            return False
        try:
            return bool(self.client.ping())
        except Exception:  # noqa: BLE001
            return False


# Alias defined after the manager class exists.
RedisStreams = RedisStreamManager


def setup_streams(
    client: Any = None,
    queue_names: Iterable[str] | None = None,
    groups: Iterable[str] | None = None,
    *,
    start_id: str = "$",
) -> dict[str, list[str]]:
    """Create the default backend streams and consumer groups."""
    manager = RedisStreamManager(client=client or get_redis_client())
    return manager.setup(queue_names=queue_names, groups=groups, start_id=start_id)


RedisStreamSetup = setup_streams


def setup_async_streams(
    client: Any = None,
    queue_names: Iterable[str] | None = None,
    groups: Iterable[str] | None = None,
) -> RedisStreamManager:
    """Return an async manager (group creation should be awaited by caller)."""
    return RedisStreamManager(client=client or get_async_redis_client(), async_client=True)


# ---------------------------------------------------------------------------
# Module-level convenience functions
# ---------------------------------------------------------------------------


def publish(queue_name: str, payload: Any = None, *, client: Any = None, **fields: Any) -> str:
    queue = RedisStreamQueue(queue_name, client=client)
    return queue.publish(payload, **fields)


def consume(
    queue_name: str,
    *,
    client: Any = None,
    group: str | None = None,
    consumer: str | None = None,
    count: int = 10,
    block_ms: int = DEFAULT_BLOCK_MS,
) -> list[StreamMessage]:
    queue = RedisStreamQueue(queue_name, client=client, group=group, consumer=consumer)
    return queue.consume(group=group, consumer=consumer, count=count, block_ms=block_ms)


def create_consumer_group(
    queue_name: str,
    group: str,
    *,
    client: Any = None,
    start_id: str = "$",
) -> bool:
    queue = RedisStreamQueue(queue_name, client=client)
    return queue.stream.create_group(group, id=start_id, mkstream=True)


def stream_length(queue_name: str, *, client: Any = None) -> int:
    return RedisStreamQueue(queue_name, client=client).length()


# ---------------------------------------------------------------------------
# Backend event queue helpers
# ---------------------------------------------------------------------------


class EventQueue(RedisStreamQueue):
    """Redis Stream queue used for backend event ingestion and processing."""

    def __init__(
        self,
        client: Any = None,
        *,
        name: str = "events",
        group: str | None = None,
        consumer: str | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            name,
            client=client,
            group=group or DEFAULT_CONSUMER_GROUP,
            consumer=consumer or DEFAULT_CONSUMER_NAME,
            **kwargs,
        )

    def enqueue_batch(
        self,
        agent_id: str,
        hostname: str,
        events: Sequence[Mapping[str, Any]] | Sequence[Any],
        **extra: Any,
    ) -> str:
        payload = {
            "agent_id": agent_id,
            "hostname": hostname,
            "events": [dict(event) if isinstance(event, Mapping) else event for event in events],
            "queued_at": datetime.now(timezone.utc).isoformat(),
        }
        payload.update(extra)
        return self.publish(payload, agent_id=agent_id, hostname=hostname)

    def dequeue_batch(
        self,
        *,
        count: int = 10,
        block_ms: int | None = None,
        group: str | None = None,
        consumer: str | None = None,
    ) -> list[StreamMessage]:
        return self.consume(
            group=group, consumer=consumer, count=count, block_ms=block_ms
        )


def get_event_queue(client: Any = None, **kwargs: Any) -> EventQueue:
    return EventQueue(client=client, **kwargs)


def event_queue_shard_index(hostname: str, shard_count: int | None = None) -> int:
    count = EVENT_QUEUE_SHARD_COUNT if shard_count is None else shard_count
    if count < 1:
        raise ValueError("shard_count must be at least 1")
    digest = hashlib.sha256(hostname.strip().casefold().encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big") % count


def event_queue_stream_names(shard_count: int | None = None) -> list[str]:
    count = EVENT_QUEUE_SHARD_COUNT if shard_count is None else shard_count
    if count < 1:
        raise ValueError("shard_count must be at least 1")
    if count == 1:
        return [STREAMS["events"]]
    return [f"{STREAM_PREFIX}:events:shard:{index}" for index in range(count)]


def dead_letter_counts(client: Any = None) -> dict[str, int]:
    """Return the number of dead-lettered event batches for each event stream."""
    client = client or get_redis_client()
    return {
        name: int(client.xlen(f"{name}{DEFAULT_DLQ_SUFFIX}"))
        for name in event_queue_stream_names()
    }


def replay_dead_letters(limit: int, client: Any = None) -> dict[str, int]:
    """Requeue up to ``limit`` dead-lettered event batches across the event streams."""
    client = client or get_redis_client()
    replayed = 0
    for name in event_queue_stream_names():
        if replayed < limit:
            queue = EventQueue(client=client, name=name)
            replayed += queue.replay_dead_letters(limit - replayed)
    return {"replayed": replayed, "remaining": sum(dead_letter_counts(client).values())}


def get_event_queue_for_host(hostname: str, client: Any = None) -> EventQueue:
    if EVENT_QUEUE_SHARD_COUNT == 1:
        return get_event_queue(client=client)
    index = event_queue_shard_index(hostname)
    return EventQueue(
        client=client,
        name=f"{STREAM_PREFIX}:events:shard:{index}",
    )


def get_event_queue_for_shard(
    index: int,
    client: Any = None,
    *,
    shard_count: int | None = None,
    **kwargs: Any,
) -> EventQueue:
    count = EVENT_QUEUE_SHARD_COUNT if shard_count is None else shard_count
    if not 0 <= index < count:
        raise ValueError("shard index must be within the configured shard count")
    if count == 1:
        return get_event_queue(client=client, **kwargs)
    return EventQueue(
        client=client,
        name=f"{STREAM_PREFIX}:events:shard:{index}",
        **kwargs,
    )


def process_event_batch(
    payload: Mapping[str, Any] | StreamMessage,
    *,
    touch_agent: bool = True,
    save_events: bool = True,
    run_detections: bool = True,
    save: Callable[..., bool] | None = None,
) -> dict[str, Any]:
    """Process one queued event batch through the backend pipeline.

    ``save`` replaces :func:`database.persist_queue_message` for a queued message.

    Returns a small result dict compatible with the ingestion endpoints:
    ``{"received": int, "alerts": int}``.
    """
    message_id = None
    queued_at = None
    if isinstance(payload, StreamMessage):
        message_id = payload.fields.get("_queue_job_id") or payload.id
        queued_at = payload.fields.get("created_at")
        payload = payload.payload or payload.fields or {}
    if not isinstance(payload, Mapping):
        raise ValueError("queued event payload must be a mapping")

    agent_id = str(payload.get("agent_id", ""))
    hostname = str(payload.get("hostname", ""))
    raw_events = payload.get("events", [])
    if not isinstance(raw_events, Sequence):
        raise ValueError("queued event payload must contain an events list")

    # Import lazily to avoid circular imports and keep this module usable
    # without the full application stack.
    from app.ingestion.detection_pass import collect_batch_alerts
    from app.ingestion.event_identity import repeated_indexes, stable_event_key
    from app.models.detection import Batch as DetectionBatch
    from app.services.detection_engine import analyze
    from app.repositories import database

    # Invalid records should fail the message so the worker retries or
    # dead-letters it instead of acknowledging a partially processed batch.
    events = list(raw_events)
    from app.ingestion.normalization import normalize_event

    events = [
        normalize_event(dict(event), hostname=hostname)
        if isinstance(event, Mapping) and "source" in event and not event.get("hostname")
        else event
        for event in events
    ]

    # Validate in the same bounded slices as the API's direct-processing path.
    batches = [
        DetectionBatch(agent_id=agent_id, hostname=hostname, events=events[index:index + 500])
        for index in range(0, len(events), 500)
    ]
    events = [event for batch in batches for event in batch.events]

    # Prepare all side effects before committing a queued message. The
    # repository commits the processed marker, normalized records, and alerts
    # in one transaction, making redelivery safe after a worker crash.
    records: list[dict[str, Any]] = []
    if save_events:
        from app.ingestion.records import event_records

        records = [
            record
            for batch in batches
            for record in event_records(batch)
        ]

    event_keys = [stable_event_key(agent_id, event) for event in events]
    repeated = (
        repeated_indexes(event_keys, database.find_processed_event_keys(event_keys))
        if any(event_keys)
        else set()
    )
    alerts = 0
    alert_records: list[dict[str, Any]] = []
    if run_detections:
        # Correlation counts each token once, so a redelivered event cannot
        # advance a threshold twice.
        tokens = [
            key.hex() if key else f"{message_id}:{index}" if message_id is not None else None
            for index, key in enumerate(event_keys)
        ]
        alerts, alert_records = collect_batch_alerts(batches, analyze, tokens, repeated)

    if message_id:
        committed = (save or database.persist_queue_message)(
            message_id,
            agent_id,
            hostname,
            records if save_events else [],
            alert_records,
            event_keys,
        )
        if not committed:
            return {
                "received": len(events),
                "alerts": 0,
                "agent_id": agent_id,
                "hostname": hostname,
                "duplicate": True,
            }
        if queued_at:
            try:
                queued = datetime.fromisoformat(str(queued_at).replace("Z", "+00:00"))
                from app.services.metrics import record_ingest_delay

                record_ingest_delay(
                    (datetime.now(timezone.utc) - queued).total_seconds()
                )
            except ValueError:
                logger.warning("Queued event has an invalid created_at timestamp")
    else:
        if touch_agent and agent_id:
            database.touch_agent(agent_id, hostname)
        if save_events:
            database.save_ingested_events(records)
        for alert in alert_records:
            database.save_alert(
                alert["agent_id"], alert["hostname"], alert["ts"],
                alert["rule_id"], alert["level"], alert["description"],
                alert["source_ip"], alert["log"], alert["event_id"],
                alert["synthetic"], alert.get("user_name"),
                alert.get("threat_intel_matches"),
                alert.get("mitre_technique"),
                alert.get("matched_fields"),
                alert.get("matched_events"),
                alert.get("confidence"),
                alert.get("occurrences", 1),
            )

    return {"received": len(events), "alerts": alerts, "agent_id": agent_id, "hostname": hostname}


def _process_message(
    queue: RedisStreamQueue, message: StreamMessage, group: str, stop_event: Any
) -> bool:
    """Process one message and return True once it is acknowledged.

    During an outage the message is held here, without using up an attempt. A
    message left pending is recovered later, and its job ID keeps it from being
    applied twice.
    """
    from app.services.metrics import record_job

    while True:
        try:
            process_event_batch(message)
            break
        except Exception as exc:  # noqa: BLE001
            if is_outage_error(exc) and not _dependencies_available(queue.client):
                _wait_until_available(queue.client, stop_event, _dependencies_available)
                if _is_stopping(stop_event):
                    return False
                continue
            record_job("events", "failure")
            try:
                queue.handle_failure(message, exc, group=group, max_attempts=queue.max_retries)
            except Exception as failure:  # noqa: BLE001
                logger.warning(
                    "Failed queue message left pending (%s)", type(failure).__name__
                )
            return False
    record_job("events", "success")
    return bool(queue.ack(group, message.id))


def _process_messages(
    queue: RedisStreamQueue, messages: list[StreamMessage], group: str, stop_event: Any
) -> list[str]:
    """Process waiting messages, committing them together. Returns the IDs acknowledged.

    If anything goes wrong, nothing was saved, and each message is processed on its
    own, so that one bad message cannot affect the others. Detections give the same
    result when repeated, because correlation counts each event's token once.
    """
    from app.repositories import database
    from app.services.metrics import record_job

    if len(messages) > 1:
        unsaved: list[Any] = []

        def save_later(*args: Any) -> bool:
            unsaved.append(database.QueuedEvents(*args))
            return True

        try:
            for message in messages:
                process_event_batch(message, save=save_later)
            database.persist_queue_messages(unsaved)
        except Exception as exc:  # noqa: BLE001
            logger.info(
                "Saving %d event batches together failed (%s); processing them one at a time",
                len(messages), type(exc).__name__,
            )
        else:
            record_job("events", "success", len(messages))
            ids = [message.id for message in messages]
            # Unacknowledged messages stay pending, and are recognised as saved
            # when they are recovered.
            return ids if queue.ack(group, *ids) == len(ids) else []
    return [
        message.id for message in messages if _process_message(queue, message, group, stop_event)
    ]


def run_event_queue_worker(
    *,
    client: Any = None,
    group: str | None = None,
    consumer: str | None = None,
    shard_index: int | None = None,
    shard_count: int | None = None,
    count: int = 10,
    block_ms: int = DEFAULT_BLOCK_MS,
    max_messages: int | None = None,
    stop_event: Any = None,
) -> int:
    """Blocking worker loop that processes queued backend events.

    Returns the number of messages processed.
    """
    import threading

    configured_shard_count = (
        EVENT_QUEUE_SHARD_COUNT if shard_count is None else shard_count
    )
    configured_shard_index = (
        EVENT_QUEUE_SHARD_INDEX if shard_index is None else shard_index
    )
    queue = get_event_queue_for_shard(
        configured_shard_index,
        client=client,
        shard_count=configured_shard_count,
        group=group,
        consumer=consumer,
    )
    grp = group or queue.group
    cons = consumer or queue.consumer
    while not _is_stopping(stop_event):
        try:
            queue.ensure_group(grp, start_id="0")
            break
        except Exception as exc:  # noqa: BLE001
            if not is_outage_error(exc):
                raise
            _wait_until_available(queue.client, stop_event, _redis_available)
    # Clear any acknowledged backlog left over from a previous process.
    queue.stream.safe_trim(group=grp)
    processed = 0
    heartbeat_key = (
        f"{STREAM_PREFIX}:worker:heartbeat"
        if configured_shard_count == 1
        else f"{STREAM_PREFIX}:worker:heartbeat:{configured_shard_index}"
    )
    heartbeat_stop = threading.Event()

    def refresh_heartbeat() -> None:
        queue.client.set(
            heartbeat_key,
            datetime.now(timezone.utc).isoformat(),
            ex=WORKER_HEARTBEAT_TTL_SECONDS,
        )

    def maintain_heartbeat() -> None:
        while not heartbeat_stop.wait(WORKER_HEARTBEAT_REFRESH_INTERVAL_SECONDS):
            try:
                refresh_heartbeat()
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "Redis worker heartbeat refresh failed (%s)",
                    type(exc).__name__,
                )

    try:
        refresh_heartbeat()
    except Exception as exc:  # noqa: BLE001
        logger.warning("Redis worker heartbeat failed (%s)", type(exc).__name__)
    heartbeat_thread = threading.Thread(
        target=maintain_heartbeat,
        daemon=True,
        name="matekk-event-queue-heartbeat",
    )
    heartbeat_thread.start()
    recovery_start_id = "0-0"
    min_idle_time = max(block_ms, PENDING_RECOVERY_IDLE_MS)
    last_trim_at = time.monotonic()

    try:
        while True:
            if stop_event is not None and getattr(stop_event, "is_set", lambda: False)():
                break
            if max_messages is not None and processed >= max_messages:
                break

            finished: list[str] = []
            # Recover stale pending messages before reading new ones.
            try:
                recovery_start_id, recovered = queue.recover_pending(
                    group=grp,
                    consumer=cons,
                    min_idle_time=min_idle_time,
                    count=count,
                    start_id=recovery_start_id,
                )
                for message in recovered:
                    if not queue.retry_is_ready(message):
                        continue
                    if _process_message(queue, message, grp, stop_event):
                        finished.append(message.id)
                    processed += 1
                    if max_messages is not None and processed >= max_messages:
                        break
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "Redis pending recovery failed (%s): %s",
                    type(exc).__name__,
                    exc,
                )
            queue.stream.delete_consumed(grp, finished)

            if time.monotonic() - last_trim_at >= 30:
                queue.stream.safe_trim(group=grp)
                last_trim_at = time.monotonic()

            if max_messages is not None and processed >= max_messages:
                break

            try:
                messages = queue.consume(
                    group=grp,
                    consumer=cons,
                    count=count,
                    block_ms=block_ms,
                    raise_errors=True,
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning("Event queue read failed (%s)", type(exc).__name__)
                _pause(stop_event, min(1.0, OUTAGE_RETRY_MAX_SECONDS))
                _wait_until_available(queue.client, stop_event, _redis_available)
                try:
                    # Redis may have come back without the stream or its group.
                    queue.ensure_group(grp, start_id="0")
                except Exception as retry_exc:  # noqa: BLE001
                    logger.warning(
                        "Event consumer group not ready (%s)", type(retry_exc).__name__
                    )
                continue
            if not messages:
                if max_messages is not None:
                    break
                continue

            if max_messages is not None:
                messages = messages[:max_messages - processed]
            finished = _process_messages(queue, messages, grp, stop_event)
            processed += len(messages)

            queue.stream.delete_consumed(grp, finished)
            # Drop entries every group has consumed. Without this, acknowledged
            # batches stay resident indefinitely and large payloads pin memory.
            queue.stream.safe_trim(group=grp)
    finally:
        heartbeat_stop.set()
        heartbeat_thread.join(timeout=15)
        if not heartbeat_thread.is_alive():
            try:
                queue.client.delete(heartbeat_key)
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "Redis worker heartbeat cleanup failed (%s)",
                    type(exc).__name__,
                )

    return processed


# Additional convenience aliases for common naming variants.
init_redis = get_redis_client
init_redis_client = get_redis_client
init_redis_stream = get_redis_client
init_redis_streams = setup_streams
init_streams = setup_streams
setup_redis_streams = setup_streams
create_stream = create_consumer_group
get_redis = get_redis_client
get_client = get_redis_client
get_stream = RedisStreamQueue
get_queue = RedisStreamQueue
publish_message = publish
consume_messages = consume

__all__ = [
    "STREAMS",
    "STREAM_PREFIX",
    "DEFAULT_CONSUMER_GROUP",
    "DEFAULT_CONSUMER_NAME",
    "DEFAULT_MAXLEN",
    "DEFAULT_BLOCK_MS",
    "DEFAULT_MAX_RETRIES",
    "EVENT_QUEUE_SHARD_COUNT",
    "EVENT_QUEUE_SHARD_INDEX",
    "EVENT_QUEUE_WORKER_ENABLED",
    "StreamMessage",
    "RedisStream",
    "RedisStreamQueue",
    "RedisQueue",
    "StreamQueue",
    "AsyncRedisStream",
    "AsyncRedisStreamQueue",
    "RedisStreamManager",
    "RedisStreamClient",
    "RedisClient",
    "Stream",
    "RedisStreams",
    "RedisStreamSetup",
    "get_redis_client",
    "get_async_redis_client",
    "get_redis_url",
    "ping_redis",
    "queue_status",
    "dead_letter_counts",
    "replay_dead_letters",
    "is_outage_error",
    "resolve_stream_name",
    "setup_streams",
    "setup_async_streams",
    "publish",
    "consume",
    "create_consumer_group",
    "stream_length",
    "init_redis",
    "init_redis_client",
    "init_redis_stream",
    "init_redis_streams",
    "init_streams",
    "setup_redis_streams",
    "create_stream",
    "get_redis",
    "get_client",
    "get_stream",
    "get_queue",
    "publish_message",
    "consume_messages",
    "EventQueue",
    "get_event_queue",
    "get_event_queue_for_host",
    "get_event_queue_for_shard",
    "event_queue_shard_index",
    "event_queue_stream_names",
    "process_event_batch",
    "run_event_queue_worker",
]
