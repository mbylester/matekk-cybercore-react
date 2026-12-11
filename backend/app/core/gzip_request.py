"""Decompress gzip-encoded request bodies for collector ingest routes.

Fluent Bit's http output can send ``Content-Encoding: gzip``; Starlette does not
decode request bodies, so this ASGI middleware does it before routing. The
decompressed size is capped to defuse gzip bombs.
"""

from __future__ import annotations

import os
import zlib
from typing import Any, Awaitable, Callable

MAX_COMPRESSED_BYTES = int(os.getenv("INGEST_MAX_COMPRESSED_BYTES", str(16 * 1024 * 1024)))
MAX_DECOMPRESSED_BYTES = int(os.getenv("INGEST_MAX_DECOMPRESSED_BYTES", str(64 * 1024 * 1024)))
GZIP_PATHS = ("/api/events/fluent-bit", "/api/events")

Scope = dict[str, Any]
Message = dict[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]


async def _reject(send: Send, status: int, message: str) -> None:
    body = ('{"error":"%s"}' % message).encode()
    await send({
        "type": "http.response.start",
        "status": status,
        "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())],
    })
    await send({"type": "http.response.body", "body": body})


class GzipRequestMiddleware:
    def __init__(self, app: Callable[[Scope, Receive, Send], Awaitable[None]]) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http" or scope.get("method") != "POST" or scope.get("path") not in GZIP_PATHS:
            await self.app(scope, receive, send)
            return
        headers = scope.get("headers") or []
        encoding = next((v for k, v in headers if k.lower() == b"content-encoding"), b"").strip().lower()
        if encoding not in (b"gzip", b"x-gzip"):
            await self.app(scope, receive, send)
            return

        compressed = bytearray()
        more = True
        while more:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            compressed.extend(message.get("body", b""))
            more = message.get("more_body", False)
            if len(compressed) > MAX_COMPRESSED_BYTES:
                await _reject(send, 413, "Compressed request body too large")
                return

        decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            body = decompressor.decompress(bytes(compressed), MAX_DECOMPRESSED_BYTES + 1)
            if len(body) > MAX_DECOMPRESSED_BYTES or decompressor.unconsumed_tail:
                await _reject(send, 413, "Decompressed request body too large")
                return
            body += decompressor.flush()
        except zlib.error:
            await _reject(send, 400, "Invalid gzip request body")
            return

        new_headers = [
            (k, v) for k, v in headers if k.lower() not in (b"content-encoding", b"content-length")
        ]
        new_headers.append((b"content-length", str(len(body)).encode()))
        scope = dict(scope, headers=new_headers)
        sent = False

        async def replay() -> Message:
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        await self.app(scope, replay, send)
