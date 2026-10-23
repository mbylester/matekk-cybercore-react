import asyncio
from contextlib import asynccontextmanager, suppress
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse

from .api.routes.dashboard import broadcast
from .api.routes.router import router
from .data.mock_store import state


async def _feed_loop():
    index = 0
    while True:
        await asyncio.sleep(2.2)
        feed_lines = state["feedLines"]
        line = feed_lines[index % len(feed_lines)]
        index += 1
        ts = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        await broadcast("feed", {**line, "ts": ts})


@asynccontextmanager
async def lifespan(_app: FastAPI):
    task = asyncio.create_task(_feed_loop())
    try:
        yield
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task


app = FastAPI(title="MATEKK CYBERCORE API", lifespan=lifespan)
app.include_router(router)


@app.get("/health")
@app.get("/api/health")
def health():
    return {"ok": True}


@app.exception_handler(HTTPException)
async def http_error_response(_request, exc: HTTPException):
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": exc.detail},
        headers=exc.headers,
    )