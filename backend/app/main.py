from fastapi import FastAPI
from .api.routes.router import router

app = FastAPI(title="Detection Agent")
app.include_router(router)

@app.get("/health")
def health():
    return {"ok": True}