"""Auth under /api; outside it only a health check and static files."""

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

app = FastAPI()


@app.middleware("http")
async def require_token(request: Request, call_next):
    if request.url.path.startswith("/api/"):
        if request.headers.get("authorization") != "Bearer expected":
            return JSONResponse({"detail": "unauthorized"}, status_code=401)
    return await call_next(request)


@app.get("/health")
async def health():
    return {"ok": True}


@app.post("/api/run")
async def run(payload: dict):
    return {"ran": payload.get("task")}


app.mount("/static", StaticFiles(directory="static"), name="static")
