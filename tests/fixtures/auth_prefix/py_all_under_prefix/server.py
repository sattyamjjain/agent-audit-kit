"""Auth under /api, and every route is under /api."""

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

app = FastAPI()


@app.middleware("http")
async def require_token(request: Request, call_next):
    if request.url.path.startswith("/api/"):
        if request.headers.get("authorization") != "Bearer expected":
            return JSONResponse({"detail": "unauthorized"}, status_code=401)
    return await call_next(request)


@app.get("/api/me")
async def me():
    return {"user": "me"}


@app.post("/api/run")
async def run(payload: dict):
    return {"ran": payload.get("task")}
