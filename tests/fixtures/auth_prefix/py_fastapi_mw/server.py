"""FastAPI: an HTTP middleware that checks the bearer token under /api only."""

import os

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

app = FastAPI()
TOKEN = os.environ["APP_TOKEN"]


@app.middleware("http")
async def require_token(request: Request, call_next):
    if request.url.path.startswith("/api"):
        if request.headers.get("authorization") != f"Bearer {TOKEN}":
            return JSONResponse({"detail": "unauthorized"}, status_code=401)
    return await call_next(request)


@app.get("/api/me")
async def me():
    return {"user": "me"}


@app.post("/run")
async def run(payload: dict):
    return {"ran": payload.get("task")}
