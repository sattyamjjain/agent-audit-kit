"""Starlette: a BaseHTTPMiddleware that lets everything outside /api through first."""

import os

import uvicorn
from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.routing import Route

EXPECTED_KEY = os.environ.get("REPORTS_KEY", "")


class KeyMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        if not request.url.path.startswith("/api"):
            return await call_next(request)
        if request.headers.get("x-api-key") != EXPECTED_KEY:
            return PlainTextResponse("forbidden", status_code=403)
        return await call_next(request)


async def items(request):
    return JSONResponse({"items": []})


async def reports(request):
    return JSONResponse({"reports": ["q3"]})


app = Starlette(routes=[Route("/api/items", items), Route("/reports", reports)])
app.add_middleware(KeyMiddleware)

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8090)
