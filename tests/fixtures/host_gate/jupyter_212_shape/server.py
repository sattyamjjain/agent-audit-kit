"""The shape of jupyter-mcp-server 2.1.2's management-route middleware (CVE-2026-137189).

It answers 421 unless `request.url.hostname`, which Starlette builds from the Host header,
is a loopback name. The bind is in utils.py beside this file.
"""

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

MANAGEMENT_ROUTE_PATHS = {"/api/connect", "/api/stop", "/api/healthz"}
LOCAL_HOSTNAMES = {"localhost", "127.0.0.1", "::1"}


def _is_local_hostname(hostname: str | None) -> bool:
    return bool(hostname and hostname.lower() in LOCAL_HOSTNAMES)


class ManagementRouteSecurityMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        if request.url.path.rstrip("/") not in MANAGEMENT_ROUTE_PATHS:
            return await call_next(request)
        if not _is_local_hostname(request.url.hostname):
            return JSONResponse({"error": "Invalid Host header"}, status_code=421)
        return await call_next(request)
