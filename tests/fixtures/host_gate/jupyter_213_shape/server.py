"""The shape of jupyter-mcp-server 2.1.3's management-route middleware, the fix.

It keeps the Host check, which stops DNS rebinding, and adds the socket peer, which a
remote caller cannot write.
"""

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

MANAGEMENT_ROUTE_PATHS = {"/api/connect", "/api/stop", "/api/healthz"}
LOCAL_HOSTNAMES = {"localhost", "127.0.0.1", "::1"}


def _is_local_hostname(hostname: str | None) -> bool:
    return bool(hostname and hostname.lower() in LOCAL_HOSTNAMES)


def _is_local_peer(request: Request) -> bool:
    client = request.client
    return bool(client and client.host in ("127.0.0.1", "::1"))


class ManagementRouteSecurityMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        if request.url.path.rstrip("/") not in MANAGEMENT_ROUTE_PATHS:
            return await call_next(request)
        if not _is_local_hostname(request.url.hostname):
            return JSONResponse({"error": "Invalid Host header"}, status_code=421)
        if not _is_local_peer(request):
            return JSONResponse({"error": "Request must originate from localhost"}, status_code=421)
        return await call_next(request)
