"""An agent UI whose auth middleware covers /api/ alone, the aiui 0.3.154 shape.

CVE-2026-140348: the middleware returned 401 only for paths under /api/, so /agents,
/sessions and /run, registered outside that prefix, answered anyone who could reach the port.
"""

import os

import uvicorn
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.responses import JSONResponse
from starlette.routing import Route

API_KEY = os.environ.get("AIUI_API_KEY", "")


class AuthEnforcementMiddleware:
    """Enforces auth on /api/* routes when AUTH_ENFORCE=true."""

    EXEMPT_PATHS = {"/api/health", "/api/auth/login"}

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            path = scope["path"]
            if path.startswith("/api/") and path not in self.EXEMPT_PATHS:
                headers = dict(scope.get("headers", []))
                supplied = headers.get(b"authorization", b"").decode()
                if supplied != f"Bearer {API_KEY}":
                    response = JSONResponse({"error": "unauthorized"}, status_code=401)
                    await response(scope, receive, send)
                    return
        await self.app(scope, receive, send)


async def api_settings(request):
    return JSONResponse({"theme": "dark"})


async def list_agents(request):
    return JSONResponse({"agents": ["researcher", "coder"]})


async def create_session(request):
    return JSONResponse({"id": "s1"})


async def run_agent(request):
    body = await request.json()
    return JSONResponse({"output": body.get("prompt")})


app = Starlette(
    routes=[
        Route("/api/settings", api_settings, methods=["GET"]),
        Route("/agents", list_agents, methods=["GET"]),
        Route("/sessions", create_session, methods=["POST"]),
        Route("/run", run_agent, methods=["POST"]),
    ],
    middleware=[Middleware(AuthEnforcementMiddleware)],
)

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8082)
