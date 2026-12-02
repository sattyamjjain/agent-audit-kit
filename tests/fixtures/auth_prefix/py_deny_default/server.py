"""The aiui 0.3.155 shape: deny by default, with a short list of public paths."""

import os

import uvicorn
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.responses import JSONResponse
from starlette.routing import Route

API_KEY = os.environ.get("AIUI_API_KEY", "")


class AuthEnforcementMiddleware:
    """Deny by default: every HTTP request needs the key, except the exempt paths."""

    EXEMPT_PATHS = {"/api/health", "/api/auth/login"}

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] in ("http", "websocket"):
            path = scope["path"]
            if path not in self.EXEMPT_PATHS and not path.startswith("/static/"):
                headers = dict(scope.get("headers", []))
                supplied = headers.get(b"authorization", b"").decode()
                if supplied != f"Bearer {API_KEY}":
                    response = JSONResponse({"error": "unauthorized"}, status_code=401)
                    await response(scope, receive, send)
                    return
        await self.app(scope, receive, send)


async def list_agents(request):
    return JSONResponse({"agents": ["researcher"]})


async def run_agent(request):
    body = await request.json()
    return JSONResponse({"output": body.get("prompt")})


app = Starlette(
    routes=[
        Route("/agents", list_agents, methods=["GET"]),
        Route("/run", run_agent, methods=["POST"]),
    ],
    middleware=[Middleware(AuthEnforcementMiddleware)],
)

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8082)
