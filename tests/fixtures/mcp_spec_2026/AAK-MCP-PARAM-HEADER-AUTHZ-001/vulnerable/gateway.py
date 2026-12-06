"""MCP gateway that routes and authorizes on Mcp-Param headers."""
import httpx
from app.admin import forward_admin
from starlette.requests import Request
from starlette.responses import Response

UPSTREAMS = {"acme": "http://acme-mcp.internal", "globex": "http://globex-mcp.internal"}


async def proxy(request: Request) -> Response:
    role = request.headers.get("Mcp-Param-Role")
    if role == "admin":
        return await forward_admin(request)
    tenant = request.headers.get("Mcp-Param-Tenant", "acme")
    upstream = UPSTREAMS[tenant]
    async with httpx.AsyncClient() as client:
        reply = await client.post(f"{upstream}/mcp", content=await request.body())
    return Response(reply.content, status_code=reply.status_code)
