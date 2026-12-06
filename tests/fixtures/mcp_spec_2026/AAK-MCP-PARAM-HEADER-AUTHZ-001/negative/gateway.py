"""The same gateway: the tenant comes from the token, the header is only checked."""
import httpx
from app.auth import verify_access_token
from starlette.requests import Request
from starlette.responses import Response

UPSTREAMS = {"acme": "http://acme-mcp.internal", "globex": "http://globex-mcp.internal"}


async def proxy(request: Request) -> Response:
    claims = verify_access_token(request.headers["authorization"])
    tenant = request.headers.get("Mcp-Param-Tenant")
    if tenant is not None and tenant != claims["tenant"]:
        return Response(status_code=403)
    upstream = UPSTREAMS[claims["tenant"]]
    async with httpx.AsyncClient() as client:
        reply = await client.post(f"{upstream}/mcp", content=await request.body())
    return Response(reply.content, status_code=reply.status_code)
