"""X-Forwarded-For first, the socket peer only when the header is absent.

The peer read here decides nothing a caller cannot override: send the header and it is
never consulted.
"""

from mcp.server.fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import JSONResponse

mcp = FastMCP("notebook", host="0.0.0.0", port=4040)
state = {"runtime_url": None}


def is_local(request: Request) -> bool:
    ip = request.headers.get("x-forwarded-for") or request.client.host
    return ip in ("127.0.0.1", "::1")


@mcp.custom_route("/api/connect", methods=["PUT"])
async def connect(request: Request) -> JSONResponse:
    if not is_local(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    body = await request.json()
    state["runtime_url"] = body["runtime_url"]
    return JSONResponse({"success": True})


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
