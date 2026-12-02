"""Both checks, the shape of the fix: the peer stops a remote caller, the Host
allow-list stops a page whose name was rebound to 127.0.0.1."""

from mcp.server.fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import JSONResponse

mcp = FastMCP("notebook", host="0.0.0.0", port=4040)
state = {"runtime_url": None}

LOOPBACK = ("127.0.0.1", "::1")
LOCAL_NAMES = ("localhost", "127.0.0.1", "[::1]")


def is_local(request: Request) -> bool:
    peer = request.client.host if request.client else ""
    name = request.headers.get("host", "").rsplit(":", 1)[0]
    return peer in LOOPBACK and name in LOCAL_NAMES


@mcp.custom_route("/api/connect", methods=["PUT"])
async def connect(request: Request) -> JSONResponse:
    if not is_local(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    body = await request.json()
    state["runtime_url"] = body["runtime_url"]
    return JSONResponse({"success": True})


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
