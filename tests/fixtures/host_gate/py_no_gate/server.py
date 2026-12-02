"""No gate at all: AAK-DNS-REBIND-003 reports the route; there is no header gate to report."""

from mcp.server.fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import JSONResponse

mcp = FastMCP("notebook", host="0.0.0.0", port=4040)
state = {"runtime_url": None}


@mcp.custom_route("/api/connect", methods=["PUT"])
async def connect(request: Request) -> JSONResponse:
    body = await request.json()
    state["runtime_url"] = body["runtime_url"]
    return JSONResponse({"success": True})


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
