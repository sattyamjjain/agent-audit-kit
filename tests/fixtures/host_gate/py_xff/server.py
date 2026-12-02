"""A loopback gate on X-Forwarded-For, the Langflow shape (CVE-2026-9186).

Nothing in front of this server sets the header, so the caller does.
"""

from mcp.server.fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import JSONResponse

mcp = FastMCP("notebook", host="0.0.0.0", port=4040)
state = {"runtime_url": None}


def caller_ip(request: Request) -> str:
    return request.headers.get("x-forwarded-for", "").split(",")[0].strip()


@mcp.custom_route("/api/connect", methods=["PUT"])
async def connect(request: Request) -> JSONResponse:
    ip = caller_ip(request)
    if ip != "127.0.0.1" and not ip.startswith("127."):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    body = await request.json()
    state["runtime_url"] = body["runtime_url"]
    return JSONResponse({"success": True})


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
