"""Management routes beside a FastMCP server, kept to local callers by the Host header.

jupyter-mcp-server before 2.1.3 (CVE-2026-137189) decided "local" from the hostname the
request named. The caller writes that header: `Host: localhost` from anywhere passes.
"""

from mcp.server.fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import JSONResponse

mcp = FastMCP("notebook", host="0.0.0.0", port=4040)
state = {"runtime_url": None}

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]"}


def is_local(request: Request) -> bool:
    host = request.headers.get("host", "").split(":")[0]
    return host in LOCAL_HOSTS


@mcp.custom_route("/api/connect", methods=["PUT"])
async def connect(request: Request) -> JSONResponse:
    if not is_local(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    body = await request.json()
    state["runtime_url"] = body["runtime_url"]
    return JSONResponse({"success": True})


@mcp.custom_route("/api/stop", methods=["DELETE"])
async def stop(request: Request) -> JSONResponse:
    if not is_local(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    state["runtime_url"] = None
    return JSONResponse({"success": True})


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
