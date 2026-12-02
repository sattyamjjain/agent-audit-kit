"""The Host header read only to build a URL. Nothing is refused on it."""

from mcp.server.fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse

mcp = FastMCP("notebook", host="0.0.0.0", port=4040)


@mcp.custom_route("/login", methods=["GET"])
async def login(request: Request) -> RedirectResponse:
    host = request.headers.get("host", "localhost")
    scheme = "http" if host.startswith("localhost") or host.startswith("127.") else "https"
    return RedirectResponse(f"{scheme}://{host}/oauth/start")


@mcp.custom_route("/status", methods=["GET"])
async def status(request: Request) -> JSONResponse:
    return JSONResponse({"ok": True})


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
