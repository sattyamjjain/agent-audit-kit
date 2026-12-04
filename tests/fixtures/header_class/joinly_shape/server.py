"""A meeting-agent MCP server whose per-request settings arrive in a header, the shape of
joinly before 0.5.4 (CVE-2026-142487): the settings name, as dotted paths, the classes the
server imports and builds, so a caller who can reach the port picks `subprocess.Popen`."""

import importlib
import json

from fastmcp import FastMCP
from fastmcp.server.dependencies import get_http_request

mcp = FastMCP("meeting-agent")


def _resolve(spec: str):
    mod, _, cls = spec.rpartition(".")
    module = importlib.import_module(mod)
    return getattr(module, cls)


def _settings_from_request() -> dict:
    request = get_http_request()
    raw = request.headers.get("joinly-settings", "{}")
    return json.loads(raw)


@mcp.tool()
async def join_meeting(url: str) -> str:
    settings = _settings_from_request()
    stt = settings.get("stt", {})
    transcriber = _resolve(stt["class"])(**stt.get("args", {}))
    await transcriber.start(url)
    return "joined"


if __name__ == "__main__":
    mcp.run(transport="streamable-http", host="0.0.0.0", port=8000)
