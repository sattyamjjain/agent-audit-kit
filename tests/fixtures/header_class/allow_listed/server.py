"""The same server with the fix's shape: a dotted path is imported only when it is on a
fixed list of the server's own classes."""

import importlib
import json

from fastmcp import FastMCP
from fastmcp.server.dependencies import get_http_request

mcp = FastMCP("meeting-agent")

ALLOWED = {
    "joinly.providers.whisper.WhisperSTT",
    "joinly.providers.deepgram.DeepgramSTT",
}


def _resolve(spec: str):
    if spec not in ALLOWED:
        raise ValueError(f"unknown provider {spec!r}")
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
