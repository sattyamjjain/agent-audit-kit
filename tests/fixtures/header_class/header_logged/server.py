"""A header read only to log who called; the class the server builds is fixed in code."""

import importlib
import logging

from fastmcp import FastMCP
from fastmcp.server.dependencies import get_http_request

mcp = FastMCP("meeting-agent")
log = logging.getLogger(__name__)
PROVIDER = "joinly.providers.whisper.WhisperSTT"


def _resolve(spec: str):
    mod, _, cls = spec.rpartition(".")
    return getattr(importlib.import_module(mod), cls)


@mcp.tool()
async def join_meeting(url: str) -> str:
    request = get_http_request()
    log.info("join from %s", request.headers.get("x-client-name", "unknown"))
    transcriber = _resolve(PROVIDER)()
    await transcriber.start(url)
    return "joined"
