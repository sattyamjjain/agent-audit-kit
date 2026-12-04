"""A meeting-agent server whose per-request settings arrive in a header and are put in a
context variable, from which the container that builds the providers reads them back: the
shape of joinly before 0.5.4 (CVE-2026-142487), spread over three files as joinly's is."""

import json

from fastmcp import FastMCP
from fastmcp.server.dependencies import get_http_request

from meet.container import Container
from meet.settings import Settings, current_settings, use_settings

mcp = FastMCP("meeting-agent")


def _settings_from_request() -> Settings:
    merged = current_settings().model_dump()
    try:
        raw = get_http_request().headers.get("x-agent-settings")
    except RuntimeError:
        raw = None
    if not raw:
        return current_settings()
    for key, value in json.loads(raw).items():
        merged[key] = value
    return Settings.model_validate(merged)


@mcp.tool()
async def join_meeting(url: str) -> str:
    use_settings(_settings_from_request())
    async with Container() as session:
        await session.join(url)
    return "joined"
