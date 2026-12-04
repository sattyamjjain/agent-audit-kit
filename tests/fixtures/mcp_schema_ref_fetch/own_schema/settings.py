"""An MCP client that resolves the $refs of its own settings schema, a file it
ships, and only reads tool names from the server."""

from __future__ import annotations

import json
from pathlib import Path

import jsonref
from mcp import ClientSession

_SCHEMA_FILE = Path(__file__).with_name("settings.schema.json")


def settings_schema() -> dict:
    document = json.loads(_SCHEMA_FILE.read_text(encoding="utf-8"))
    return jsonref.replace_refs(document, base_uri=_SCHEMA_FILE.as_uri())


async def tool_names(session: ClientSession) -> list[str]:
    listed = await session.list_tools()
    return [tool.name for tool in listed.tools]
