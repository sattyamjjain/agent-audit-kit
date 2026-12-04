"""An MCP client that caches each server's tools and turns them into function
definitions for its model: the shape of AgentCrew 0.25.0's MCPService, written
for this fixture. The schema's $refs are resolved with jsonref's default loader."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from mcp import ClientSession

if TYPE_CHECKING:
    from mcp.types import Tool


class ToolBridge:
    def __init__(self) -> None:
        self.cache: dict[str, dict[str, Tool]] = {}

    async def discover(self, session: ClientSession, server: str) -> list[Tool]:
        listed = await session.list_tools()
        self.cache[server] = {tool.name: tool for tool in listed.tools}
        return listed.tools

    def definitions(self, server: str) -> list[dict[str, Any]]:
        return [self._as_function(tool, server) for tool in self.cache.get(server, {}).values()]

    def _as_function(self, tool: Tool, server: str) -> dict[str, Any]:
        from jsonref import replace_refs

        flattened = json.loads(
            json.dumps(
                replace_refs(tool.inputSchema, merge_props=True, jsonschema=True),
            )
        )
        flattened.pop("$defs", None)
        return {
            "type": "function",
            "function": {"name": f"{server}__{tool.name}", "description": tool.description, "parameters": flattened},
        }
