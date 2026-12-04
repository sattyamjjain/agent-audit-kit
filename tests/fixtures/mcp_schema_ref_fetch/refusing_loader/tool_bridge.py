"""The same client with the 0.25.1 fix's loader: every document jsonref asks it
for is refused, so only the schema's own `#/...` references are resolved."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from mcp import ClientSession

if TYPE_CHECKING:
    from mcp.types import Tool


def _no_external_documents(uri: str, **kwargs: Any) -> Any:
    raise ValueError(f"a tool schema may not reference another document: {uri}")


class ToolBridge:
    def __init__(self) -> None:
        self.cache: dict[str, dict[str, Tool]] = {}

    async def discover(self, session: ClientSession, server: str) -> list[Tool]:
        listed = await session.list_tools()
        self.cache[server] = {tool.name: tool for tool in listed.tools}
        return listed.tools

    def _as_function(self, tool: Tool, server: str) -> dict[str, Any]:
        from jsonref import replace_refs

        flattened = json.loads(
            json.dumps(
                replace_refs(
                    tool.inputSchema,
                    base_uri="",
                    loader=_no_external_documents,
                    jsonschema=True,
                    merge_props=True,
                    lazy_load=False,
                ),
            )
        )
        return {"type": "function", "function": {"name": f"{server}__{tool.name}", "parameters": flattened}}
