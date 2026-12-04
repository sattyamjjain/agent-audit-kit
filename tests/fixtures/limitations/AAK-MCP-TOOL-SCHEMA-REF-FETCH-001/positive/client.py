"""One module: the client lists a server's tools and resolves each input schema's
$refs with jsonref's default loader, which fetches and opens what they name."""

import jsonref
from mcp import ClientSession


async def tool_schemas(session: ClientSession) -> dict:
    listed = await session.list_tools()
    return {tool.name: jsonref.replace_refs(tool.inputSchema) for tool in listed.tools}
