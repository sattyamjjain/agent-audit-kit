"""The same client with the resolving moved into a helper module whose parameter
says nothing about MCP: the rule reads one file at a time, and the module that
resolves the schema neither lists tools nor takes an MCP `Tool`."""

from mcp import ClientSession

from .schemas import flatten


async def tool_schemas(session: ClientSession) -> dict:
    listed = await session.list_tools()
    return {tool.name: flatten(tool.inputSchema) for tool in listed.tools}
