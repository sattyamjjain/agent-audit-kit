"""The tool list depends on the caller's scopes, and the handler marks it public."""
from mcp.server import Server
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.types import ListToolsResult, Tool

ADMIN_TOOLS = [Tool(name="drop_table", input_schema={"type": "object"})]
USER_TOOLS = [Tool(name="read_table", input_schema={"type": "object"})]


async def list_tools(ctx, params) -> ListToolsResult:
    token = get_access_token()
    tools = ADMIN_TOOLS + USER_TOOLS if token and "admin" in token.scopes else USER_TOOLS
    return ListToolsResult(tools=tools, ttl_ms=60_000, cache_scope="public")


server = Server("Tables", on_list_tools=list_tools)
