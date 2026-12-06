# The scope is a variable, not a literal.
from mcp.server import Server
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.types import ListToolsResult
from tables import tools_for

SHARED = "public"


async def list_tools(ctx, params) -> ListToolsResult:
    token = get_access_token()
    return ListToolsResult(tools=tools_for(token), cache_scope=SHARED)


server = Server("Tables", on_list_tools=list_tools)
