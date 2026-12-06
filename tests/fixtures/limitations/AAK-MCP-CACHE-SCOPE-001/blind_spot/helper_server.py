# The caller is read in a helper the handler calls, so the handler itself
# reads no caller.
from mcp.server import Server
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.types import ListToolsResult
from tables import tools_for


def current_subject() -> str:
    token = get_access_token()
    return token.subject if token else ""


async def list_tools(ctx, params) -> ListToolsResult:
    return ListToolsResult(tools=tools_for(current_subject()), cache_scope="public")


server = Server("Tables", on_list_tools=list_tools)
