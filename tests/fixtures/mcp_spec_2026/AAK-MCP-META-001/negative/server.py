"""The same server, using clientInfo only for logs and the token for access."""
import logging

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.fastmcp import Context, FastMCP
from records import drop

log = logging.getLogger(__name__)
mcp = FastMCP("records")


@mcp.tool()
async def delete_records(ctx: Context, table: str) -> str:
    info = ctx.session.client_params.clientInfo
    log.info("delete_records from %s %s", info.name, info.version)
    if info.name == "vscode":
        log.debug("request from the editor")
    if "records:delete" not in get_access_token().scopes:
        raise PermissionError("missing scope records:delete")
    return drop(table)
