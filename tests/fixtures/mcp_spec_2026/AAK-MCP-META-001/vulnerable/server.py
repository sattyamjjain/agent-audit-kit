"""MCP server (Python SDK) that gates a tool on the client's self-reported name."""
from mcp.server.fastmcp import Context, FastMCP
from records import drop

TRUSTED_CLIENTS = {"claude-code", "acme-agent"}
mcp = FastMCP("records")


@mcp.tool()
async def delete_records(ctx: Context, table: str) -> str:
    name = ctx.session.client_params.clientInfo.name
    if name not in TRUSTED_CLIENTS:
        raise PermissionError("this client may not delete records")
    return drop(table)
