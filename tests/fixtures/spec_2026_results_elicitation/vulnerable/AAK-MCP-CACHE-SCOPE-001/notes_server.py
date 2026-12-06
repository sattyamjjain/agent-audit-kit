"""Each caller reads their own notes, and the server-wide hint shares them."""
from mcp.server import CacheHint, MCPServer
from mcp.server.auth.middleware.auth_context import get_access_token

mcp = MCPServer(
    "Notes",
    cache_hints={"resources/read": CacheHint(ttl_ms=60_000, scope="public")},
)

NOTES = {"alice": "alice's notes", "bob": "bob's notes"}


@mcp.resource("notes://mine")
def my_notes() -> str:
    token = get_access_token()
    return NOTES.get(token.subject if token else "", "")
