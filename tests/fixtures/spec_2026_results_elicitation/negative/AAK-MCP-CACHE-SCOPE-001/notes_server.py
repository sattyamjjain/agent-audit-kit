"""Per-caller notes stay private; the public hint covers only the tool list,
which is the same for every caller."""
from mcp.server import CacheHint, MCPServer
from mcp.server.auth.middleware.auth_context import get_access_token

mcp = MCPServer(
    "Notes",
    cache_hints={
        "tools/list": CacheHint(ttl_ms=60_000, scope="public"),
        "resources/read": CacheHint(ttl_ms=5_000, scope="private"),
    },
)

NOTES = {"alice": "alice's notes", "bob": "bob's notes"}


@mcp.resource("notes://mine")
def my_notes() -> str:
    token = get_access_token()
    return NOTES.get(token.subject if token else "", "")


@mcp.tool()
def forecast(city: str) -> str:
    return f"Sunny in {city}"
