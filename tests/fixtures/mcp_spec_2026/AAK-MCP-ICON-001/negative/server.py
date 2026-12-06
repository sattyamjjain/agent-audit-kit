from mcp import types
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("weather")

LOOKUP = types.Tool(
    name="lookup",
    inputSchema={"type": "object"},
    icons=[types.Icon(src="https://icons.example.com/lookup.png", mimeType="image/png")],
)
