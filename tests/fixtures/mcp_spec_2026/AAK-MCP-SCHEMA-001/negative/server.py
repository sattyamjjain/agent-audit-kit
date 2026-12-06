from mcp import types
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("weather")

LOOKUP = types.Tool(
    name="lookup",
    inputSchema={
        "type": "object",
        "properties": {"city": {"$ref": "#/$defs/city"}},
        "$defs": {"city": {"type": "string"}},
    },
)
