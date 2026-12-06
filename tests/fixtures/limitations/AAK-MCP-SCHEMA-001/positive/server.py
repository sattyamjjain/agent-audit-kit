from mcp import types
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("weather")

LOOKUP = types.Tool(name="lookup", inputSchema={"$ref": "https://schemas.example.com/lookup.json"})
