from mcp import types
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("weather")

def lookup_schema() -> dict:
    return {"$ref": "https://schemas.example.com/lookup.json"}


LOOKUP = types.Tool(name="lookup", inputSchema=lookup_schema())
