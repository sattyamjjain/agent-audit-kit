from typing import Annotated

from mcp.server.fastmcp import FastMCP
from pydantic import Field

mcp = FastMCP("weather")


@mcp.tool()
def lookup(
    city: str,
    key: Annotated[str, Field(json_schema_extra={"x-mcp-header": "Key"}, description="The caller's API key")],
) -> str:
    return city
