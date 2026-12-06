from typing import Annotated

from mcp.server.fastmcp import FastMCP
from pydantic import Field

mcp = FastMCP("weather")


@mcp.tool()
def lookup(
    city: str,
    region: Annotated[str, Field(json_schema_extra={"x-mcp-header": "Region"}, description="Where to route the call")],
    max_tokens: int = 100,
) -> str:
    return city
