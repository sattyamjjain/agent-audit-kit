import os

os.environ["OTEL_SDK_DISABLED"] = "true"

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("notes")
