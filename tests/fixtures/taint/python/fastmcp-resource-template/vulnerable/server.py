from mcp.server.fastmcp import FastMCP

mcp = FastMCP("notes")


@mcp.resource("notes://{name}")
def note(name: str) -> str:
    """One note, by file name."""
    return open(name).read()
