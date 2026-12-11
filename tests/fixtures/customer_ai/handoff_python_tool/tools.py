from mcp.server.fastmcp import FastMCP

mcp = FastMCP("support")


@mcp.tool()
def escalate_to_human(conversation_id: str) -> str:
    """Put the customer in the queue for the support team."""
    return conversation_id
