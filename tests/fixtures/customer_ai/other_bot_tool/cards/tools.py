from mcp.server.fastmcp import FastMCP

mcp = FastMCP("cards")


@mcp.tool()
def transfer_to_human(card_id: str) -> str:
    """Hand a card dispute to the cards team's live agents."""
    return card_id
