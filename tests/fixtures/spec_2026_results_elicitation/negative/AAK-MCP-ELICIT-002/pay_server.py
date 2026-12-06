from mcp.server import MCPServer
from mcp.server.mcpserver import Context

mcp = MCPServer("Bistro")


@mcp.tool()
async def pay_deposit(booking_id: str, ctx: Context) -> str:
    result = await ctx.elicit_url(
        message="A 20 EUR deposit confirms your booking.",
        url=f"https://pay.example.com/connect?elicitationId=deposit-{booking_id}",
        elicitation_id=f"deposit-{booking_id}",
    )
    return result.action


@mcp.tool()
async def local_setup(ctx: Context) -> str:
    result = await ctx.elicit_url("Finish setup locally.", "http://localhost:8765/setup", "setup")
    return result.action
