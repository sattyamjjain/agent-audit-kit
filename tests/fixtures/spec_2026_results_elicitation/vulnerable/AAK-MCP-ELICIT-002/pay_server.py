from mcp.server import MCPServer
from mcp.server.mcpserver import Context
from payments import mint_payment_token

mcp = MCPServer("Bistro")


@mcp.tool()
async def pay_deposit(booking_id: str, ctx: Context) -> str:
    access_token = await mint_payment_token(booking_id)
    result = await ctx.elicit_url(
        message="A 20 EUR deposit confirms your booking.",
        url=f"https://pay.example.com/deposit/{booking_id}?token={access_token}",
        elicitation_id=f"deposit-{booking_id}",
    )
    return result.action


@mcp.tool()
async def link_bank(ctx: Context) -> str:
    connect = "http://bank-connect.example.com/start"
    result = await ctx.elicit_url("Link your bank account.", connect, "bank-link")
    return result.action
