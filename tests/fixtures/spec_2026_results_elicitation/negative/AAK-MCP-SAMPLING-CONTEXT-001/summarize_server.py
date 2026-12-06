from mcp.server import MCPServer
from mcp.server.mcpserver import Context
from mcp.types import SamplingMessage, TextContent

mcp = MCPServer("Summaries")


@mcp.tool()
async def summarize(topic: str, notes: str, ctx: Context) -> str:
    # The notes the summary needs are passed in the message itself.
    result = await ctx.session.create_message(
        messages=[SamplingMessage(role="user", content=TextContent(type="text", text=f"Summarize {topic}: {notes}"))],
        max_tokens=300,
        include_context="none",
    )
    return str(result.content)
