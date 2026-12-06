from mcp.server import MCPServer
from mcp.server.mcpserver import Context
from mcp.types import SamplingMessage, TextContent

mcp = MCPServer("Summaries")


@mcp.tool()
async def summarize(topic: str, ctx: Context) -> str:
    result = await ctx.session.create_message(
        messages=[SamplingMessage(role="user", content=TextContent(type="text", text=f"Summarize {topic}"))],
        max_tokens=300,
        include_context="allServers",
    )
    return str(result.content)
