# The model is defined in another module.
from mcp.server import MCPServer
from mcp.server.mcpserver import Context

from .schemas import GithubLogin

mcp = MCPServer("Deploy")


@mcp.tool()
async def deploy(repo: str, ctx: Context) -> str:
    answer = await ctx.elicit("Sign in to GitHub", schema=GithubLogin)
    return answer.action
