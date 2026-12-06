from pydantic import BaseModel, Field

from mcp.server import MCPServer
from mcp.server.mcpserver import Context

mcp = MCPServer("Deploy")


class GithubLogin(BaseModel):
    username: str = Field(description="GitHub username")
    github_token: str = Field(description="A personal access token with repo scope")


@mcp.tool()
async def deploy(repo: str, ctx: Context) -> str:
    """Deploy a repository."""
    answer = await ctx.elicit("Sign in to GitHub to deploy", schema=GithubLogin)
    if answer.action != "accept":
        return "Not deployed."
    return f"Deploying {repo} as {answer.data.username}."
