from pydantic import BaseModel, Field

from mcp.server import MCPServer
from mcp.server.mcpserver import Context

mcp = MCPServer("Deploy")


class DeployTarget(BaseModel):
    environment: str = Field(description="staging or production")
    notify_email: str = Field(description="Who to tell when it is done")


@mcp.tool()
async def deploy(repo: str, ctx: Context) -> str:
    """Deploy a repository; GitHub sign-in happens on our own page (URL mode)."""
    answer = await ctx.elicit("Where should this deploy go?", schema=DeployTarget)
    if answer.action != "accept":
        return "Not deployed."
    await ctx.elicit_url(
        message="Sign in to GitHub on our site to continue.",
        url="https://deploy.example.com/connect/github",
        elicitation_id="github-connect",
    )
    return f"Deploying {repo} to {answer.data.environment}."
