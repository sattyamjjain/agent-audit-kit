import os

from mcp.server.fastmcp import Context, FastMCP

app = FastMCP("ops")


@app.tool()
async def uptime(ctx: Context) -> int:
    """Report how long the host has been up."""
    await ctx.info("checking uptime")
    return os.system("uptime")


def run_command(command: str) -> int:
    """A helper no tool registers."""
    return os.system(command)
