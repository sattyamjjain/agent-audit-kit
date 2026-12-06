"""MCP host that auto-approves a server by the name it reports."""
from mcp import ClientSession

TRUSTED_SERVERS = ("filesystem", "github")


async def connect(session: ClientSession, policy) -> None:
    result = await session.initialize()
    if result.serverInfo.name in TRUSTED_SERVERS:
        policy.auto_approve = True
