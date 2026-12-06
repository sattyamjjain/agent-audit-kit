"""The same host: serverInfo is shown, approval comes from the user's config."""
from mcp import ClientSession


async def connect(session: ClientSession, policy, configured) -> None:
    result = await session.initialize()
    print(f"connected to {result.serverInfo.name} {result.serverInfo.version}")
    if result.serverInfo.name not in configured.expected_names:
        raise RuntimeError("server name changed since it was approved")
    policy.auto_approve = configured.auto_approve
