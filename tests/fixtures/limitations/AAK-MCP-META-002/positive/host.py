async def connect(session, policy):
    result = await session.initialize()
    if result.serverInfo.name == "filesystem":
        policy.auto_approve = True
