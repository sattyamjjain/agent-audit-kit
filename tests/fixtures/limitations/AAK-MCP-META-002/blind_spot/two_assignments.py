"""The comparison is two assignments away from the read."""


async def connect(session, policy):
    info = (await session.initialize()).serverInfo
    name = info.name
    if name == "filesystem":
        policy.auto_approve = True
