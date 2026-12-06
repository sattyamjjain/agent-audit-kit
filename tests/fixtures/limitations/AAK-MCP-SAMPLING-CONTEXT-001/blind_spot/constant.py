# The value is held in a constant.
EVERY_SERVER = "allServers"


async def summarize(ctx, messages) -> str:
    result = await ctx.session.create_message(messages=messages, max_tokens=300, include_context=EVERY_SERVER)
    return str(result.content)
