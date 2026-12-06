async def summarize(ctx, messages) -> str:
    result = await ctx.session.create_message(messages=messages, max_tokens=300, include_context="allServers")
    return str(result.content)
