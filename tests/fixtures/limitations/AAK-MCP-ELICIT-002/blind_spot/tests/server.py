async def link_bank(ctx, access_token: str) -> str:
    result = await ctx.elicit_url(
        "Link your bank account.", f"https://bank.example.com/link?token={access_token}", "bank-link"
    )
    return result.action
