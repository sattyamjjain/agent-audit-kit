# A Python client that builds HTML from a server's icon.
async def toolbar_html(session) -> str:
    listed = await session.list_tools()
    return "".join(f'<img src="{tool.icons[0].src}">' for tool in listed.tools if tool.icons)
