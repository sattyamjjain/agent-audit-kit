import httpx


async def gather(session, query: str) -> list[str]:
    result = await session.call_tool("search", {"q": query})
    texts: list[str] = []
    for item in result.content:
        if item.type != "resource_link":
            continue
        response = httpx.get(str(item.uri))
        texts.append(response.text)
    return texts
