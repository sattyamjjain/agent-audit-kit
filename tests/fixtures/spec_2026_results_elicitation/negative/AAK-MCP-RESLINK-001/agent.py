from urllib.parse import urlparse

import httpx


async def gather(session, query: str) -> list[str]:
    result = await session.call_tool("search", {"q": query})
    texts: list[str] = []
    for item in result.content:
        if item.type != "resource_link":
            continue
        if urlparse(str(item.uri)).scheme != "https":
            read = await session.read_resource(item.uri)
            texts.append(str(read.contents))
            continue
        texts.append(httpx.get(str(item.uri)).text)
    return texts
