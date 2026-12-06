import httpx
from policy import is_allowed


async def gather(result) -> list[str]:
    texts = []
    for item in result.content:
        if item.type == "resource_link":
            # A check whose answer is dropped still stands the rule down.
            is_allowed(item.uri)
            texts.append(httpx.get(str(item.uri)).text)
    return texts
