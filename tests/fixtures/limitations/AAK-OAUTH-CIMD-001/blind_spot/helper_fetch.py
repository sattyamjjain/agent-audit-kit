"""The fetch sits in a helper that takes the URL under another name."""
import httpx

AS_METADATA = {"client_id_metadata_document_supported": True}


async def load(url: str) -> dict:
    async with httpx.AsyncClient() as client:
        return (await client.get(url)).json()


async def authorize(client_id: str) -> dict:
    return await load(client_id)
