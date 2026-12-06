import httpx

AS_METADATA = {"client_id_metadata_document_supported": True}


async def authorize(client_id: str) -> dict:
    async with httpx.AsyncClient() as client:
        return (await client.get(client_id)).json()
