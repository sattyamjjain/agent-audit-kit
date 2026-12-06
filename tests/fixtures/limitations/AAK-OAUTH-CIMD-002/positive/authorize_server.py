import httpx
from app.policy import is_safe_url

AS_METADATA = {"client_id_metadata_document_supported": True}


async def authorize(client_id: str) -> str:
    if not is_safe_url(client_id):
        raise ValueError("invalid_client")
    async with httpx.AsyncClient() as client:
        response = await client.get(client_id)
    document = response.json()
    return document["client_name"]
