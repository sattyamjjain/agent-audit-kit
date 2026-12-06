"""The document's client_id is compared, but with the wrong value."""
import httpx
from app.policy import is_safe_url

AS_METADATA = {"client_id_metadata_document_supported": True}


async def authorize(request, client_id: str) -> str:
    if not is_safe_url(client_id):
        raise ValueError("invalid_client")
    async with httpx.AsyncClient() as client:
        response = await client.get(client_id)
    document = response.json()
    if document["client_id"] == request.url.hostname:
        raise ValueError("invalid_client")
    return document["client_name"]
