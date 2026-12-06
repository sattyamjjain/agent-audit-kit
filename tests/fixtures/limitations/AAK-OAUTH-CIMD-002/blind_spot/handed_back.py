"""A helper returns the document; the caller uses it unchecked."""
import httpx
from app.policy import is_safe_url

AS_METADATA = {"client_id_metadata_document_supported": True}


async def load_metadata(client_id: str) -> dict:
    if not is_safe_url(client_id):
        raise ValueError("invalid_client")
    async with httpx.AsyncClient() as client:
        response = await client.get(client_id)
    return response.json()


async def authorize(client_id: str, redirect_uri: str) -> str:
    document = await load_metadata(client_id)
    return f"{redirect_uri}?client={document['client_name']}"
