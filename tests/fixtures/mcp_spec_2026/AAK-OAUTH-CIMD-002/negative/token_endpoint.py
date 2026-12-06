"""A token endpoint reads the document for its keys; no redirect URI is in play."""
import httpx
from app.policy import is_safe_url, verify_client_assertion

AS_METADATA = {"client_id_metadata_document_supported": True}


async def token(client_id: str, assertion: str) -> dict:
    if not is_safe_url(client_id):
        raise ValueError("invalid_client")
    async with httpx.AsyncClient() as client:
        response = await client.get(client_id)
    document = response.json()
    if document["client_id"] != client_id:
        raise ValueError("invalid_client")
    return verify_client_assertion(assertion, document["jwks_uri"])
