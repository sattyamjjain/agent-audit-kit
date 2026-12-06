"""A check runs before the fetch, but its answer is thrown away."""
from urllib.parse import urlparse

import httpx
from app.policy import is_allowed_host

AS_METADATA = {"client_id_metadata_document_supported": True}


async def authorize(client_id: str) -> dict:
    is_allowed_host(urlparse(client_id).hostname)
    async with httpx.AsyncClient() as client:
        return (await client.get(client_id)).json()
