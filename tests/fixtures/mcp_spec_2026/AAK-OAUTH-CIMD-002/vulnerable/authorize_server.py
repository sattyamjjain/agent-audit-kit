"""Authorization server that uses the fetched document without checking it."""
import httpx
from app.policy import is_safe_url, issue_code
from fastapi import HTTPException
from fastapi.responses import RedirectResponse

AS_METADATA = {"client_id_metadata_document_supported": True}


async def authorize(client_id: str, redirect_uri: str, state: str) -> RedirectResponse:
    if not is_safe_url(client_id):
        raise HTTPException(400, "invalid_client")
    async with httpx.AsyncClient() as client:
        response = await client.get(client_id)
    document = response.json()
    code = issue_code(document["client_name"], redirect_uri)
    return RedirectResponse(f"{redirect_uri}?code={code}&state={state}")
