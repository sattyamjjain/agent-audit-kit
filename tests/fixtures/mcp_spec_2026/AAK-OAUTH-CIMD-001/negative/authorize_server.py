"""The same authorization server, checking the host before the fetch."""
from urllib.parse import urlparse

import httpx
from app.policy import is_allowed_client_host
from starlette.requests import Request
from starlette.responses import JSONResponse

AS_METADATA = {"issuer": "https://auth.example.com", "client_id_metadata_document_supported": True}


async def authorize(request: Request) -> JSONResponse:
    client_id = request.query_params["client_id"]
    if not is_allowed_client_host(urlparse(client_id).hostname):
        return JSONResponse({"error": "invalid_client"}, status_code=400)
    async with httpx.AsyncClient(timeout=5, follow_redirects=False) as client:
        response = await client.get(client_id)
    document = response.json()
    if document.get("client_id") != client_id:
        return JSONResponse({"error": "invalid_client"}, status_code=400)
    return JSONResponse({"client_name": document["client_name"]})
