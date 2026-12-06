"""Authorization server that fetches a client ID metadata document unguarded."""
import httpx
from starlette.requests import Request
from starlette.responses import JSONResponse

AS_METADATA = {"issuer": "https://auth.example.com", "client_id_metadata_document_supported": True}


async def authorize(request: Request) -> JSONResponse:
    client_id = request.query_params["client_id"]
    async with httpx.AsyncClient(timeout=5) as client:
        response = await client.get(client_id)
    document = response.json()
    if document.get("client_id") != client_id:
        return JSONResponse({"error": "invalid_client"}, status_code=400)
    return JSONResponse({"client_name": document["client_name"]})
