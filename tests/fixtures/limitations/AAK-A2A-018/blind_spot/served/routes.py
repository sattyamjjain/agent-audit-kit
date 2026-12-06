"""The card declares a scheme, but this route serves the extended card to anyone."""
from __future__ import annotations

from starlette.requests import Request
from starlette.responses import JSONResponse

EXTENDED_CARD = {"name": "Invoice Agent", "skills": [{"id": "approve-payment", "name": "Approve payment"}]}


async def extended_agent_card(request: Request) -> JSONResponse:
    return JSONResponse(EXTENDED_CARD)
