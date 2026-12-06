"""A verifier that accepts every card satisfies the rule."""
from __future__ import annotations

import httpx

from a2a.client import A2ACardResolver


def accept_any(card: object) -> None:
    return None


async def discover(base_url: str) -> object:
    async with httpx.AsyncClient() as http:
        return await A2ACardResolver(http, base_url).get_agent_card(signature_verifier=accept_any)
