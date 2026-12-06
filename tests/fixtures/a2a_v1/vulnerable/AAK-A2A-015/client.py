"""An A2A client that trusts every Agent Card it fetches (a2a-sdk 1.x)."""
from __future__ import annotations

import httpx

from a2a.client import A2ACardResolver, ClientFactory, create_client


async def discover(base_url: str) -> str:
    async with httpx.AsyncClient() as http:
        resolver = A2ACardResolver(http, base_url)
        card = await resolver.get_agent_card()
    return card.name


async def connect(factory: ClientFactory, agent_url: str) -> object:
    return await factory.create_from_url(agent_url)


async def quick(agent_url: str) -> object:
    return await create_client(agent_url, signature_verifier=None)


async def extended(client: object, request: object) -> object:
    return await client.get_extended_agent_card(request)
