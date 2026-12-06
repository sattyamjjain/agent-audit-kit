"""Arguments passed through **kwargs, and an agent URL in a name that says card."""
from __future__ import annotations

import httpx

from a2a.client import A2ACardResolver, create_client


async def discover(base_url: str, **options: object) -> object:
    async with httpx.AsyncClient() as http:
        return await A2ACardResolver(http, base_url).get_agent_card(**options)


async def quick(remote_card_address: str) -> object:
    return await create_client(remote_card_address)
