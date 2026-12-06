"""An A2A client that verifies each Agent Card's signature before using it."""
from __future__ import annotations

import httpx

from a2a.client import A2ACardResolver, ClientFactory, create_client
from a2a.utils.signing import create_signature_verifier

TRUSTED_KEYS: dict[str, str] = {"key-1": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"}


def key_provider(kid: str | None, jku: str | None) -> str:
    return TRUSTED_KEYS[kid or ""]


VERIFIER = create_signature_verifier(key_provider, ["ES256"])


async def discover(base_url: str) -> str:
    async with httpx.AsyncClient() as http:
        resolver = A2ACardResolver(http, base_url)
        card = await resolver.get_agent_card(signature_verifier=VERIFIER)
    return card.name


async def connect(factory: ClientFactory, agent_url: str) -> object:
    return await factory.create_from_url(agent_url, signature_verifier=VERIFIER)


async def quick(agent_url: str) -> object:
    return await create_client(agent_url, signature_verifier=VERIFIER)


async def from_card(agent_card: object) -> object:
    # A card already in hand is not fetched.
    return await create_client(agent_card)


async def extended(client: object, request: object) -> object:
    return await client.get_extended_agent_card(request, signature_verifier=VERIFIER)
