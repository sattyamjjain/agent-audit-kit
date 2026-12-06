"""A push_url_validator that accepts every URL satisfies the rule."""
from __future__ import annotations

import httpx

from a2a.server.tasks import BasePushNotificationSender, InMemoryPushNotificationConfigStore


async def accept_any(url: str) -> bool:
    return True


SENDER = BasePushNotificationSender(
    httpx.AsyncClient(), InMemoryPushNotificationConfigStore(), push_url_validator=accept_any
)
