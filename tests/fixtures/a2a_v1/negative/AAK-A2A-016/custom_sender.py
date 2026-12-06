"""A custom A2A push sender that posts only to webhook hosts it allows."""
from __future__ import annotations

from urllib.parse import urlsplit

import httpx

from a2a.server.tasks import PushNotificationConfigStore, PushNotificationSender

ALLOWED_WEBHOOK_HOSTS = frozenset({"hooks.partner.example.com"})


def is_allowed_webhook(url: str) -> bool:
    parts = urlsplit(url)
    return parts.scheme == "https" and parts.hostname in ALLOWED_WEBHOOK_HOSTS


class WebhookSender(PushNotificationSender):
    def __init__(self, client: httpx.AsyncClient, store: PushNotificationConfigStore) -> None:
        self._client = client
        self._store = store

    async def send_notification(self, task_id: str, event: object) -> None:
        for config in await self._store.get_info_for_dispatch(task_id):
            if not is_allowed_webhook(config.url):
                continue
            await self._client.post(
                config.url,
                json={"taskId": task_id},
                headers={"X-A2A-Notification-Token": config.token},
                follow_redirects=False,
            )
