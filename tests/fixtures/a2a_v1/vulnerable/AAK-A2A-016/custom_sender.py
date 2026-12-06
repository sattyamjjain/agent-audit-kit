"""A custom A2A push sender that posts to whatever URL a client registered."""
from __future__ import annotations

import httpx

from a2a.server.tasks import PushNotificationConfigStore, PushNotificationSender


class WebhookSender(PushNotificationSender):
    def __init__(self, client: httpx.AsyncClient, store: PushNotificationConfigStore) -> None:
        self._client = client
        self._store = store

    async def send_notification(self, task_id: str, event: object) -> None:
        for config in await self._store.get_info_for_dispatch(task_id):
            target = config.url
            await self._client.post(
                target,
                json={"taskId": task_id},
                headers={"X-A2A-Notification-Token": config.token},
            )
