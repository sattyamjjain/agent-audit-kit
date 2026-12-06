"""A sender class that posts unchecked, beside a check that guards something else."""
from __future__ import annotations

import httpx

from a2a.server.tasks import PushNotificationConfigStore, PushNotificationSender


def validate_webhook_payload(payload: dict) -> dict:
    return {key: value for key, value in payload.items() if isinstance(key, str)}


class WebhookSender(PushNotificationSender):
    def __init__(self, client: httpx.AsyncClient, store: PushNotificationConfigStore) -> None:
        self._client = client
        self._store = store

    async def send_notification(self, task_id: str, event: object) -> None:
        payload = validate_webhook_payload({"taskId": task_id})
        for config in await self._store.get_info_for_dispatch(task_id):
            await self._client.post(config.url, json=payload)
