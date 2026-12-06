"""A push sender written as a plain function, posting to the registered URL unchecked."""
from __future__ import annotations

import httpx

from a2a.server.tasks import PushNotificationConfigStore


async def send_task_update(client: httpx.AsyncClient, store: PushNotificationConfigStore, task_id: str) -> None:
    for config in await store.get_info_for_dispatch(task_id):
        await client.post(config.url, json={"taskId": task_id})
