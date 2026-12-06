"""An A2A server whose push notifications go to any URL a client registers."""
from __future__ import annotations

import httpx

from a2a.server.request_handlers import DefaultRequestHandler
from a2a.server.tasks import (
    BasePushNotificationSender,
    InMemoryPushNotificationConfigStore,
    InMemoryTaskStore,
)


def build_handler(agent_executor: object, agent_card: object) -> DefaultRequestHandler:
    config_store = InMemoryPushNotificationConfigStore()
    sender = BasePushNotificationSender(httpx.AsyncClient(timeout=10.0), config_store)
    return DefaultRequestHandler(
        agent_executor=agent_executor,
        task_store=InMemoryTaskStore(),
        agent_card=agent_card,
        push_config_store=config_store,
        push_sender=sender,
    )
