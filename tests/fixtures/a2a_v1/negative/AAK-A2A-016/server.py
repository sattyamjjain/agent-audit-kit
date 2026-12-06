"""An A2A server that refuses private and loopback webhook URLs (a2a-sdk 1.1.4 or later)."""
from __future__ import annotations

import httpx

from a2a.server.request_handlers import DefaultRequestHandler
from a2a.server.tasks import (
    BasePushNotificationSender,
    InMemoryPushNotificationConfigStore,
    InMemoryTaskStore,
)
from a2a.utils.push_url_validator import validate_push_notification_url


def build_handler(agent_executor: object, agent_card: object) -> DefaultRequestHandler:
    config_store = InMemoryPushNotificationConfigStore()
    sender = BasePushNotificationSender(
        httpx.AsyncClient(timeout=10.0),
        config_store,
        push_url_validator=validate_push_notification_url,
    )
    return DefaultRequestHandler(
        agent_executor=agent_executor,
        task_store=InMemoryTaskStore(),
        agent_card=agent_card,
        push_config_store=config_store,
        push_sender=sender,
    )
