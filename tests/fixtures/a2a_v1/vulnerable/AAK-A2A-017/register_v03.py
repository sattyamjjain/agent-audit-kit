"""The same webhook registered through a2a-sdk 0.3.x, with no token or authentication."""
from __future__ import annotations

from a2a.types import MessageSendConfiguration, PushNotificationConfig


def send_configuration() -> MessageSendConfiguration:
    return MessageSendConfiguration(
        push_notification_config=PushNotificationConfig(url="https://client.example.com/webhook/a2a"),
    )
