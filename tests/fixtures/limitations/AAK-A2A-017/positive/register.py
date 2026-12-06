"""An A2A client registering webhooks the receiver cannot authenticate."""
from __future__ import annotations

from a2a.types import TaskPushNotificationConfig


def unauthenticated(task_id: str) -> TaskPushNotificationConfig:
    # a2a-sdk 1.x: neither a token nor authentication.
    return TaskPushNotificationConfig(task_id=task_id, url="https://client.example.com/webhook/a2a")


def cleartext(task_id: str, token: str) -> TaskPushNotificationConfig:
    # A token, but sent to a remote host over plain http.
    return TaskPushNotificationConfig(task_id=task_id, url="http://client.example.com/webhook/a2a", token=token)
