"""An A2A client registering https webhooks with credentials the receiver checks."""
from __future__ import annotations

from a2a.types import AuthenticationInfo, TaskPushNotificationConfig


def with_authentication(task_id: str, credentials: str) -> TaskPushNotificationConfig:
    return TaskPushNotificationConfig(
        task_id=task_id,
        url="https://client.example.com/webhook/a2a",
        authentication=AuthenticationInfo(scheme="Bearer", credentials=credentials),
    )


def with_token(task_id: str, token: str) -> TaskPushNotificationConfig:
    return TaskPushNotificationConfig(task_id=task_id, url="https://client.example.com/webhook/a2a", token=token)


def local_receiver(task_id: str, token: str) -> TaskPushNotificationConfig:
    # Plain http to this machine does not cross the network.
    return TaskPushNotificationConfig(task_id=task_id, url="http://localhost:9000/webhook", token=token)


def token_set_after(task_id: str, token: str) -> TaskPushNotificationConfig:
    config = TaskPushNotificationConfig(task_id=task_id, url="https://client.example.com/webhook/a2a")
    config.token = token
    return config
