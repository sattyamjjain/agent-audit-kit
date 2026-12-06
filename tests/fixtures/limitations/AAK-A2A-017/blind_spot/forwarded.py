"""A config built from **kwargs, one given its http URL after the call, one from an f-string."""
from __future__ import annotations

from a2a.types import TaskPushNotificationConfig


def from_fields(task_id: str) -> TaskPushNotificationConfig:
    fields = {"task_id": task_id, "url": "https://client.example.com/webhook/a2a"}
    return TaskPushNotificationConfig(**fields)


def url_later(task_id: str, token: str) -> TaskPushNotificationConfig:
    later = TaskPushNotificationConfig(task_id=task_id, token=token)
    later.url = "http://client.example.com/webhook/a2a"
    return later


def from_template(task_id: str, token: str, host: str) -> TaskPushNotificationConfig:
    return TaskPushNotificationConfig(task_id=task_id, url=f"http://{host}/webhook/a2a", token=token)
