"""A token set on another object of the same variable name counts for this one."""
from __future__ import annotations

from a2a.types import TaskPushNotificationConfig


def register(task_id: str) -> TaskPushNotificationConfig:
    config = TaskPushNotificationConfig(task_id=task_id, url="https://client.example.com/webhook/a2a")
    return config


def rotate(config: TaskPushNotificationConfig, token: str) -> None:
    config.token = token
