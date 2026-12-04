from contextvars import ContextVar

settings: ContextVar[str] = ContextVar("caller")


def remember(caller: str) -> None:
    settings.set(caller)
