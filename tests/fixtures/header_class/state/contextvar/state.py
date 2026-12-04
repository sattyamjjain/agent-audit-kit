from contextvars import ContextVar

CURRENT: ContextVar[str] = ContextVar("plugin", default="myapp.plugins.default")


def remember(spec: str) -> None:
    CURRENT.set(spec)


def current() -> str:
    return CURRENT.get()
