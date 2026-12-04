from contextvars import ContextVar

from pydantic import BaseModel


class Settings(BaseModel):
    stt: str = "whisper"
    stt_args: dict = {}


_CURRENT: ContextVar[Settings] = ContextVar("settings", default=Settings())


def current_settings() -> Settings:
    return _CURRENT.get()


def use_settings(settings: Settings) -> None:
    _CURRENT.set(settings)
