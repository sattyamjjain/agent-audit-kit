import importlib

from meet.settings import current_settings


def _resolve(spec: str, *, package: str, suffix: str) -> type:
    if "." in spec:
        raise ImportError(f"dotted import paths are not allowed: {spec!r}")
    module_name = f"{package}.{spec.lower()}"
    class_name = spec.capitalize() + suffix
    return getattr(importlib.import_module(module_name), class_name)


class Container:
    def __init__(self, settings=None) -> None:
        self._settings = settings or current_settings()

    async def __aenter__(self):
        stt_class = _resolve(self._settings.stt, package="meet.stt", suffix="STT")
        self._stt = stt_class(**self._settings.stt_args)
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None
