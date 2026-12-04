import importlib
from contextvars import ContextVar

settings: ContextVar[str] = ContextVar("plugin", default="myapp.plugins.default")


def run_plugin():
    return importlib.import_module(settings.get()).Plugin()
