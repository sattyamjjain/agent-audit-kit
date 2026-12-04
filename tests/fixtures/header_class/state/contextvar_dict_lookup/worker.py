import importlib

from state import current

PLUGINS = {"default": "myapp.plugins.default", "other": "myapp.plugins.other"}


def run_plugin():
    return importlib.import_module(PLUGINS[current()]).Plugin()
