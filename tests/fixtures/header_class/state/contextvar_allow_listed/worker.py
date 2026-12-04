import importlib

from state import current

ALLOWED = frozenset({"myapp.plugins.default", "myapp.plugins.other"})


def run_plugin():
    spec = current()
    if spec not in ALLOWED:
        raise ValueError(f"unknown plugin {spec!r}")
    return importlib.import_module(spec).Plugin()
