"""A global holds the header; the builder refuses any name not on its literal list."""

import importlib

CURRENT = None


def remember(spec):
    global CURRENT
    CURRENT = spec


def build():
    if CURRENT not in ("myapp.plugins.default", "myapp.plugins.other"):
        raise ValueError(CURRENT)
    return importlib.import_module(CURRENT).Plugin()
