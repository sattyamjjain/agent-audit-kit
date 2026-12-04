import importlib

from state import current


def run_plugin():
    return importlib.import_module(current()).Plugin()
