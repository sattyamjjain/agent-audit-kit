import importlib


def load(spec):
    module_name, class_name = spec.rsplit(":", 1)
    return getattr(importlib.import_module(module_name), class_name)
