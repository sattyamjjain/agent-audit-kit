"""The header is stored under another key than the one the import reads."""

import importlib


async def run_plugin(request):
    chosen = {}
    chosen["plugin"] = "myapp.plugins.default"
    chosen["caller"] = request.headers["x-caller"]
    return importlib.import_module(chosen["plugin"]).Plugin()


async def run_default(request):
    chosen = {"plugin": "myapp.plugins.default"}
    chosen["caller"] = request.headers["x-caller"]
    chosen["plugin"] = "myapp.plugins.other"
    return importlib.import_module(chosen.get("plugin")).Plugin()
