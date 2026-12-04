"""An item stored under a literal key and read back under it: the header picks the plugin."""

import importlib


async def run_plugin(request):
    chosen = {}
    chosen["plugin"] = request.headers["x-plugin"]
    return importlib.import_module(chosen["plugin"]).Plugin()
