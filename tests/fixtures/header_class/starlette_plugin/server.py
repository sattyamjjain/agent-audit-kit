"""A plugin route that loads the class a request header names."""

import importlib

from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route


async def run_plugin(request):
    spec = request.headers["x-plugin"]
    module_name, class_name = spec.rsplit(":", 1)
    plugin_cls = getattr(importlib.import_module(module_name), class_name)
    plugin = plugin_cls()
    return JSONResponse({"result": plugin.run(await request.json())})


app = Starlette(routes=[Route("/plugin", run_plugin, methods=["POST"])])
