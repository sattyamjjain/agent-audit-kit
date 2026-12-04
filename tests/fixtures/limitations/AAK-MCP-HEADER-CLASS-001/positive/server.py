import importlib


async def run_plugin(request):
    module_name, class_name = request.headers["x-plugin"].rsplit(":", 1)
    return getattr(importlib.import_module(module_name), class_name)()
