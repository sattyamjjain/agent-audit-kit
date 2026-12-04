"""The header is read here and resolved in loader.py, which this file imports by name."""

from loader import load


async def run_plugin(request):
    return load(request.headers["x-plugin"])()
