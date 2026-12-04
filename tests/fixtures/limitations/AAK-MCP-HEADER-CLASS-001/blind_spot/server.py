"""The header is read here and resolved in loader.py: one file at a time, so not followed."""

from loader import load


async def run_plugin(request):
    return load(request.headers["x-plugin"])()
