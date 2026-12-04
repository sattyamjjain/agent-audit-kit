"""The same server, with loader.py's names taken by a star import, which is not followed."""

from loader import *  # noqa: F403


async def run_plugin(request):
    return load(request.headers["x-plugin"])()  # noqa: F405
