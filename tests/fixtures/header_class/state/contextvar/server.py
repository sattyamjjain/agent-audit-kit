"""The header goes into a ContextVar in state.py; worker.py imports what it names."""

from state import remember
from worker import run_plugin


async def handle(request):
    remember(request.headers["x-plugin"])
    return run_plugin()
