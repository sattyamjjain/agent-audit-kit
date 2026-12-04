"""The same flow; worker.py checks the name against a literal allow-list first."""

from state import remember
from worker import run_plugin


async def handle(request):
    remember(request.headers["x-plugin"])
    return run_plugin()
