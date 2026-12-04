"""The same flow; worker.py maps the name through a literal dict of its own modules."""

from state import remember
from worker import run_plugin


async def handle(request):
    remember(request.headers["x-plugin"])
    return run_plugin()
