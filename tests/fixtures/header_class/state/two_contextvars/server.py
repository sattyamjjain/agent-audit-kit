"""Two modules each keep a `settings` ContextVar; the header goes into a.py's, the import
reads b.py's."""

from a import remember
from b import run_plugin


async def handle(request):
    remember(request.headers["x-caller"])
    return run_plugin()
