from registry import build, remember


async def handle(request):
    remember(request.headers["x-plugin"])
    return build()
