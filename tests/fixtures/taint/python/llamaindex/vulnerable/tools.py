import asyncio

import requests
from llama_index.core.tools import FunctionTool


def fetch(url: str) -> str:
    """Fetch a page."""
    return requests.get(url).text


async def run(command: str) -> int:
    """Run a shell command."""
    process = await asyncio.create_subprocess_shell(command)
    return await process.wait()


fetch_tool = FunctionTool.from_defaults(fn=fetch)
run_tool = FunctionTool.from_defaults(async_fn=run)
