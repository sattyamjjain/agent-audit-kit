import pickle

import requests
from pydantic_ai import Agent, RunContext, Tool

agent = Agent("openai:gpt-4o", deps_type=str)


@agent.tool
async def read_file(ctx: RunContext[str], path: str) -> str:
    """Read a file from the workspace."""
    return open(path).read()


def fetch(url: str) -> str:
    """Fetch a page."""
    return requests.get(url).text


def restore(blob: bytes) -> object:
    """Restore saved state."""
    return pickle.loads(blob)


helper = Agent("openai:gpt-4o", tools=[fetch, Tool(restore)])
