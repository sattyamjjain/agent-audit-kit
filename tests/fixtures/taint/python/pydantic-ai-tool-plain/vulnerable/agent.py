import os

from pydantic_ai import Agent

agent = Agent("openai:gpt-4o")


@agent.tool_plain
def run_command(command: str) -> int:
    """Run a shell command; a plain tool takes no context."""
    return os.system(command)
