import subprocess

from pydantic_ai import Agent

agent = Agent("openai:gpt-4o")


@agent.tool_plain
def today() -> str:
    """Today's date."""
    return subprocess.check_output(["date"]).decode()
