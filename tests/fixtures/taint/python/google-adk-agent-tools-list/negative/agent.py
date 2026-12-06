from google.adk.agents import Agent

import helpers


def read_note(path: str) -> str:
    """No agent lists this one."""
    return open(path).read()


root_agent = Agent(
    name="notes",
    model="gemini-2.0-flash",
    tools=[helpers.read_note, lambda path: open(path).read()],
)
