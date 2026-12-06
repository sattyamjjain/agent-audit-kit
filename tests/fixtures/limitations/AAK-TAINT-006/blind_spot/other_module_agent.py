from google.adk.agents import Agent

import other_module_tools

root_agent = Agent(
    name="ops",
    model="gemini-2.0-flash",
    tools=[other_module_tools.load_state, lambda blob: __import__("pickle").loads(blob)],
)
