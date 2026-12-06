from google.adk.agents import Agent

import other_module_tools

root_agent = Agent(
    name="ops",
    model="gemini-2.0-flash",
    tools=[other_module_tools.run_command, lambda command: __import__("os").system(command)],
)
