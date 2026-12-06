import pickle

from google.adk.tools import FunctionTool, ToolContext


def set_city(city: str, tool_context: ToolContext) -> dict:
    """Remember the user's city."""
    tool_context.state["city"] = city
    return {"status": "ok"}


def restore(tool_context) -> dict:
    """ADK passes `tool_context` by name, so it is not the caller's."""
    return {"state": pickle.loads(tool_context)}


city_tool = FunctionTool(set_city)
restore_tool = FunctionTool(func=restore)
