from google.adk.tools import FunctionTool


def search(query, limit, path):
    """Search the notes."""
    return [query, limit, path]


search_tool = FunctionTool(func=search)
