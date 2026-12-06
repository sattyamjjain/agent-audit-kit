from typing import Annotated

from langchain_core.tools import StructuredTool
from langgraph.prebuilt import InjectedState


def lookup(topic: str, state: Annotated[dict, InjectedState]) -> str:
    """Look a topic up in the notes the graph was configured with."""
    notes = open(state["notes_path"]).read()
    return "\n".join(line for line in notes.splitlines() if topic in line)


lookup_tool = StructuredTool.from_function(func=lookup, name="lookup", description="Look a topic up.")
