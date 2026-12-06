from llama_index.core.tools import FunctionTool
from llama_index.core.workflow import Context


async def set_name(ctx: Context, name: str) -> str:
    """Remember the user's name in the workflow state."""
    async with ctx.store.edit_state() as state:
        state["name"] = name
    return f"Name set to {name}"


name_tool = FunctionTool.from_defaults(async_fn=set_name)
