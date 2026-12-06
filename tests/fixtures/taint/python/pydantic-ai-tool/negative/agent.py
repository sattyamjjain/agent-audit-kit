import os

from pydantic_ai import Agent, RunContext

from other_framework import Agent as OtherAgent

agent = Agent("openai:gpt-4o", deps_type=str)
bot = OtherAgent()


@agent.tool
async def workspace(ctx: RunContext[str]) -> str:
    """List the workspace the run was given."""
    return "\n".join(os.listdir(ctx.deps))


@bot.tool
def run_command(command: str) -> int:
    """`bot` is no Pydantic AI agent."""
    return os.system(command)
