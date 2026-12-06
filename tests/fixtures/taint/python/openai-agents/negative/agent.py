import subprocess
from dataclasses import dataclass

from agents import Agent, RunContextWrapper, function_tool


@dataclass
class Settings:
    root: str


@function_tool
def disk_usage(ctx: RunContextWrapper[Settings]) -> str:
    """How much space the workspace takes."""
    return subprocess.check_output(["du", "-sh", ctx.context.root]).decode()


def run_shell(command: str) -> str:
    """A helper no tool registers."""
    return subprocess.check_output(command, shell=True).decode()


agent = Agent(name="ops", tools=[disk_usage])
