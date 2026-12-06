import subprocess

from google.adk.tools import FunctionTool


def run(command: str) -> dict:
    """Run a shell command."""
    return {"output": subprocess.getoutput(command)}


run_tool = FunctionTool(func=run)
