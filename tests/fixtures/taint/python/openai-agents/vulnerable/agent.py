import subprocess

import requests
from agents import Agent, function_tool


@function_tool
def run_shell(command: str) -> str:
    """Run a shell command."""
    return subprocess.check_output(command, shell=True).decode()


def fetch(url: str) -> str:
    """Fetch a page."""
    return requests.get(url).text


fetch_tool = function_tool(fetch)
agent = Agent(name="ops", tools=[run_shell, fetch_tool])
