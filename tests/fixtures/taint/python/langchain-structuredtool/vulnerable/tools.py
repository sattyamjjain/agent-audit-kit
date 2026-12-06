import subprocess

import requests
from langchain_core.tools import BaseTool, StructuredTool, Tool


def run(command: str) -> str:
    """Run a shell command."""
    return subprocess.getoutput(command)


def fetch(url: str) -> str:
    """Fetch a page."""
    return requests.get(url).text


class ReadNote(BaseTool):
    name: str = "read_note"
    description: str = "Read a note."

    def _run(self, path: str) -> str:
        return open(path).read()


shell = StructuredTool.from_function(func=run, name="shell", description="Run a command.")
web = Tool(name="web", func=fetch, description="Fetch a page.")
