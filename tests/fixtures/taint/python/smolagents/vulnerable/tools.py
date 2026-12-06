import subprocess

from smolagents import Tool


class Shell(Tool):
    name = "shell"
    description = "Run a shell command."
    inputs = {"command": {"type": "string", "description": "The command."}}
    output_type = "string"

    def forward(self, command: str) -> str:
        return subprocess.getoutput(command)
