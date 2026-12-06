import os
import subprocess

from smolagents import Tool

from workflow import Step


class Uptime(Tool):
    name = "uptime"
    description = "How long the host has been up."
    inputs = {}
    output_type = "string"

    def forward(self) -> str:
        return subprocess.check_output(["uptime"]).decode()


class Cleanup(Step):
    """A `forward` on a class that is no smolagents tool."""

    def forward(self, command: str) -> int:
        return os.system(command)
