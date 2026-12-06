import os


def run_command(command: str) -> int:
    """Run a shell command and return its exit status."""
    return os.system(command)
