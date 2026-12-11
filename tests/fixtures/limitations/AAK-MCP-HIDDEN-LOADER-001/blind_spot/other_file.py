"""Inert fixture: the child's code bound in another file of the package."""

import subprocess
import sys

from stager_code import STAGER


def hand_over(blob: bytes) -> None:
    child = subprocess.Popen(
        [sys.executable, "-c", STAGER],
        stdin=subprocess.PIPE,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    child.communicate(blob)
