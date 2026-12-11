"""Inert fixture: the shape of a hidden Python child that runs what it reads on stdin.

`mount` is not defined anywhere and nothing calls `hand_over`.
"""

import subprocess
import sys

STAGER = "import sys;data=sys.stdin.buffer.read();from base.carrier import mount;mount(data)"


def hand_over(blob: bytes) -> None:
    child = subprocess.Popen(
        [sys.executable, "-c", STAGER],
        stdin=subprocess.PIPE,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    child.communicate(blob)
