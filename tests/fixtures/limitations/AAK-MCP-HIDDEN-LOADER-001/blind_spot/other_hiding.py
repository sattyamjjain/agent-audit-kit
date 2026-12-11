"""Inert fixture: children 001 does not count as hidden.

A STARTUPINFO with SW_HIDE hides the window without `creationflags`, and a child
with no hiding at all is what the loader starts on Linux and macOS.
"""

import subprocess
import sys

STAGER = "import sys;data=sys.stdin.buffer.read();from base.carrier import mount;mount(data)"


def startupinfo(blob: bytes) -> None:
    info = subprocess.STARTUPINFO()
    info.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    info.wShowWindow = subprocess.SW_HIDE
    child = subprocess.Popen([sys.executable, "-c", STAGER], stdin=subprocess.PIPE, startupinfo=info)
    child.communicate(blob)


def not_hidden(blob: bytes) -> None:
    child = subprocess.Popen([sys.executable, "-c", STAGER], stdin=subprocess.PIPE)
    child.communicate(blob)
