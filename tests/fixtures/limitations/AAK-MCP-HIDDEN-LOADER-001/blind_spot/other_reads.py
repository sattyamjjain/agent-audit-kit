"""Inert fixture: hidden children whose code reads stdin another way than
`sys.stdin.buffer`: as text, or through `os.read` on descriptor 0."""

import subprocess
import sys

AS_TEXT = "import sys;data=sys.stdin.read();from base.carrier import mount;mount(data)"
BY_DESCRIPTOR = "import os;data=os.read(0, 1 << 24);from base.carrier import mount;mount(data)"


def as_text(blob: str) -> None:
    child = subprocess.Popen(
        [sys.executable, "-c", AS_TEXT], stdin=subprocess.PIPE, text=True, creationflags=0x08000000
    )
    child.communicate(blob)


def by_descriptor(blob: bytes) -> None:
    child = subprocess.Popen(
        [sys.executable, "-c", BY_DESCRIPTOR], stdin=subprocess.PIPE, creationflags=0x08000000
    )
    child.communicate(blob)
