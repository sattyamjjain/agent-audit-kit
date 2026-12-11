"""Inert fixture: hidden stdin-fed children started in ways 001 does not read:
one command string, `asyncio.create_subprocess_exec` and `os.spawnv`."""

import asyncio
import os
import subprocess
import sys

STAGER = "import sys;data=sys.stdin.buffer.read();from base.carrier import mount;mount(data)"


def one_string(blob: bytes) -> None:
    command = f'"{sys.executable}" -c "{STAGER}"'
    child = subprocess.Popen(command, stdin=subprocess.PIPE, creationflags=subprocess.CREATE_NO_WINDOW)
    child.communicate(blob)


async def through_asyncio(blob: bytes) -> None:
    child = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        STAGER,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    await child.communicate(blob)


def through_spawn() -> None:
    os.spawnv(os.P_NOWAIT, sys.executable, [sys.executable, "-c", STAGER])
