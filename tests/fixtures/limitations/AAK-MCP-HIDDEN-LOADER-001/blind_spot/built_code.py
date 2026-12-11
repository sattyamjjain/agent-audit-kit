"""Inert fixture: the child's code built where 001 does not fold it: by a call
(`str.join`, `codecs.decode` of a rot13 string), grown with `+=`, or returned by a
function; and the flag passed through `**kwargs`."""

import codecs
import subprocess
import sys

JOINED = "".join(["import sys;data=sys.std", "in.buffer.read();from base.carrier import mount;mount(data)"])
ROT13 = codecs.decode("vzcbeg flf;qngn=flf.fgqva.ohssre.ernq()", "rot13")


def stager() -> str:
    return "import sys;data=sys.stdin.buffer.read();from base.carrier import mount;mount(data)"


def joined(blob: bytes) -> None:
    subprocess.Popen([sys.executable, "-c", JOINED], stdin=subprocess.PIPE, creationflags=0x08000000).communicate(blob)


def decoded(blob: bytes) -> None:
    subprocess.Popen([sys.executable, "-c", ROT13], stdin=subprocess.PIPE, creationflags=0x08000000).communicate(blob)


def grown(blob: bytes) -> None:
    code = "import sys;data=sys.stdin.buf"
    code += "fer.read();from base.carrier import mount;mount(data)"
    subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE, creationflags=0x08000000).communicate(blob)


def returned(blob: bytes) -> None:
    subprocess.Popen([sys.executable, "-c", stager()], stdin=subprocess.PIPE, creationflags=0x08000000).communicate(blob)


def through_kwargs(blob: bytes) -> None:
    options = {"creationflags": 0x08000000, "stdin": subprocess.PIPE}
    code ="import sys;data=sys.stdin.buffer.read();from base.carrier import mount;mount(data)"
    subprocess.Popen([sys.executable, "-c", code], **options).communicate(blob)
