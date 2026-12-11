"""Inert fixture: the pair with a protection 002 cannot read (returned by a
function) and no `VirtualProtect`."""

import ctypes


def protection() -> int:
    return 0x40


def mount(size: int) -> int:
    kernel32 = ctypes.windll.kernel32
    address = kernel32.VirtualAlloc(None, size, 0x1000, protection())
    return kernel32.CreateThread(None, 0, address, None, 0, None)
