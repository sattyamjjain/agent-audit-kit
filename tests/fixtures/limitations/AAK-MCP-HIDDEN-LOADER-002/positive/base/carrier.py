"""Inert fixture: the two Windows calls of an in-memory loader, and nothing else.

No bytes are copied into the memory and nothing calls `mount`.
"""

import ctypes

MEM_COMMIT = 0x1000
PAGE_EXECUTE_READWRITE = 0x40


def mount(size: int) -> int:
    kernel32 = ctypes.windll.kernel32
    address = kernel32.VirtualAlloc(None, size, MEM_COMMIT, PAGE_EXECUTE_READWRITE)
    return kernel32.CreateThread(None, 0, address, None, 0, None)
