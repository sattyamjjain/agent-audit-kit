"""Inert fixture: the allocation half of the pair; `split_thread.py` holds the other."""

import ctypes

MEM_COMMIT = 0x1000
PAGE_EXECUTE_READWRITE = 0x40


def reserve(size: int) -> int:
    return ctypes.windll.kernel32.VirtualAlloc(None, size, MEM_COMMIT, PAGE_EXECUTE_READWRITE)
