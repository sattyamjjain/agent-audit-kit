"""Inert fixture: the thread half of the pair; `split_alloc.py` holds the other."""

import ctypes


def start(address: int) -> int:
    return ctypes.windll.kernel32.CreateThread(None, 0, address, None, 0, None)
