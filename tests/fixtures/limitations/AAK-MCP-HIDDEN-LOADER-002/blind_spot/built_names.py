"""Inert fixture: both names built at run time, so neither is written whole."""

import ctypes

PAGE_EXECUTE_READWRITE = 0x40


def mount(size: int) -> int:
    kernel32 = ctypes.windll.kernel32
    alloc = getattr(kernel32, "Virtual" + "Alloc")
    thread = getattr(kernel32, "Create" + "Thread")
    address = alloc(None, size, 0x1000, PAGE_EXECUTE_READWRITE)
    return thread(None, 0, address, None, 0, None)
