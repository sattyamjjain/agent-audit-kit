"""Inert fixture: memory allocated by `NtAllocateVirtualMemory`, not `VirtualAlloc`,
before `CreateThread`."""

import ctypes

MEM_COMMIT = 0x1000
PAGE_EXECUTE_READWRITE = 0x40


def native(size: int) -> int:
    address = ctypes.c_void_p()
    region = ctypes.c_size_t(size)
    ntdll = ctypes.windll.ntdll
    ntdll.NtAllocateVirtualMemory(-1, ctypes.byref(address), 0, ctypes.byref(region), MEM_COMMIT, PAGE_EXECUTE_READWRITE)
    return ctypes.windll.kernel32.CreateThread(None, 0, address, None, 0, None)
