"""Inert fixture: memory run or allocated by calls 002 does not ask for.

`VirtualAllocEx` with `CreateRemoteThread` (a debugger's calls), and a ctypes
function pointer on the address (how CPU-probing packages run the bytes they
write). `native_alloc.py` allocates with `NtAllocateVirtualMemory`.
"""

import ctypes

MEM_COMMIT = 0x1000
PAGE_EXECUTE_READWRITE = 0x40


def remote(process: int, size: int) -> int:
    kernel32 = ctypes.windll.kernel32
    address = kernel32.VirtualAllocEx(process, None, size, MEM_COMMIT, PAGE_EXECUTE_READWRITE)
    return kernel32.CreateRemoteThread(process, None, 0, address, None, 0, None)


def function_pointer(size: int) -> int:
    address = ctypes.windll.kernel32.VirtualAlloc(None, size, MEM_COMMIT, PAGE_EXECUTE_READWRITE)
    return ctypes.CFUNCTYPE(ctypes.c_int)(address)()
