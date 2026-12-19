"""The program file AAK starts when it starts one by name (git, gh, a `--live` server's command).

`find_program` looks the name up in PATH's absolute directories only, in order, and
returns the first match as an absolute path, which is what AAK then starts. An empty
entry, `.` or any other relative entry is skipped, so where AAK is run from never
decides which program file runs. On Windows a name with no extension is looked up
with the extensions given (`.exe` alone unless the caller passes more), and a name that
already ends in one of them is looked up as written.
"""

from __future__ import annotations

import os

#: What a Windows lookup appends to a bare name unless the caller names more.
EXE_ONLY = (".exe",)


def path_extensions() -> tuple[str, ...]:
    """PATHEXT's extensions, lower-cased, for a lookup that runs what a shell would
    (a `.cmd` launcher such as `npx.cmd`); `.exe` alone when PATHEXT is unset."""
    raw = os.environ.get("PATHEXT", "")
    found = tuple(ext.lower() for ext in raw.split(os.pathsep) if ext.startswith("."))
    return found or EXE_ONLY


def _candidates(name: str, windows: bool, extensions: tuple[str, ...]) -> list[str]:
    """The file names `name` may have on disk."""
    if not windows:
        return [name]
    if name.lower().endswith(tuple(ext.lower() for ext in extensions)):
        return [name]
    return [name + ext for ext in extensions]


def _runnable(candidate: str, windows: bool) -> bool:
    if not os.path.isfile(candidate):
        return False
    return windows or os.access(candidate, os.X_OK)


def find_program(
    name: str,
    *,
    path: str | None = None,
    extensions: tuple[str, ...] = EXE_ONLY,
    windows: bool | None = None,
) -> str | None:
    """The absolute path of the program `name`, or None when no absolute PATH entry has it.

    Args:
        name: A bare program name (`git`), or an absolute path, which is returned as it
            is when the file is there and runnable.
        path: The PATH to search; the process's own when None.
        extensions: On Windows, the extensions a bare name may carry.
        windows: Whether to look up the Windows way; the running platform's when None.

    Returns:
        The first match in PATH's absolute directories, or None.
    """
    on_windows = os.name == "nt" if windows is None else windows
    if os.path.isabs(name):
        return name if _runnable(name, on_windows) else None
    if os.sep in name or (os.altsep is not None and os.altsep in name):
        return None
    search = os.environ.get("PATH", os.defpath) if path is None else path
    names = _candidates(name, on_windows, extensions)
    for entry in search.split(os.pathsep):
        entry = entry.strip()
        if on_windows:
            entry = entry.strip('"')
        if not entry or not os.path.isabs(entry):
            continue
        for candidate in names:
            full = os.path.join(entry, candidate)
            if _runnable(full, on_windows):
                return full
    return None
