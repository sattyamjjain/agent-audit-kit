"""Leave a test run's temp folders in a state Finder can move to the Trash.

Tests in 12 files put a named pipe where a reader expects a file (`os.mkfifo`),
to prove the bounded readers refuse it, and pytest keeps each run's folders
until newer runs replace them. One run of those files left 77 pipes on
24 Dec 2026. Finder stops on such an entry ("item is in use") when the folder is
moved to the Trash, once per entry, and the same goes for a socket and for a
folder whose owner has no access. `tests/conftest.py` runs `make_trashable` on
each worker's base folder when its session ends.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path


def make_trashable(root: Path) -> tuple[int, int]:
    """Unlink every pipe and socket below `root`, and give the owner rwx on every folder.

    Follows no link, so nothing outside `root` changes. A regular file keeps its
    content and its mode. An entry that cannot be read or changed is left as it is:
    this runs after the tests and must never fail a run.

    Args:
        root: The folder to clean, normally a pytest base temp folder.

    Returns:
        (special files removed, folders unlocked)
    """
    removed = unlocked = 0
    pending = [os.fspath(root)]
    while pending:
        folder = pending.pop()
        try:
            entries = list(os.scandir(folder))
        except OSError:
            continue
        for entry in entries:
            try:
                mode = entry.stat(follow_symlinks=False).st_mode
            except OSError:
                continue
            if stat.S_ISDIR(mode):
                if mode & 0o700 != 0o700:
                    try:
                        os.chmod(entry.path, stat.S_IMODE(mode) | 0o700)
                    except OSError:
                        continue
                    unlocked += 1
                pending.append(entry.path)
            elif stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode):
                try:
                    os.unlink(entry.path)
                except OSError:
                    continue
                removed += 1
    return removed, unlocked
