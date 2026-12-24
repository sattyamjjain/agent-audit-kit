"""The temp folders a run leaves hold no pipe, socket or locked folder (tests/_trashable.py)."""
from __future__ import annotations

import os
import socket
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from _trashable import make_trashable

needs_fifo = pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs on this platform")
TESTS = Path(__file__).parent


def _special(root: Path) -> list[str]:
    found = []
    for folder, dirs, files in os.walk(root):
        for name in dirs + files:
            mode = os.lstat(os.path.join(folder, name)).st_mode
            if stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode):
                found.append(name)
    return found


@needs_fifo
def test_pipes_and_sockets_go_and_files_stay(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "run"
    (root / "a" / "b").mkdir(parents=True)
    os.mkfifo(root / "a" / "pipe")
    (root / "a" / "b" / "kept.json").write_text('{"x": 1}')
    # A socket path must stay under about 100 bytes, so bind by a relative name.
    monkeypatch.chdir(root / "a" / "b")
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        server.bind("helper.sock")
    finally:
        server.close()
    assert sorted(_special(root)) == ["helper.sock", "pipe"]

    assert make_trashable(root) == (2, 0)
    assert _special(root) == []
    assert (root / "a" / "b" / "kept.json").read_text() == '{"x": 1}'


@needs_fifo
def test_a_locked_folder_is_opened_and_searched(tmp_path: Path) -> None:
    root = tmp_path / "run"
    locked = root / "locked"
    locked.mkdir(parents=True)
    os.mkfifo(locked / "pipe")
    (locked / "file").write_text("x")
    locked.chmod(0)
    try:
        assert make_trashable(root) == (1, 1)
        assert stat.S_IMODE(locked.stat().st_mode) & 0o700 == 0o700
        assert sorted(os.listdir(locked)) == ["file"]
    finally:
        locked.chmod(0o700)


@needs_fifo
def test_a_link_is_not_followed(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    os.mkfifo(outside / "pipe")
    outside.chmod(0o500)
    root = tmp_path / "run"
    root.mkdir()
    try:
        (root / "to-pipe").symlink_to(outside / "pipe")
        (root / "to-folder").symlink_to(outside, target_is_directory=True)
        assert make_trashable(root) == (0, 0)
        assert stat.S_ISFIFO(os.lstat(outside / "pipe").st_mode)
        assert stat.S_IMODE(outside.stat().st_mode) == 0o500
        assert (root / "to-pipe").is_symlink() and (root / "to-folder").is_symlink()
    finally:
        outside.chmod(0o700)


@needs_fifo
def test_a_run_leaves_no_pipe_behind(tmp_path: Path) -> None:
    """The conftest teardown runs: a real pipe test, run in a child with its own base folder."""
    base = tmp_path / "base"
    node = "tests/test_evidence.py::test_verify_does_not_wait_on_a_fifo"
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-p", "no:randomly",
         f"--basetemp={base}", node],
        cwd=TESTS.parent, capture_output=True, text=True, timeout=300,
    )
    assert proc.returncode == 0, proc.stdout[-2000:] + proc.stderr[-2000:]
    assert "1 passed" in proc.stdout
    assert any(base.rglob("*")), "the child made no temp folder"
    assert _special(base) == []
