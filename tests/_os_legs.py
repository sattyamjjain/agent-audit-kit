"""What `conftest.py` needs to run the suite on the Windows and macOS CI legs.

`refuse_symlinks`: on Windows a test skips where it would create a symlink.

`home_env` / `set_home`: a home directory on every OS. Windows reads the home from
USERPROFILE (`Path.home()`, `os.path.expanduser`), never HOME, so a test that set
HOME alone read the isolated home `conftest.py` gives every test instead of its own,
and a child process given HOME alone had none ("Could not determine home directory").

The `timing` marker: a test that bounds the CPU or wall time a reader takes is
marked, and the Windows and macOS legs run `pytest -m "not timing"`. Linear time
is a property of the code, which ci.yml's Linux timing jobs prove; a slower runner image
must not turn the same code red. A test is marked when it reads a CPU or
high-resolution clock, directly, in a nested function or lambda, through a
helper defined in its own module, or in child-process code held in a string
there. A test bounding time some other way carries `@pytest.mark.timing` itself.
"""

from __future__ import annotations

import errno
import os
import sys
import types
from pathlib import Path
from typing import Any

import pytest

#: Why a test that creates a symlink skips on the Windows leg.
SYMLINK_SKIP_REASON = "creates a symlink, which the Windows leg does not test"

#: Where `Path.home()` and `os.path.expanduser` find the home: HOME on Linux and
#: macOS, USERPROFILE on Windows.
HOME_VARIABLES = ("HOME", "USERPROFILE")


def home_env(home: str | os.PathLike[str]) -> dict[str, str]:
    """The environment entries that make ``home`` a child process's home on every OS."""
    return dict.fromkeys(HOME_VARIABLES, os.fspath(home))


def set_home(monkeypatch: pytest.MonkeyPatch, home: str | os.PathLike[str]) -> None:
    """Make ``home`` this process's home on every OS for the test."""
    for name, value in home_env(home).items():
        monkeypatch.setenv(name, value)


def refuse_symlinks(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make a test skip at the point it creates a symlink (`os.symlink`, `Path.symlink_to`).

    For the Windows leg: creating one there needs a privilege or Developer Mode,
    Git for Windows checks a committed link out as a plain file unless
    `core.symlinks` is set, and the write guards' link refusal rests on
    O_NOFOLLOW, which Windows lacks. pytest itself links `<prefix>current` to
    each numbered temp directory it makes, `tmp_path` included, and ignores any
    error doing it; its call gets an OSError, as a runner without the privilege
    gives, so `tmp_path` keeps working.
    """

    def refuse(*_args: object, **_kwargs: object) -> None:
        if str(sys._getframe(1).f_globals.get("__name__", "")).startswith("_pytest."):
            raise OSError(errno.EPERM, "the Windows leg creates no symlinks")
        pytest.skip(SYMLINK_SKIP_REASON)

    monkeypatch.setattr(os, "symlink", refuse)
    monkeypatch.setattr(Path, "symlink_to", refuse)

#: Names whose appearance in a test's code means it measures elapsed time. A plain
#: `time.monotonic()` is left out: the proxy tests use it for deadlines while
#: polling, which a slow runner only makes wait longer.
CLOCK_NAMES = frozenset({
    "process_time", "process_time_ns", "perf_counter", "perf_counter_ns",
    "thread_time", "thread_time_ns", "getrusage", "ru_utime", "ru_stime",
})


def _names_a_clock(text: str) -> bool:
    return any(name in text for name in CLOCK_NAMES)


def reads_a_clock(function: Any) -> bool:
    """Whether ``function`` reads one of `CLOCK_NAMES`, itself or through code it reaches.

    Followed: its nested code objects, the functions of its own module it names
    (transitively), and the strings it names or holds, which is where code run in
    a child process lives.
    """
    code = getattr(function, "__code__", None)
    if not isinstance(code, types.CodeType):
        return False
    module_globals = getattr(function, "__globals__", {})
    seen: set[int] = set()
    stack = [code]
    while stack:
        code = stack.pop()
        if id(code) in seen:
            continue
        seen.add(id(code))
        if CLOCK_NAMES.intersection(code.co_names):
            return True
        for const in code.co_consts:
            if isinstance(const, types.CodeType):
                stack.append(const)
            elif isinstance(const, str) and _names_a_clock(const):
                return True
        for name in code.co_names:
            value = module_globals.get(name)
            if isinstance(value, types.FunctionType) and value.__globals__ is module_globals:
                stack.append(value.__code__)
            elif isinstance(value, str) and _names_a_clock(value):
                return True
    return False
