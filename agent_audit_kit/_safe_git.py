"""The git command line AAK runs on a tree it did not choose.

A repository can tell git to run a program, and the read-only commands AAK runs on a
scanned tree (`git status`, `git diff`, `git ls-files`) are the ones that run it:
`core.fsmonitor` names a command `git status` and `git diff` start; a filter driver's
`clean`, `smudge` or `process` command runs for each file an attributes line gives
`filter=<driver>` whose index entry looks stale; a diff driver's `command` and
`textconv`, and `diff.external`, run on `git diff`; and `git diff` rewrites the index
even under `GIT_OPTIONAL_LOCKS=0`, which runs the repository's `post-index-change` hook.
AAK-GIT-CONFIG-EXEC-001 reports the first four; this module keeps AAK's own git calls
from running any of them.

`safe_git_argv` builds `git -c core.fsmonitor=false -c core.hooksPath=<the null
device>` (no hook is found there), then, for every filter driver
git's configuration names (read with `git config --get-regexp`, which runs nothing),
`-c filter.<driver>.clean= -c filter.<driver>.smudge= -c filter.<driver>.process=
-c filter.<driver>.required=false`: git skips a filter whose command is empty, and a
required one it skipped is not an error once `required` is false. `git diff`, `log`
and `show` get `--no-ext-diff --no-textconv`, and `diff` and `status`
`--ignore-submodules=dirty`, so git does not start `git status` inside each submodule
under that submodule's own configuration. A driver whose name holds `=`, which `-c`
cannot spell, is set through `--config-env` from `SAFE_GIT_EMPTY` and `SAFE_GIT_FALSE`;
git before 2.31 rejects that option, so the command fails rather than runs the filter.

`writes=True` keeps the filters and hooks for a command that writes the repository:
`aak suggest --auto-pr` checks out, adds, commits and pushes in the user's own
repository, where an emptied clean filter would commit what it exists to keep out
(git-crypt's plaintext, a large file LFS stores as a pointer) and the user's own hooks
are theirs to run. Those calls still turn `core.fsmonitor` off.

Every argv starts with `git_program()`, git's absolute path from PATH's absolute
entries (`_programs.find_program`), never the bare name.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from agent_audit_kit._programs import find_program

#: The environment variables `--config-env` reads its values from.
SAFE_GIT_EMPTY = "AAK_SAFE_GIT_EMPTY"
SAFE_GIT_FALSE = "AAK_SAFE_GIT_FALSE"
_FROM_ENV = {"": SAFE_GIT_EMPTY, "false": SAFE_GIT_FALSE}
_TIMEOUT_SECONDS = 30
_FILTER_KEYS = ("clean", "smudge", "process")
_NO_DRIVERS = frozenset({"diff", "log", "show"})
_NO_SUBMODULES = frozenset({"diff", "status"})
_FILTER_KEY_RE = r"^filter\..+\.(clean|smudge|process|required)$"


def git_program() -> str:
    """git's absolute path (`_programs.find_program`).

    Raises:
        FileNotFoundError: no absolute PATH entry holds git, which every caller reads
            as git missing.
    """
    program = find_program("git")
    if program is None:
        raise FileNotFoundError("git not found on PATH")
    return program


def safe_git_env() -> dict[str, str]:
    """The environment for a git call built by `safe_git_argv`: `--config-env`'s values,
    and `GIT_OPTIONAL_LOCKS=0`, so a status refresh does not rewrite the index."""
    return dict(os.environ, GIT_OPTIONAL_LOCKS="0", **{name: value for value, name in _FROM_ENV.items()})


def filter_drivers(cwd: Path) -> list[str]:
    """Every filter driver git's configuration defines for the repository at `cwd`: the
    system, global, repository and worktree files and what they include. Empty when git
    is missing, fails, or `cwd` is in no repository."""
    try:
        proc = subprocess.run(
            [git_program(), "-c", "core.fsmonitor=false", "config", "--null", "--get-regexp", _FILTER_KEY_RE],
            cwd=str(cwd), env=safe_git_env(), capture_output=True, text=True, timeout=_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    drivers: set[str] = set()
    for item in proc.stdout.split("\0"):
        key = item.partition("\n")[0]
        # `filter.<driver>.<variable>`; the driver may itself hold dots.
        driver = key[len("filter."):].rpartition(".")[0]
        if key.startswith("filter.") and driver:
            drivers.add(driver)
    return sorted(drivers)


def _set(key: str, value: str) -> list[str]:
    """`-c key=value`; for a key holding `=`, which `-c` splits at its first `=`,
    `--config-env`, which splits at its last."""
    if "=" not in key:
        return ["-c", f"{key}={value}"]
    return [f"--config-env={key}={_FROM_ENV[value]}"]


def safe_git_argv(cwd: Path, *args: str, writes: bool = False) -> list[str]:
    """`git <args>` for the repository at `cwd`, with every program its configuration
    names for the command turned off (module docstring).

    Args:
        cwd: The directory git runs in.
        *args: The git subcommand and its arguments.
        writes: The command writes the user's own repository (checkout, add, commit,
            push), which must run its filters and hooks; only `core.fsmonitor` is off.

    Returns:
        The argv to run with `safe_git_env()`.

    Raises:
        FileNotFoundError: git is not on PATH (`git_program`).
    """
    argv = [git_program(), "-c", "core.fsmonitor=false"]
    if not writes:
        argv += ["-c", f"core.hooksPath={os.devnull}"]
        for driver in filter_drivers(cwd):
            for key in _FILTER_KEYS:
                argv += _set(f"filter.{driver}.{key}", "")
            argv += _set(f"filter.{driver}.required", "false")
    if not args:
        return argv
    command, rest = args[0], list(args[1:])
    argv.append(command)
    if command in _NO_DRIVERS:
        argv += ["--no-ext-diff", "--no-textconv"]
    if command in _NO_SUBMODULES:
        argv.append("--ignore-submodules=dirty")
    return argv + rest


def git_subcommand(argv: list[str]) -> list[str]:
    """The subcommand and its arguments in an argv `safe_git_argv` built: what follows
    git's path and the `-c` and `--config-env` options it puts first."""
    index = 1
    while index < len(argv) and (argv[index] == "-c" or argv[index].startswith("--config-env=")):
        index += 2 if argv[index] == "-c" else 1
    return argv[index:]
