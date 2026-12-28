"""The git command line AAK runs on a tree it did not choose.

A repository can tell git to run a program, and the read-only commands AAK runs on a
scanned tree (`git status`, `git diff`, `git ls-files`) are the ones that run it:
`core.fsmonitor` names a command `git status` and `git diff` start; a filter driver's
`clean`, `smudge` or `process` command runs for each file an attributes line gives
`filter=<driver>` whose index entry looks stale; a diff driver's `command` and
`textconv`, and `diff.external`, run on `git diff`; and `git diff` rewrites the index
even under `GIT_OPTIONAL_LOCKS=0`, which runs the repository's `post-index-change` hook.
git 2.54 and later also run a hook the configuration itself defines
(`hook.<name>.command`), which `core.hooksPath` does not turn off.
AAK-GIT-CONFIG-EXEC-001 reports the first four; this module keeps AAK's own git calls
from running any of them.

`safe_git_argv` builds `git -c core.fsmonitor=false -c core.hooksPath=<the null
device>` (no hook is found there), then, for every filter driver
git's configuration names (read with `git config --list`, which runs nothing),
`-c filter.<driver>.clean= -c filter.<driver>.smudge= -c filter.<driver>.process=
-c filter.<driver>.required=false`: git skips a filter whose command is empty, and a
required one it skipped is not an error once `required` is false. Each hook the
configuration defines gets `-c hook.<name>.enabled=false`. The names are read as bytes,
since a driver's name may be empty or not UTF-8, and a configuration that cannot be read
raises `GitConfigUnread`, so no git command runs without knowing them. `git diff`, `log`
and `show` get `--no-ext-diff --no-textconv`, and `diff` and `status`
`--ignore-submodules=dirty`, so git does not start `git status` inside each submodule
under that submodule's own configuration. A driver whose name holds `=`, which `-c`
cannot spell, is set through `--config-env` from `SAFE_GIT_EMPTY` and `SAFE_GIT_FALSE`;
git before 2.31 rejects that option, so the command fails rather than runs the filter.

A partial clone names a promisor remote, and git fetches an object it lacks from that
remote on any read, starting `core.sshCommand`, `remote.<name>.uploadpack` or a remote
helper the repository's configuration names. `safe_git_env` gives every read an
environment in which git fetches nothing: `GIT_NO_LAZY_FETCH=1`, and
`GIT_ALLOW_PROTOCOL` naming no transport for a git too old to read it. Its value is
random in each process: git runs `git remote-<name>` for a URL `<name>::...`, an alias the
repository can define, so a fixed value would be a name to define. A read that
needs a missing object then fails, and the caller reports git as unable to answer.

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
import secrets
import subprocess
from pathlib import Path

from agent_audit_kit._programs import find_program

#: The environment variables `--config-env` reads its values from.
SAFE_GIT_EMPTY = "AAK_SAFE_GIT_EMPTY"
SAFE_GIT_FALSE = "AAK_SAFE_GIT_FALSE"
_FROM_ENV = {"": SAFE_GIT_EMPTY, "false": SAFE_GIT_FALSE}
#: No read fetches. git 2.45 and later read the first; every git with partial clones
#: reads the second, a list of allowed transports: one name no repository can know.
_NO_TRANSPORT = {"GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": secrets.token_hex(16)}
_TIMEOUT_SECONDS = 30
_FILTER_KEYS = ("clean", "smudge", "process")
_NO_DRIVERS = frozenset({"diff", "log", "show"})
_NO_SUBMODULES = frozenset({"diff", "status"})


class GitConfigUnread(subprocess.SubprocessError):
    """git's configuration could not be read, so what it runs cannot be turned off."""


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


def safe_git_env(*, writes: bool = False) -> dict[str, str]:
    """The environment for a git call built by `safe_git_argv`: `--config-env`'s values,
    `GIT_OPTIONAL_LOCKS=0`, so a status refresh does not rewrite the index, and, unless
    the command `writes` (a push needs its transport), `_NO_TRANSPORT`."""
    env = dict(os.environ, GIT_OPTIONAL_LOCKS="0", **{name: value for value, name in _FROM_ENV.items()})
    return env if writes else dict(env, **_NO_TRANSPORT)


def config_programs(cwd: Path) -> tuple[list[str], list[str]]:
    """The filter drivers and the hooks git's configuration names for the repository at
    `cwd`, each sorted: the system, global, repository and worktree files and what they
    include. A name may be empty, and bytes that are not text come back as
    `os.fsdecode` gives them, which `subprocess` turns into the same bytes.

    Raises:
        FileNotFoundError: git is not on PATH (`git_program`).
        GitConfigUnread: git could not read its configuration, or a name in it cannot
            be passed back to git (bytes that are not UTF-8, on Windows).
    """
    try:
        proc = subprocess.run(
            [git_program(), "-c", "core.fsmonitor=false", "config", "--null", "--name-only", "--list"],
            cwd=str(cwd), env=safe_git_env(), capture_output=True, timeout=_TIMEOUT_SECONDS,
        )
        keys = os.fsdecode(proc.stdout).split("\0")
    except (subprocess.SubprocessError, UnicodeDecodeError) as exc:
        raise GitConfigUnread(f"git's configuration could not be read: {exc}") from exc
    if proc.returncode != 0:
        raise GitConfigUnread(f"git's configuration could not be read: `git config` exited {proc.returncode}")
    named: dict[str, set[str]] = {"filter": set(), "hook": set()}
    for key in keys:
        # `filter.<driver>.<variable>`; the name may itself hold dots, or be empty.
        # `hook.<variable>` names no hook.
        section, dot, rest = key.partition(".")
        name, last_dot, _variable = rest.rpartition(".")
        if section in named and dot and last_dot:
            named[section].add(name)
    return sorted(named["filter"]), sorted(named["hook"])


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
        GitConfigUnread: a read, and git's configuration could not be read.
    """
    argv = [git_program(), "-c", "core.fsmonitor=false"]
    if not writes:
        argv += ["-c", f"core.hooksPath={os.devnull}"]
        drivers, hooks = config_programs(cwd)
        for driver in drivers:
            for key in _FILTER_KEYS:
                argv += _set(f"filter.{driver}.{key}", "")
            argv += _set(f"filter.{driver}.required", "false")
        for hook in hooks:
            argv += _set(f"hook.{hook}.enabled", "false")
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
