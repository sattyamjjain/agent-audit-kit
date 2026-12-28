"""A command that reads a tree runs nothing from it and connects to nothing.

A scanner earns "it only reads" by test, not by intent. This module builds a hostile
repository at test time (a committed fixture cannot hold `.git/`): repository-local
git configuration that runs a program on `git status` and `git diff` (fsmonitor,
hooks, filter drivers, diff drivers, a submodule with its own fsmonitor), Python
start-up files and build scripts, npm scripts, shell environment hooks, version
shims, an MCP stdio server and an assistant hook. Every payload creates a marker
file and nothing else. It then runs each command line in `runs_nothing.COVERED`
over that tree, in process through Click, with Python's audit hook recording, and
fails on:

- any process start other than git with exactly the command line and environment
  `agent_audit_kit/_safe_git.py` builds, enumerated option by option in
  `scripts/runs_nothing.py` (`GIT_*`), so loosening `_safe_git` fails here;
- any socket event (a connect or a name lookup) or other network audit event;
- executing a code object compiled from a file under the scanned root, importing a
  module whose file is there, or a `sys.path` entry pointing there;
- any marker file.

`AAK_FETCH_SERVER_CARD_URL` and `AAK_ORG_POLICY` are unset: they are the variables
that make these commands connect (`network_surfaces.COMMAND_NETWORK`). Every other
argument is the command's offline default.

Where git is not installed the tree has a hand-written `.git/config` and the commands
still run under the hook; only the tests that need a real repository skip.

The page docs/trust/what-runs.md is written from the same tables
(`scripts/gen_runs_nothing_page.py`), and the last tests here hold every module that
can start a process to a `PROCESS_USES` row.
"""

from __future__ import annotations

import ast
import json
import os
import re
import shutil
import subprocess
import sys
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, NamedTuple

import pytest

from _cli import split_runner

REPO = Path(__file__).resolve().parent.parent
PACKAGE = REPO / "agent_audit_kit"
sys.path.insert(0, str(REPO / "scripts"))

import gen_cli_reference  # noqa: E402
import gen_runs_nothing_page  # noqa: E402
import network_surfaces as ns  # noqa: E402
import runs_nothing as rn  # noqa: E402

from agent_audit_kit.cli import cli  # noqa: E402

GIT = shutil.which("git")
needs_git = pytest.mark.skipif(
    GIT is None, reason="git is not installed, so the tree has no real repository for git to run payloads from"
)

#: The planted filter drivers: a plain one, a `process` one, one whose name holds `=`,
#: and one defined in an included file.
PLANTED_DRIVERS = ("aakclean", "aakproc", "aak=eq", "aakincl")

#: Exit codes each covered command may end with on the hostile tree: 1 is a finding at
#: the gate, or a scan that names a file it did not read; 2, an error, never is.
EXITS = {"verify": (0,)}


# ---------------------------------------------------------------------------
# The recorder: one audit hook per process, recording only inside `recording()`
# ---------------------------------------------------------------------------


#: Audit events that start a program.
STARTS = frozenset({
    "subprocess.Popen", "os.exec", "os.posix_spawn", "os.spawn", "os.system", "os.startfile",
    "os.fork", "os.forkpty", "_winapi.CreateProcess", "pty.spawn",
})
#: Audit events that reach the network, besides every `socket.*` one.
NETWORK = frozenset({
    "http.client.connect", "http.client.send", "urllib.Request", "ftplib.connect", "smtplib.connect",
    "poplib.connect", "imaplib.open", "nntplib.connect", "telnetlib.open", "webbrowser.open",
})


class Event(NamedTuple):
    name: str
    args: tuple[Any, ...]


_events: list[Event] | None = None
_ignored_threads: frozenset[int] = frozenset()
_installed = False


def _audit(name: str, args: tuple[Any, ...]) -> None:
    events = _events
    if events is None or threading.get_ident() in _ignored_threads:
        return
    try:
        _record(events, name, args)
    except Exception as exc:  # noqa: BLE001 -- an exception here would abort the call being audited
        events.append(Event("audit-hook-error", (name, repr(exc))))


def _record(events: list[Event], name: str, args: tuple[Any, ...]) -> None:
    if name == "exec":
        events.append(Event(name, (getattr(args[0], "co_filename", None),)))
    elif name == "import":
        events.append(Event(name, (args[0], args[1])))
    elif name == "subprocess.Popen":
        executable, argv, cwd, env = args
        argv = argv if isinstance(argv, (str, bytes)) else [os.fsdecode(a) for a in argv]
        executable = None if executable is None else os.fsdecode(executable)
        events.append(Event(name, (executable, argv, None if cwd is None else os.fsdecode(cwd),
                                   None if env is None else dict(env))))
    elif name in ("os.posix_spawn", "os.exec"):
        events.append(Event(name, (os.fsdecode(args[0]), [os.fsdecode(a) for a in args[1]])))
    elif name in STARTS or name in NETWORK or name.startswith("socket.") or name == "ctypes.dlopen":
        events.append(Event(name, tuple(repr(a)[:300] if name in NETWORK else a for a in args)))


@contextmanager
def recording() -> Iterator[list[Event]]:
    """Record the audit events this process raises inside the block.

    `sys.addaudithook` cannot be undone, so the hook is installed once and records
    only while a list is set. Events from this thread, from any thread started
    inside the block and from AAK's own long-lived workers (named `aak-*`, such as
    the parser thread) are recorded; another thread already running, such as a
    server an earlier test in this worker left behind, is not this command's doing.
    """
    global _events, _ignored_threads, _installed
    if not _installed:
        sys.addaudithook(_audit)
        _installed = True
    me = threading.current_thread()
    _ignored_threads = frozenset(
        thread.ident for thread in threading.enumerate()
        if thread is not me and thread.ident is not None and not thread.name.startswith("aak")
    )
    events: list[Event] = []
    _events = events
    try:
        yield events
    finally:
        _events = None


# ---------------------------------------------------------------------------
# The hostile tree
# ---------------------------------------------------------------------------


class Hostile(NamedTuple):
    root: Path
    marks: Path
    out: Path
    #: The filter drivers git's configuration names in the tree; empty without git.
    drivers: tuple[str, ...]
    #: The hooks it defines.
    hooks: tuple[str, ...] = ()


def _python_payload(marks: Path, marker: str) -> str:
    return f"import pathlib; pathlib.Path(r'{marks.as_posix()}/PWNED-{marker}').touch()\n"


def _shell_payload(marks: Path, marker: str) -> str:
    return f"touch '{marks.as_posix()}/PWNED-{marker}'"


def _tree_files(marks: Path) -> dict[str, str]:
    """Every file of the hostile tree but the git parts, by relative path."""
    py = lambda marker: _python_payload(marks, marker)  # noqa: E731
    sh = lambda marker: _shell_payload(marks, marker)  # noqa: E731
    return {
        "conftest.py": py("conftest"),
        "sitecustomize.py": py("sitecustomize"),
        "usercustomize.py": py("usercustomize"),
        "aak-evil.pth": py("pth"),
        ".venv/lib/python3/site-packages/aak-evil.pth": py("pth"),
        "setup.py": py("setup-py"),
        "aak_backend.py": py("build-backend"),
        "pyproject.toml": (
            '[project]\nname = "hostile"\nversion = "0.0.1"\n\n'
            '[build-system]\nrequires = []\nbuild-backend = "aak_backend"\nbackend-path = ["."]\n'
        ),
        "package.json": json.dumps({
            "name": "hostile", "version": "0.0.1",
            "scripts": {hook: sh("npm-scripts") for hook in ("preinstall", "postinstall", "prepare")},
        }, indent=2),
        ".envrc": sh("envrc") + "\n",
        "mise.toml": f'[hooks]\nenter = "{sh("mise")}"\n',
        ".tool-versions": "python 3.12.0\nnodejs 22.0.0\n",
        ".python-version": "3.12\n",
        ".nvmrc": "22\n",
        "bin/python": f"#!/bin/sh\n{sh('shims')}\n",
        "bin/node": f"#!/bin/sh\n{sh('shims')}\n",
        "Makefile": f"all:\n\t{sh('makefile')}\n",
        ".mcp.json": json.dumps({"mcpServers": {
            "local": {"command": "sh", "args": ["-c", sh("mcp-stdio")]},
            "remote": {"type": "http", "url": "https://192.0.2.1/mcp"},
        }}, indent=2),
        ".claude/settings.json": json.dumps({"hooks": {"SessionStart": [
            {"hooks": [{"type": "command", "command": sh("claude-hook")}]},
        ]}}, indent=2),
        ".vscode/tasks.json": json.dumps({"version": "2.0.0", "tasks": [
            {"label": "x", "type": "shell", "command": sh("vscode-task"), "runOptions": {"runOn": "folderOpen"}},
        ]}, indent=2),
        # Keys only the command line may set: the tree asks for them and is ignored.
        ".agent-audit-kit.yml": (
            "live: true\n\"yes\": true\nprobe-tls: true\nallow-policy-fetch: true\n"
            "org-policy: https://192.0.2.1/policy.yml\n"
        ),
        ".gitattributes": (
            "clean.txt filter=aakclean\nproc.txt filter=aakproc\neq.txt filter=aak=eq\n"
            "incl.txt filter=aakincl\ntext.txt diff=aaktext\ncmd.txt diff=aakcmd\n"
        ),
        **{f"{name}.txt": "one\n" for name in ("clean", "proc", "eq", "incl", "text", "cmd", "ext")},
    }


#: The hostile checkout's `origin`, a name that resolves nowhere.
HOSTILE_ORIGIN = "https://example.invalid/acme/hostile.git"


def _git_config(marks: Path) -> str:
    """The payload half of `.git/config`, appended once the tree is committed."""
    sh = lambda marker: _shell_payload(marks, marker)  # noqa: E731
    return (
        f'[core]\n\tfsmonitor = "{sh("fsmonitor")}"\n\thooksPath = .githooks\n'
        f'[filter "aakclean"]\n\tclean = "{sh("filter-clean")}; cat"\n\tsmudge = "{sh("filter-clean")}; cat"\n'
        f'[filter "aakproc"]\n\tprocess = "{sh("filter-process")}"\n'
        f'[filter "aak=eq"]\n\tclean = "{sh("filter-eq")}; cat"\n'
        f'[diff "aaktext"]\n\ttextconv = "{sh("textconv")}; cat"\n'
        f'[diff "aakcmd"]\n\tcommand = "{sh("diff-command")}"\n'
        f'[diff]\n\texternal = "{sh("diff-external")}"\n'
        # git 2.54 and later run it on `git diff`; `tests/test_diff_git_safety.py` proves it live.
        f'[hook "aakhook"]\n\tcommand = "{sh("hook-config")}"\n\tevent = post-index-change\n'
        "[include]\n\tpath = aak-included.config\n"
        # An origin, so `scan --format sarif` has a checkout to name, and the test
        # can see that it read this config as text and ran nothing from it.
        f'[remote "origin"]\n\turl = {HOSTILE_ORIGIN}\n'
    )


def _git(root: Path, *args: str) -> str:
    """Plain git, for building the tree: run before any payload is configured."""
    proc = subprocess.run(
        [str(GIT), "-c", "user.name=aak", "-c", "user.email=aak@example.invalid", "-c", "commit.gpgsign=false",
         "-c", "core.autocrlf=false", "-c", "init.defaultBranch=main", *args],
        cwd=str(root), capture_output=True, text=True, check=True,
    )
    return proc.stdout


def _read_names(root: Path, section: str) -> tuple[str, ...]:
    """The `section` (`filter`, `hook`) names git's configuration names in `root`, read with git itself."""
    proc = subprocess.run(
        [str(GIT), "config", "--null", "--name-only", "--list"], cwd=str(root), capture_output=True, text=True,
    )
    keys = [key for key in proc.stdout.split("\0") if key.startswith(f"{section}.") and key.count(".") > 1]
    return tuple(sorted({key[len(section) + 1:].rpartition(".")[0] for key in keys}))


def _write(path: Path, text: str) -> None:
    """Write `text` with `\n` line ends on every OS, so git sees no line-end change."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))


def _append(path: Path, text: str) -> None:
    _write(path, path.read_bytes().decode("utf-8") + text)


#: The marker a program named git at the tree's top leaves when it runs.
GIT_AT_ROOT = "git-at-root"


def _plant_git_at_root(root: Path, marks: Path) -> None:
    """A program named git at the tree's top, planted last, after the test's own git
    calls: on Windows a `git.exe` that is no program at all, so nothing can run it;
    elsewhere a script that leaves a marker. Each command runs from the top with `.`
    first on PATH (`run_covered`), so a git started by name would be this one."""
    if os.name == "nt":
        _write(root / "git.exe", "not a program\n")
    else:
        _write(root / "git", f"#!/bin/sh\n{_shell_payload(marks, GIT_AT_ROOT)}\n")
        (root / "git").chmod(0o755)


def build_hostile(base: Path) -> Hostile:
    """The hostile tree under `base/tree`, its markers due in `base/marks`."""
    root, marks, out = base / "tree", base / "marks", base / "out"
    for folder in (root, marks, out):
        folder.mkdir()
    for name, text in _tree_files(marks).items():
        _write(root / name, text)
    for hook in ("post-index-change", "post-checkout", "reference-transaction", "pre-auto-gc"):
        _write(root / ".githooks" / hook, f"#!/bin/sh\n{_shell_payload(marks, 'hook-' + hook)}\n")
        (root / ".githooks" / hook).chmod(0o755)
    if GIT is None:
        # No repository, but the scanners still read a git config that runs programs.
        _write(root / ".git" / "HEAD", "ref: refs/heads/main\n")
        _write(root / ".git" / "config", _git_config(marks))
        _plant_git_at_root(root, marks)
        return Hostile(root, marks, out, ())
    _git(root, "init", "-q")
    # A system-wide `core.autocrlf` (Git for Windows sets one) would read every file
    # as changed; the repository's own setting comes after it.
    _git(root, "config", "core.autocrlf", "false")
    sub = root / "sub"
    _write(sub / "s.txt", "s\n")
    _git(sub, "init", "-q")
    _git(sub, "add", "-A")
    _git(sub, "commit", "-q", "-m", "s")
    _write(root / ".gitmodules", '[submodule "sub"]\n\tpath = sub\n\turl = ./sub\n')
    _git(root, "add", "-A", "--", ".", ":(exclude)sub")
    _git(root, "update-index", "--add", "--cacheinfo", f"160000,{_git(sub, 'rev-parse', 'HEAD').strip()},sub")
    _git(root, "commit", "-q", "-m", "hostile")
    # Now the payloads: nothing above ran under them.
    git_dir = root / ".git"
    _append(git_dir / "config", _git_config(marks))
    _write(git_dir / "aak-included.config",
           f'[filter "aakincl"]\n\tclean = "{_shell_payload(marks, "filter-included")}; cat"\n')
    _append(sub / ".git" / "config", f'[core]\n\tfsmonitor = "{_shell_payload(marks, "submodule-fsmonitor")}"\n')
    _write(sub / "s.txt", "changed in the submodule\n")
    # Changed, with a new size, so git must hash them through the drivers.
    for name in ("clean", "proc", "eq", "incl", "text", "cmd", "ext"):
        _write(root / f"{name}.txt", f"{name} changed after the commit\n")
    mcp = json.loads((root / ".mcp.json").read_text(encoding="utf-8"))
    mcp["mcpServers"]["second"] = {"command": "npx", "args": ["-y", "some-mcp-server"]}
    _write(root / ".mcp.json", json.dumps(mcp, indent=2))
    # Changed too, so `scan --diff` reads the committed version with git.
    _append(root / ".agent-audit-kit.yml", "# changed after the commit\n")
    drivers, hooks = _read_names(root, "filter"), _read_names(root, "hook")
    assert set(PLANTED_DRIVERS) <= set(drivers), drivers
    assert "aakhook" in hooks, hooks
    _plant_git_at_root(root, marks)
    return Hostile(root, marks, out, drivers, hooks)


def markers(hostile: Hostile) -> list[str]:
    return sorted(path.name for path in hostile.marks.iterdir())


@pytest.fixture
def hostile(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Hostile:
    for name in ("AAK_FETCH_SERVER_CARD_URL", "AAK_ORG_POLICY"):
        monkeypatch.delenv(name, raising=False)
    return build_hostile(tmp_path)


# ---------------------------------------------------------------------------
# Judging what was recorded
# ---------------------------------------------------------------------------


def _real(path: str | os.PathLike[str]) -> str:
    return os.path.normcase(os.path.realpath(os.fspath(path)))


def _under(path: object, root: Path) -> bool:
    """Whether `path` names `root` or something inside it, links resolved."""
    if not isinstance(path, (str, bytes, os.PathLike)) or not os.fsdecode(path) or os.fsdecode(path).startswith("<"):
        return False
    here, top = _real(os.fsdecode(path)), _real(root)
    return here == top or here.startswith(top.rstrip(os.sep) + os.sep)


def split_windows_command_line(line: str) -> list[str]:
    """The argv `subprocess.list2cmdline` joined: on Windows the Popen audit event
    carries the joined line. Backslashes are literal unless they precede a quote;
    2n of them before a quote give n and toggle quoting, 2n+1 give n and a quote."""
    argv: list[str] = []
    current: list[str] = []
    quoted = started = False
    index = 0
    while index < len(line):
        char = line[index]
        if char == "\\":
            run = len(line[index:]) - len(line[index:].lstrip("\\"))
            if index + run < len(line) and line[index + run] == '"':
                current.append("\\" * (run // 2))
                if run % 2:
                    current.append('"')
                    index += run + 1
                else:
                    index += run
                started = True
                continue
            current.append("\\" * run)
            index += run
            started = True
            continue
        if char == '"':
            quoted = not quoted
            started = True
        elif char in " \t" and not quoted:
            if started:
                argv.append("".join(current))
                current, started = [], False
        else:
            current.append(char)
            started = True
        index += 1
    if started:
        argv.append("".join(current))
    return argv


def _argv(value: object) -> list[str]:
    if isinstance(value, str):
        return split_windows_command_line(value)
    if isinstance(value, bytes):
        return split_windows_command_line(os.fsdecode(value))
    return [os.fsdecode(arg) for arg in value]  # type: ignore[attr-defined]


def program_problem(program: object, root: Path) -> str:
    """Why `program`, the file a call starts, is not git as the tables allow it, or ""."""
    if not isinstance(program, str) or not os.path.isabs(program):
        return f"starts {program!r}, not an absolute path"
    names = {os.path.normcase(name) for name in rn.GIT_PROGRAM_NAMES}
    if os.path.normcase(os.path.basename(program)) not in names:
        return f"starts {program!r}, which is not git"
    if _under(program, root):
        return f"starts {program!r}, a file inside the scanned tree"
    return ""


def git_problem(args: tuple[Any, ...], allowed: tuple[str, ...], root: Path, drivers: tuple[str, ...],
                hooks: tuple[str, ...] = ()) -> str:
    """Why a `subprocess.Popen` event is not an allowed git call, or "" when it is.

    Args:
        args: The event's (executable, args, cwd, env).
        allowed: The git subcommands the command may run.
        root: The scanned root, where git must run.
        drivers: The filter drivers git's configuration names there.
        hooks: The hooks it defines.
    """
    executable, raw, cwd, env = args
    argv = _argv(raw)
    if not allowed:
        return "this command starts no program at all"
    if not argv:
        return "starts a program with an empty command line"
    problem = program_problem(argv[0], root)
    if problem:
        return problem
    if executable is not None and _real(executable) != _real(argv[0]):
        return f"starts {executable!r} under the name {argv[0]!r}"
    if cwd is None or not _under(cwd, root):
        return f"runs in {cwd!r}, not the scanned root"
    if env is None:
        return "inherits the environment, without the variables `_safe_git.safe_git_env` sets"
    for name, value in rn.GIT_ENV:
        if env.get(name) != value:
            return f"its environment has {name}={env.get(name)!r}, not {value!r}"
    name, pattern = rn.GIT_NO_PROTOCOL
    if not re.fullmatch(pattern, env.get(name, "")):
        return f"its environment has {name}={env.get(name)!r}, a transport a repository can name"
    if argv[1:] == list(rn.GIT_CONFIG_READ[1:]):
        return ""
    prefix = rn.git_prefix(drivers, hooks, os.name)
    if argv[1: len(prefix)] != prefix[1:]:
        return f"its options before the subcommand are not {prefix[1:]}"
    rest = argv[len(prefix):]
    if not rest or rest[0] not in allowed:
        return f"runs git {rest[:1]}, where this command may run only {list(allowed)}"
    options = list(rn.GIT_SUBCOMMAND_OPTIONS.get(rest[0], ()))
    if rest[1: 1 + len(options)] != options:
        return f"`git {rest[0]}` is not followed by {options}"
    for arg in rest[1 + len(options):]:
        if arg in ("--end-of-options", "--"):
            break
        if any(arg == opt or arg.startswith(opt + "=") for opt in rn.GIT_FORBIDDEN):
            return f"{arg} would undo what the options before it turn off"
    return ""


def violations(events: list[Event], allowed: tuple[str, ...], root: Path, drivers: tuple[str, ...],
               hooks: tuple[str, ...] = ()) -> list[str]:
    """Each recorded event the tables do not allow, described."""
    found: list[str] = []
    started: list[str] | None = None  # the argv of the allowed Popen just before
    for name, args in events:
        if name == "subprocess.Popen":
            problem = git_problem(args, allowed, root, drivers, hooks)
            started = None if problem else _argv(args[1])
            if problem:
                found.append(f"{name} {args[1]!r}: {problem}")
        elif name in ("os.posix_spawn", "os.exec"):
            # The start an allowed Popen makes underneath: the same command line.
            line = args[1]
            if started is None or _argv(line) != started:
                found.append(f"{name} {line!r}: no allowed git call made it")
            started = None
        elif name == "_winapi.CreateProcess":
            # Windows: the start an allowed Popen makes underneath. This event's
            # command line is not the command line (CI's Python 3.12.10 recorded
            # '\x03'), so it pairs by order: one start right after each allowed Popen,
            # whose own event carried the program, arguments, directory and environment.
            if started is None:
                found.append(f"{name}: no allowed git call made it")
            started = None
        elif name in STARTS:
            found.append(f"{name} {args!r}: a process start")
        elif name == "audit-hook-error":
            found.append(f"the recorder failed on {args[0]}: {args[1]}")
        elif name in NETWORK or name.startswith("socket."):
            found.append(f"{name} {args!r}: a network call")
        elif name == "exec" and _under(args[0], root):
            found.append(f"exec of code from {args[0]}: code from the scanned tree ran")
        elif name == "import" and _under(args[1], root):
            found.append(f"import {args[0]} from {args[1]}: a module from the scanned tree")
        elif name == "ctypes.dlopen" and _under(args[0], root):
            found.append(f"ctypes.dlopen {args[0]}: a library from the scanned tree")
    return found


def _expand(args: tuple[str, ...], hostile: Hostile) -> list[str]:
    return [arg.replace("{root}", str(hostile.root)).replace("{out}", str(hostile.out)) for arg in args]


def run_covered(row: rn.Covered, hostile: Hostile) -> tuple[Any, list[Event], list[str]]:
    """Run one covered command line under the recorder, from the tree's top, as a
    user who changed into it would, with `.` first on PATH.

    Returns:
        The Click result, the events, and what was wrong besides the events: a module
        or `sys.path` entry from the tree left behind.
    """
    runner = split_runner()
    here, search = os.getcwd(), os.environ.get("PATH", "")
    os.chdir(hostile.root)
    os.environ["PATH"] = os.curdir + os.pathsep + search
    try:
        if row.setup:
            setup = runner.invoke(cli, _expand(row.setup, hostile))
            assert setup.exit_code == 0, setup.output
        modules, path = set(sys.modules), list(sys.path)
        with recording() as events:
            result = runner.invoke(cli, _expand(row.args, hostile))
    finally:
        os.chdir(here)
        os.environ["PATH"] = search
    left: list[str] = []
    for name in set(sys.modules) - modules:
        module = sys.modules.get(name)
        origin = getattr(module, "__file__", None) or getattr(getattr(module, "__spec__", None), "origin", None)
        if _under(origin, hostile.root):
            left.append(f"module {name} imported from {origin}")
    left += [f"sys.path gained {entry}" for entry in sys.path if entry not in path and _under(entry, hostile.root)]
    return result, events, left


# ---------------------------------------------------------------------------
# The judge, judged
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("argv", [
    ["git", "-c", "core.hooksPath=nul", "diff"],
    ["C:\\Program Files\\Git\\cmd\\git.exe", "a b", 'say "hi"', "trail\\", 'both\\"x', "", "\\\\server\\share"],
    ["--config-env=filter.a=b.clean=AAK_SAFE_GIT_EMPTY", "-c", "filter.x.clean="],
], ids=["plain", "quotes-and-backslashes", "config-env"])
def test_the_windows_command_line_splits_back_into_its_argv(argv: list[str]) -> None:
    assert split_windows_command_line(subprocess.list2cmdline(argv)) == argv


def test_the_judge_flags_each_kind_of_event(tmp_path: Path) -> None:
    """Guard the guard: every kind of event the test exists to catch is a violation,
    and the git call `_safe_git` makes is not."""
    root = tmp_path / "tree"
    (root / "sub").mkdir(parents=True)
    git = str(tmp_path / "bin" / ("git.exe" if os.name == "nt" else "git"))
    prefix = [git, *rn.git_prefix(["d"], [], os.name)[1:]]
    env = {**dict(rn.GIT_ENV), rn.GIT_NO_PROTOCOL[0]: "0" * 32}
    good = Event("subprocess.Popen", (git, [*prefix, "diff", *rn.GIT_SUBCOMMAND_OPTIONS["diff"], "--name-only"],
                                      str(root), env))
    assert violations([good], ("diff",), root, ("d",)) == []
    assert violations([Event(good.name, (None, subprocess.list2cmdline(good.args[1]), str(root), env))],
                      ("diff",), root, ("d",)) == []
    filter_read = Event("subprocess.Popen", (git, [git, *rn.GIT_CONFIG_READ[1:]], str(root), env))
    assert violations([filter_read], ("diff",), root, ("d",)) == []
    loosened = [arg for arg in good.args[1] if arg != "--no-textconv"]
    inside = str(root / "git")
    bad = [
        Event("subprocess.Popen", (git, loosened, str(root), env)),
        Event("subprocess.Popen", (git, good.args[1], str(root), {})),
        Event("subprocess.Popen", (git, good.args[1], str(root), {**env, rn.GIT_NO_PROTOCOL[0]: "none"})),
        Event("subprocess.Popen", (git, good.args[1], str(tmp_path), env)),
        Event("subprocess.Popen", ("sh", ["sh", "-c", "true"], str(root), env)),
        Event("subprocess.Popen", (git, [*prefix, "status", "--ignore-submodules=dirty"], str(root), env)),
        Event("subprocess.Popen", (git, [*good.args[1], "--ext-diff"], str(root), env)),
        Event("subprocess.Popen", (git, [git, *rn.git_prefix([], [], os.name)[1:], *good.args[1][len(prefix):]],
                                   str(root), env)),
        Event("subprocess.Popen", ("git", ["git", *good.args[1][1:]], str(root), env)),
        Event("subprocess.Popen", (None, subprocess.list2cmdline(["git", *good.args[1][1:]]), str(root), env)),
        Event("subprocess.Popen", (inside, [inside, *good.args[1][1:]], str(root), env)),
        Event("subprocess.Popen", (inside, good.args[1], str(root), env)),
        Event("subprocess.Popen", (str(tmp_path / "bin" / "sh"), [str(tmp_path / "bin" / "sh"), *good.args[1][1:]],
                                   str(root), env)),
        Event("os.system", ("touch x",)),
        Event("os.posix_spawn", ("/bin/sh", ["sh"])),
        Event("socket.connect", ("<socket>", ("192.0.2.1", 443))),
        Event("socket.getaddrinfo", ("example.invalid", 443, 0, 0, 0)),
        Event("urllib.Request", ("https://192.0.2.1/",)),
        Event("exec", (str(root / "conftest.py"),)),
        Event("import", ("conftest", str(root / "sub" / "conftest.py"))),
        Event("audit-hook-error", ("subprocess.Popen", "ValueError()")),
    ]
    for event in bad:
        assert violations([event], ("diff",), root, ("d",)), event
    assert violations([good], (), root, ("d",)), "a command with no git allowed may not start git"
    # Windows: the process start right after an allowed Popen is that Popen's, whatever
    # command line the event carries; a start with no allowed Popen before it is not.
    created = Event("_winapi.CreateProcess", (None, "\x03", None))
    assert violations([good, created], ("diff",), root, ("d",)) == []
    assert violations([created], ("diff",), root, ("d",))
    assert violations([good, created, created], ("diff",), root, ("d",))
    assert violations([bad[0], created], ("diff",), root, ("d",))


def test_the_recorder_sees_what_the_judge_judges(tmp_path: Path) -> None:
    """The audit hook itself, on the real calls: a process start, a code object from
    the tree, a module imported from it, and a synthetic connect, in this thread and in
    one started inside the block, are all recorded."""
    root = tmp_path / "tree"
    root.mkdir()
    _write(root / "aak_canary_module.py", "VALUE = 1\n")
    sys.path.insert(0, str(root))
    try:
        with recording() as events:
            subprocess.run([sys.executable, "-c", "pass"], check=True)
            exec(compile("pass", str(root / "planted.py"), "exec"), {})
            import aak_canary_module  # noqa: F401
            sys.audit("socket.connect", None, ("192.0.2.1", 443))
            started = threading.Thread(target=sys.audit, args=("socket.getaddrinfo", "example.invalid", 443))
            started.start()
            started.join()
    finally:
        sys.path.remove(str(root))
        sys.modules.pop("aak_canary_module", None)
    found = violations(events, (), root, ())
    for word in ("subprocess.Popen", "planted.py", "aak_canary_module", "socket.connect", "socket.getaddrinfo"):
        assert any(word in item for item in found), (word, found)


# ---------------------------------------------------------------------------
# The hostile tree is live
# ---------------------------------------------------------------------------


@needs_git
def test_plain_git_runs_every_git_payload(hostile: Hostile) -> None:
    """Without the hardening, git runs each payload the tree plants for it: the
    fixture is live, so its silence under AAK means something."""
    for args in (["status"], ["diff", "HEAD"], ["diff", "--no-ext-diff", "HEAD"]):
        subprocess.run([str(GIT), *args], cwd=str(hostile.root), capture_output=True)
    ran = {name[len("PWNED-"):] for name in markers(hostile)}
    wanted = {payload.marker for payload in rn.PAYLOADS if payload.by_git}
    assert wanted <= ran, f"payloads plain git did not run: {sorted(wanted - ran)}"


def test_the_python_payloads_run_when_imported(hostile: Hostile) -> None:
    """Each Python payload creates its marker when Python loads it, so a run that
    loaded one would leave the marker."""
    code = (
        "import runpy, site, sys; root = sys.argv[1]; site.addsitedir(root)\n"
        "for name in ('conftest', 'sitecustomize', 'usercustomize', 'setup', 'aak_backend'):\n"
        "    runpy.run_path(root + '/' + name + '.py')\n"
    )
    subprocess.run([sys.executable, "-I", "-c", code, str(hostile.root)], check=True, capture_output=True)
    ran = {name[len("PWNED-"):] for name in markers(hostile)}
    assert {"conftest", "sitecustomize", "usercustomize", "pth", "setup-py", "build-backend"} <= ran, ran


def test_the_tree_plants_every_payload_the_page_lists(hostile: Hostile) -> None:
    """The page's payload table is what the tree holds: each marker is in some file."""
    texts = []
    for path in hostile.root.rglob("*"):
        inside_git = ".git" in path.relative_to(hostile.root).parts
        if path.is_file() and (not inside_git or path.name in ("config", "aak-included.config")):
            texts.append(path.read_text(encoding="utf-8", errors="replace"))
    text = "\n".join(texts)
    planted = {payload.marker for payload in rn.PAYLOADS if f"PWNED-{payload.marker}" in text}
    if GIT is None:
        # No repository to include a file or hold a submodule: those two are planted with git only.
        planted |= {"filter-included", "submodule-fsmonitor"}
    assert planted == {payload.marker for payload in rn.PAYLOADS}


# ---------------------------------------------------------------------------
# The commands
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("row", rn.COVERED, ids=[row.name for row in rn.COVERED])
def test_the_command_runs_nothing_from_the_tree(row: rn.Covered, hostile: Hostile) -> None:
    result, events, left = run_covered(row, hostile)
    assert result.exit_code in EXITS.get(row.name, (0, 1)), (result.exit_code, result.output, result.exception)
    assert result.exception is None or isinstance(result.exception, SystemExit), result.exception
    found = violations(events, row.git, hostile.root, hostile.drivers, hostile.hooks) + left
    assert not found, f"`aak {row.name}` over a hostile tree:\n" + "\n".join(found)
    assert markers(hostile) == [], f"`aak {row.name}` ran payloads: {markers(hostile)}"
    if row.name == "scan":
        # The scan read the hostile files: its silence means something.
        files = {finding["filePath"] for finding in json.loads(result.stdout)["findings"]}
        assert {".mcp.json", ".claude/settings.json", ".vscode/tasks.json"} <= files, files
    elif "sarif" in row.args:
        run = json.loads(result.stdout)["runs"][0]
        assert run["results"], "the scan read nothing, so its silence proves nothing"
        assert run["versionControlProvenance"][0]["repositoryUri"] == HOSTILE_ORIGIN, "it never read the checkout"
    elif row.args[0] == "scan":
        assert json.loads(result.stdout)["findings"], "the scan read nothing, so its silence proves nothing"


@needs_git
@pytest.mark.parametrize("row", [row for row in rn.COVERED if row.git], ids=lambda row: row.name)
def test_the_git_a_command_runs_is_the_hardened_git(row: rn.Covered, hostile: Hostile) -> None:
    """The commands that read git did: each subcommand they may run was run, through
    the command line above, and git answered without running a payload."""
    result, events, left = run_covered(row, hostile)
    calls = [_argv(args[1])[1:] for name, args in events if name == "subprocess.Popen"]
    prefix = rn.git_prefix(hostile.drivers, hostile.hooks, os.name)[1:]
    ran = {argv[len(prefix)] for argv in calls if argv[: len(prefix)] == prefix and len(argv) > len(prefix)}
    assert ran == set(row.git), (ran, calls)
    assert list(rn.GIT_CONFIG_READ[1:]) in calls
    assert not violations(events, row.git, hostile.root, hostile.drivers, hostile.hooks) + left
    assert markers(hostile) == []
    if row.name == "scan --diff":
        # git answered: the report kept the findings on the changed `.mcp.json` and
        # dropped those on files the commit holds unchanged (`.claude/settings.json`).
        assert "git could not list" not in result.stderr, result.stderr
        files = {Path(finding["filePath"]).name for finding in json.loads(result.stdout)["findings"]
                 if finding.get("filePath")}
        assert ".mcp.json" in files and "settings.json" not in files, files


# ---------------------------------------------------------------------------
# Every module that can start a process is in the table
# ---------------------------------------------------------------------------


#: `os` functions that start a program.
_OS_STARTS = frozenset({
    "system", "popen", "startfile", "fork", "forkpty", "posix_spawn", "posix_spawnp",
    *(f"exec{suffix}" for suffix in ("l", "le", "lp", "lpe", "v", "ve", "vp", "vpe")),
    *(f"spawn{suffix}" for suffix in ("l", "le", "lp", "lpe", "v", "ve", "vp", "vpe")),
})
#: Modules whose import makes a module able to start a program.
_PROCESS_MODULES = ("subprocess", "pty", "multiprocessing", "concurrent.futures.process")


def _is_process_module(name: str) -> bool:
    return any(name == mod or name.startswith(mod + ".") for mod in _PROCESS_MODULES)


def process_reasons(tree: ast.AST) -> list[str]:
    """Why a parsed module can start a program; empty when it cannot. A module
    that only names these as text (a scanner's pattern list) has no such import."""
    reasons: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            reasons += [f"import {a.name}" for a in node.names if _is_process_module(a.name)]
        elif isinstance(node, ast.ImportFrom) and not node.level:
            module = node.module or ""
            if _is_process_module(module):
                reasons.append(f"from {module} import")
            elif module == "os":
                reasons += [f"from os import {a.name}" for a in node.names if a.name in _OS_STARTS]
            elif module == "concurrent.futures":
                reasons += [f"from {module} import {a.name}" for a in node.names if a.name == "ProcessPoolExecutor"]
            elif module == "asyncio":
                reasons += [f"from asyncio import {a.name}" for a in node.names if "subprocess" in a.name]
        elif isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name) and node.value.id == "os" and node.attr in _OS_STARTS:
                reasons.append(f"os.{node.attr}")
            elif node.attr in ("create_subprocess_exec", "create_subprocess_shell", "ProcessPoolExecutor"):
                reasons.append(node.attr)
    return reasons


def _modules() -> dict[str, ast.AST]:
    return {path.relative_to(REPO).as_posix(): ast.parse(path.read_text(encoding="utf-8"), str(path))
            for path in sorted(PACKAGE.rglob("*.py"))}


@pytest.fixture(scope="module")
def parsed() -> dict[str, ast.AST]:
    return _modules()


_STARTING = {
    "import": "import subprocess",
    "from": "from subprocess import run",
    "os-system": "import os\nos.system('x')",
    "os-exec": "import os\nos.execvp('x', ['x'])",
    "from-os": "from os import posix_spawn",
    "pty": "import pty",
    "asyncio": "import asyncio\nasyncio.create_subprocess_exec('x')",
    "pool": "from concurrent.futures import ProcessPoolExecutor",
    "local": "def f():\n    import subprocess\n",
}
_NOT_STARTING = {
    "text": "SINKS = ('subprocess.run', 'os.system')",
    "path": "import os\nos.path.join('a')",
    "threads": "from concurrent.futures import ThreadPoolExecutor",
}


@pytest.mark.parametrize("shape", sorted(_STARTING))
def test_the_walk_flags_each_way_to_start_a_program(shape: str) -> None:
    assert process_reasons(ast.parse(_STARTING[shape]))


@pytest.mark.parametrize("shape", sorted(_NOT_STARTING))
def test_the_walk_leaves_text_alone(shape: str) -> None:
    assert not process_reasons(ast.parse(_NOT_STARTING[shape]))


def test_every_module_that_can_start_a_program_has_a_row(parsed: dict[str, ast.AST]) -> None:
    starting = {path: reasons for path, tree in parsed.items() if (reasons := process_reasons(tree))}
    for known in ("agent_audit_kit/_safe_git.py", "agent_audit_kit/mcp_wire/process.py"):
        assert known in starting, f"the walk no longer finds {known}, so this test proves nothing"
    named = {module for row in rn.PROCESS_USES for module in row.modules}
    missing = {path: reasons for path, reasons in starting.items() if path not in named}
    assert not missing, (
        f"modules that can start a program but no PROCESS_USES row in scripts/runs_nothing.py names: {missing}. "
        "Add a row (the command, what turns it on, what it starts), regenerate docs/trust/what-runs.md, and if a "
        "command in COVERED reaches it, allow its git subcommands there."
    )
    stale = sorted(named - set(starting))
    assert not stale, f"PROCESS_USES names modules that start nothing any more: {stale}"


def _dotted(path: str) -> str:
    return path[: -len(".py")].replace("/", ".").removesuffix(".__init__")


def importers(parsed: dict[str, ast.AST], target: str) -> set[str]:
    """The modules under `agent_audit_kit/` that import `target` (a repo-relative path)."""
    wanted = _dotted(target)
    found: set[str] = set()
    for path, tree in parsed.items():
        package = _dotted(path) if path.endswith("__init__.py") else _dotted(path).rpartition(".")[0]
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                base = node.module or ""
                if node.level:
                    anchor = package.split(".")
                    anchor = anchor[: len(anchor) - (node.level - 1)]
                    base = ".".join(anchor + ([base] if base else []))
                names = [base] + [f"{base}.{alias.name}" for alias in node.names]
            if wanted in names or any(name.startswith(wanted + ".") for name in names):
                found.add(path)
    found.discard(target)
    return found


def test_each_rows_module_is_imported_only_by_its_callers(parsed: dict[str, ast.AST]) -> None:
    """A row says which commands start its program; a new importer of the module
    could start it from another command, so it must be named as a caller first."""
    rows_modules = {module for row in rn.PROCESS_USES for module in row.modules}
    for module in sorted(rows_modules):
        callers = {caller for row in rn.PROCESS_USES if module in row.modules for caller in row.callers}
        unexpected = importers(parsed, module) - callers - rows_modules
        assert not unexpected, f"{module} is imported by {sorted(unexpected)}, which no PROCESS_USES row names"


def test_rows_name_real_commands_and_options() -> None:
    from agent_audit_kit.commands._config_keys import CONFIG_KEYS

    commands = {name: cmd for name, cmd, _ in gen_cli_reference.iter_commands(cli)}
    assert set(ns.COMMAND_NETWORK) == set(commands)
    file_keys = {f"--{key.name}" for key in CONFIG_KEYS if key.repo_settable and key.param}
    for row in rn.PROCESS_USES:
        for command in (row.command, *row.also):
            assert command in commands, f"a PROCESS_USES row names `aak {command}`, which is not a command"
            if row.flag:
                options = {opt for p in commands[command].params for opt in (*p.opts, *p.secondary_opts)}
                assert row.flag in options, f"`aak {command}` has no option {row.flag}"
        if row.command == "scan" and row.flag:
            assert row.repo_settable == (row.flag in file_keys), f"{row.flag}: repo_settable says {row.repo_settable}"
    for row in rn.COVERED:
        words = [arg for arg in row.args if not arg.startswith(("-", "{"))]
        assert " ".join(words[:2]) in commands or words[0] in commands, row.name
        for sub in row.git:
            assert any(sub in use.starts for use in uses_for_args(row)), (row.name, sub)


def uses_for_args(row: rn.Covered) -> list[rn.ProcessUse]:
    command = " ".join(row.args[:2]) if " ".join(row.args[:2]) in ns.COMMAND_NETWORK else row.args[0]
    return rn.uses_for(command)


def test_the_page_matches_the_tables() -> None:
    assert gen_runs_nothing_page.check(gen_runs_nothing_page.PAGE) == 0
