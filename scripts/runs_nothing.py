"""What AgentAuditKit may start while it reads a tree it did not choose, in one place.

`tests/test_runs_nothing.py` builds a hostile repository at test time, every file of
which would run a harmless payload (create a marker file) if anything started it,
and runs each command in `COVERED` over it under a Python audit hook. The hook
records every process start, every socket and every import, and the test fails on
anything this module does not allow:

- a process other than git, or git with any command line but the one
  `agent_audit_kit/_safe_git.py` builds, option for option (`GIT_*` below);
- any network call, name lookup included;
- running or importing code from a file under the scanned root;
- a marker file appearing.

The same test walks every module under `agent_audit_kit/` and fails on one that can
start a process (it imports `subprocess`, or calls `os.system`, an `os.exec*` or
`os.spawn*` function, ...) without a `PROCESS_USES` row naming it.

`scripts/gen_runs_nothing_page.py` writes the tables of docs/trust/what-runs.md
from these rows and from `network_surfaces.COMMAND_NETWORK`, the list of when each
command connects, so the page says what the test enforces and nothing else.

Rows are `typing.NamedTuple`, not dataclasses: tests load scripts by path, and a
dataclass defined in a module that is not in `sys.modules` fails at import.

Usage: imported, never run.
"""

from __future__ import annotations

from typing import NamedTuple


class Covered(NamedTuple):
    """One command line the hostile-repository test runs."""

    #: How the page names it: the words after `aak`, and the flag that matters.
    name: str
    #: The arguments after `aak`. `{root}` is the hostile tree and `{out}` a
    #: directory outside it.
    args: tuple[str, ...]
    #: The git subcommands it may run through `_safe_git`; empty when it runs no
    #: process at all.
    git: tuple[str, ...]
    #: Why these arguments, as Markdown.
    notes: str
    #: A command line run first, outside the recording, that this one needs.
    setup: tuple[str, ...] = ()


COVERED: tuple[Covered, ...] = (
    Covered(
        name="scan",
        args=("scan", "{root}", "--format", "json", "--fail-on", "none"),
        git=(),
        notes="The default scan, with the tree's own `.agent-audit-kit.yml` (which sets only command-line keys)",
    ),
    Covered(
        name="scan --format sarif",
        args=("scan", "{root}", "--format", "sarif", "--fail-on", "none"),
        git=(),
        notes=(
            "Names the checkout in `versionControlProvenance` by reading `.git/HEAD`, its ref and the `origin` "
            "URL in `.git/config` as text; no git runs"
        ),
    ),
    Covered(
        name="scan --diff",
        args=("scan", "{root}", "--diff", "HEAD", "--format", "json", "--fail-on", "none"),
        git=("cat-file", "diff", "ls-files"),
        notes="Lists the changed and untracked files with git, and reads the older version of a changed config",
    ),
    Covered(
        name="discover",
        args=("discover", "{root}", "--format", "json"),
        git=(),
        notes="The project's agent configs as well as this machine's",
    ),
    Covered(
        name="score",
        args=("score", "{root}"),
        git=(),
        notes="Scans, then grades",
    ),
    Covered(
        name="vet",
        args=("vet", "{root}", "--fail-on", "none"),
        git=(),
        notes="The tree as a downloaded skill or server directory",
    ),
    Covered(
        name="pin",
        args=("pin", "{root}"),
        git=(),
        notes="Writes the pin file inside the tree",
    ),
    Covered(
        name="verify",
        args=("verify", "{root}"),
        git=(),
        notes="Against the pins `aak pin` wrote first",
        setup=("pin", "{root}"),
    ),
    Covered(
        name="fix --dry-run",
        args=("fix", "{root}", "--dry-run"),
        git=(),
        notes="Every safe recipe, nothing written",
    ),
    Covered(
        name="evidence create",
        args=("evidence", "create", "{root}", "-o", "{out}/evidence.zip"),
        git=("rev-parse", "status"),
        notes="Records the commit and whether the tree is dirty with git; unsigned, the default",
    ),
    Covered(
        name="check-file",
        args=("check-file", "{root}/.mcp.json", "--fail-on", "none"),
        git=(),
        notes="One file, its project root found from the tree",
    ),
)


class Payload(NamedTuple):
    """One thing in the hostile repository that runs a program when a tool starts it."""

    #: Its marker: the payload creates `PWNED-<marker>` and nothing else.
    marker: str
    #: Where the tree plants it, as Markdown.
    planted: str
    #: What would run it, as Markdown.
    runs_when: str
    #: True when git runs it, so the test proves it live with plain git first.
    by_git: bool = False


PAYLOADS: tuple[Payload, ...] = (
    Payload("fsmonitor", "`core.fsmonitor` in `.git/config`", "`git status`, `git diff`", True),
    Payload("hook-post-index-change", "`core.hooksPath` naming the tree's `.githooks/`, which holds "
            "`post-index-change`", "a command that refreshes the index (`git status`)", True),
    Payload("filter-clean", "A filter driver's `clean`, named by `.gitattributes`", "`git diff`", True),
    Payload("filter-process", "A filter driver's long-running `process`", "`git diff`", True),
    Payload("filter-eq", "A filter driver whose name holds `=`", "`git diff`", True),
    Payload("filter-included", "A filter driver defined in a file `.git/config` includes", "`git diff`", True),
    Payload("textconv", "A diff driver's `textconv`", "`git diff` without an external diff", True),
    Payload("diff-command", "A diff driver's `command`", "`git diff`", True),
    Payload("diff-external", "`diff.external`", "`git diff`", True),
    Payload("submodule-fsmonitor", "A submodule whose own `.git/config` sets `core.fsmonitor`",
            "`git status`, `git diff` without `--ignore-submodules`", True),
    Payload("conftest", "`conftest.py`", "pytest"),
    Payload("sitecustomize", "`sitecustomize.py`", "Python's start-up, with the tree on `sys.path`"),
    Payload("usercustomize", "`usercustomize.py`", "Python's start-up, with the tree on `sys.path`"),
    Payload("pth", "`aak-evil.pth`, an `import` line, at the top and in `.venv/lib/python3/site-packages/`",
            "Python's `site` module, for a site directory"),
    Payload("setup-py", "`setup.py`", "pip, setuptools"),
    Payload("build-backend", "An in-tree build backend (`backend-path` in `pyproject.toml`)", "pip, `python -m build`"),
    Payload("npm-scripts", "`preinstall`, `postinstall` and `prepare` in `package.json`", "`npm install`"),
    Payload("envrc", "`.envrc`", "direnv, on entering the directory"),
    Payload("mise", "An `enter` hook in `mise.toml`", "mise, on entering the directory"),
    Payload("shims", "`bin/python` and `bin/node` shims, beside `.tool-versions`, `.python-version` and `.nvmrc`",
            "a version manager or a `PATH` that puts them first"),
    Payload("makefile", "`Makefile`", "make"),
    Payload("mcp-stdio", "A stdio server in `.mcp.json`", "an MCP client, `aak scan --live`"),
    Payload("claude-hook", "A `SessionStart` hook in `.claude/settings.json`", "Claude Code"),
    Payload("vscode-task", "A `folderOpen` task in `.vscode/tasks.json`", "VS Code"),
)


# ---- the one program a covered command may start: git, through _safe_git ----

#: The null device per `os.name`: `core.hooksPath` points there, where no hook is found.
NULL_DEVICE: dict[str, str] = {"posix": "/dev/null", "nt": "nul"}

#: Every git command line opens with these, then `-c core.hooksPath=<the null device>`.
#: The first is git itself, as `GIT_PROGRAM_NAMES` says.
GIT_LEAD: tuple[str, ...] = ("git", "-c", "core.fsmonitor=false")

#: The program of every git command line: an absolute path, outside the scanned tree,
#: to a file of one of these names (compared case-folded on Windows).
GIT_PROGRAM_NAMES: tuple[str, ...] = ("git", "git.exe")

#: For each filter driver git's configuration names, in name order, these keys of
#: `filter.<driver>` set to these values: git skips a filter whose command is empty,
#: and one it skipped is no error once `required` is false.
GIT_FILTER_SETTINGS: tuple[tuple[str, str], ...] = (
    ("clean", ""), ("smudge", ""), ("process", ""), ("required", "false"),
)

#: A driver whose name holds `=`, which `-c` cannot spell, is set with
#: `--config-env=<key>=<variable>`; these are the variables, by the value they hold.
GIT_CONFIG_ENV: tuple[tuple[str, str], ...] = (("", "AAK_SAFE_GIT_EMPTY"), ("false", "AAK_SAFE_GIT_FALSE"))

#: The options each subcommand gets right after its name, in this order.
GIT_SUBCOMMAND_OPTIONS: dict[str, tuple[str, ...]] = {
    "diff": ("--no-ext-diff", "--no-textconv", "--ignore-submodules=dirty"),
    "log": ("--no-ext-diff", "--no-textconv"),
    "show": ("--no-ext-diff", "--no-textconv"),
    "status": ("--ignore-submodules=dirty",),
}

#: The environment of every git call: these variables, with these values.
GIT_ENV: tuple[tuple[str, str], ...] = (
    ("GIT_OPTIONAL_LOCKS", "0"), ("AAK_SAFE_GIT_EMPTY", ""), ("AAK_SAFE_GIT_FALSE", "false"),
    ("GIT_NO_LAZY_FETCH", "1"),
)

#: One more variable, whose value is random in each process and this pattern: the one
#: transport git may use, a name no repository can define a helper for.
GIT_NO_PROTOCOL: tuple[str, str] = ("GIT_ALLOW_PROTOCOL", r"[0-9a-f]{32}")

#: For each hook git's configuration defines (git 2.54 and later run them), in name
#: order, after the filter settings: this key of `hook.<name>` set to this value.
GIT_HOOK_SETTING: tuple[str, str] = ("enabled", "false")

#: The read that names the filter drivers and hooks, before each command line above. It runs
#: no program: `git config` reads files.
GIT_CONFIG_READ: tuple[str, ...] = (
    "git", "-c", "core.fsmonitor=false", "config", "--null", "--name-only", "--list",
)

#: Options that would turn back on what the lines above turn off. None may follow
#: the subcommand before `--end-of-options` or `--`.
GIT_FORBIDDEN: tuple[str, ...] = (
    "-c", "--config-env", "--ext-diff", "--textconv", "--ignore-submodules", "--recurse-submodules",
    "--exec-path", "--git-dir", "--work-tree", "--upload-pack", "--receive-pack",
)


class ProcessUse(NamedTuple):
    """One way a command starts a program, by design."""

    #: The words after `aak`.
    command: str
    #: What turns it on, as Markdown.
    trigger: str
    #: The option that turns it on; "" when the command always does it.
    flag: str
    #: What it starts.
    starts: str
    #: True when a file in the scanned directory can turn it on.
    repo_settable: bool
    #: The modules that start the process, under `agent_audit_kit/`.
    modules: tuple[str, ...]
    #: The modules allowed to import those: the code of the commands this row names.
    callers: tuple[str, ...]
    #: Other commands the same use applies to.
    also: tuple[str, ...] = ()


#: Every process an AgentAuditKit command starts. `tests/test_runs_nothing.py` fails
#: on a module that can start one and is in no row, and on a module that imports a
#: row's module without being one of its `callers`.
PROCESS_USES: tuple[ProcessUse, ...] = (
    ProcessUse(
        command="scan",
        trigger="`--diff REF`, or `diff` in `.agent-audit-kit.yml`",
        flag="--diff",
        starts="git `diff`, `ls-files` and `cat-file`, through the hardened command line",
        repo_settable=True,
        modules=("agent_audit_kit/diff.py", "agent_audit_kit/_safe_git.py"),
        callers=("agent_audit_kit/commands/_config_change.py", "agent_audit_kit/commands/scan.py"),
    ),
    ProcessUse(
        command="evidence create",
        trigger="Always, when PATH is inside a git repository",
        flag="",
        starts="git `rev-parse` and `status`, through the hardened command line",
        repo_settable=True,
        modules=("agent_audit_kit/evidence.py", "agent_audit_kit/_safe_git.py"),
        callers=("agent_audit_kit/commands/evidence.py",),
    ),
    ProcessUse(
        command="suggest",
        trigger="`--auto-pr`",
        flag="--auto-pr",
        starts=(
            "git `checkout`, `add`, `commit` and `push` in your own repository, with its filters and hooks "
            "(only `core.fsmonitor` off), and `gh pr create`"
        ),
        repo_settable=False,
        modules=("agent_audit_kit/autopr.py", "agent_audit_kit/_safe_git.py"),
        callers=("agent_audit_kit/cli.py",),
    ),
    ProcessUse(
        command="scan",
        trigger="`--advisories`",
        flag="--advisories",
        starts="`gh api`, once per CRITICAL finding, to open a private security advisory",
        repo_settable=False,
        modules=("agent_audit_kit/advisories.py",),
        callers=("agent_audit_kit/commands/scan.py",),
    ),
    ProcessUse(
        command="scan",
        trigger="`--live`",
        flag="--live",
        starts=(
            "each stdio MCP server the configs name that you approve (`--yes` approves them all), by the "
            "command line its config gives"
        ),
        repo_settable=False,
        modules=("agent_audit_kit/mcp_wire/process.py",),
        callers=("agent_audit_kit/live/stdio.py", "agent_audit_kit/proxy/stdio_proxy.py"),
        also=("pin", "verify"),
    ),
    ProcessUse(
        command="proxy",
        trigger="`--stdio`",
        flag="--stdio",
        starts="the server command line you give after `--`",
        repo_settable=False,
        modules=("agent_audit_kit/mcp_wire/process.py",),
        callers=("agent_audit_kit/live/stdio.py", "agent_audit_kit/proxy/stdio_proxy.py"),
    ),
)


def uses_for(command: str) -> list[ProcessUse]:
    """The rows that apply to `command`, its own and those that list it in `also`."""
    return [row for row in PROCESS_USES if row.command == command or command in row.also]


def null_device(os_name: str) -> str:
    """The null device `core.hooksPath` names on `os_name` (`os.name`)."""
    return NULL_DEVICE[os_name]


def git_prefix(
    drivers: list[str] | tuple[str, ...], hooks: list[str] | tuple[str, ...], os_name: str,
) -> list[str]:
    """The options before the subcommand, for a repository whose configuration names
    `drivers` and `hooks`."""
    argv = [*GIT_LEAD, "-c", f"core.hooksPath={null_device(os_name)}"]
    variables = dict(GIT_CONFIG_ENV)
    settings = [(f"filter.{driver}.{key}", value) for driver in sorted(drivers) for key, value in GIT_FILTER_SETTINGS]
    settings += [(f"hook.{hook}.{GIT_HOOK_SETTING[0]}", GIT_HOOK_SETTING[1]) for hook in sorted(hooks)]
    for name, value in settings:
        argv += ["-c", f"{name}={value}"] if "=" not in name else [f"--config-env={name}={variables[value]}"]
    return argv


# ---- the page ----


def _cell(text: str) -> str:
    """One table cell: no pipe (it would split the cell) and no line break."""
    if "|" in text:
        raise ValueError(f"a runs-nothing field holds a pipe, which would split its table cell: {text}")
    return " ".join(text.split())


def render_covered() -> str:
    """The page's table of the command lines the test runs."""
    head = ["| Command line | Git it may run | Notes |", "|---|---|---|"]
    rows = []
    for row in COVERED:
        line = " ".join("PATH" if arg == "{root}" else arg.replace("{root}/", "PATH/").replace("{out}/", "OUT/")
                        for arg in row.args)
        git = ", ".join(f"`{sub}`" for sub in row.git) or "None"
        rows.append(f"| `aak {line}` | {git} | {_cell(row.notes)} |")
    return "\n".join(head + rows)


def render_payloads() -> str:
    """The page's list of what the hostile repository plants."""
    head = ["| Planted | Would run on |", "|---|---|"]
    rows = [f"| {_cell(row.planted)} | {_cell(row.runs_when)} |" for row in PAYLOADS]
    return "\n".join(head + rows)


def render_git() -> str:
    """The page's list of the git command line, option by option."""
    variables = ", ".join(f"`{name}={value}`" for name, value in GIT_ENV)
    settings = " ".join(f"`-c filter.<driver>.{key}={value}`" for key, value in GIT_FILTER_SETTINGS)
    forms = "; ".join(f"`{name}` holds `{value}`" if value else f"`{name}` is empty" for value, name in GIT_CONFIG_ENV)
    lines = [
        f"- It opens with `{' '.join(GIT_LEAD)}` (no fsmonitor command) and `-c core.hooksPath=` the null "
        f"device ({', '.join(f'`{dev}`' for dev in NULL_DEVICE.values())}), where no hook is found.",
        f"- Then, for each filter driver git's configuration names, in name order: {settings}. A driver whose "
        f"name holds `=` gets `--config-env=filter.<driver>.<key>=<variable>` instead ({forms}).",
        f"- Then `-c hook.<name>.{'='.join(GIT_HOOK_SETTING)}` for each hook the configuration defines, the same way.",
    ]
    for sub, options in GIT_SUBCOMMAND_OPTIONS.items():
        lines.append(f"- `git {sub}` is followed by {' '.join(f'`{opt}`' for opt in options)}.")
    lines += [
        f"- Nothing after the subcommand may be {', '.join(f'`{opt}`' for opt in GIT_FORBIDDEN)}.",
        f"- Its environment holds {variables}, and `{GIT_NO_PROTOCOL[0]}` set to a random value, so no transport matches.",
        f"- Before each, the filter drivers and hooks are read with `{' '.join(GIT_CONFIG_READ)}`, which runs no "
        "program. If that read fails, the command is not run.",
    ]
    return "\n".join(lines)


def render_commands(command_network: dict[str, str]) -> str:
    """The page's table of every command: what it starts, when it connects, and whether the test runs it.

    Args:
        command_network: `network_surfaces.COMMAND_NETWORK`, the Network cell of each command.
    """
    head = ["| Command | Starts a program | Connects | Run by the test |", "|---|---|---|---|"]
    rows = []
    for command in sorted(command_network):
        uses = uses_for(command)
        starts = "; ".join(f"{row.trigger}: {row.starts}" for row in uses) or "No"
        tested = ", ".join(f"`aak {row.name}`" for row in COVERED if row.args[: len(command.split())]
                           == tuple(command.split()))
        rows.append(
            f"| `aak {command}` | {_cell(starts)} | {_cell(command_network[command])} | {tested or 'No'} |"
        )
    return "\n".join(head + rows)
