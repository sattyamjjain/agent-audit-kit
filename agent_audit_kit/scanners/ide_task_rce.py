"""VS Code IDE task / launch folder-open RCE scanner (AAK-IDE-TASK-001..004).

`.vscode/tasks.json` and `.vscode/launch.json` are agent-adjacent config the
scanner did not read before today: `.vscode/mcp.json` was covered, the task
surface was not. The keyv npm worm (2025) spread by shipping a task with
`runOptions.runOn: folderOpen`, which executes the moment a victim opens the
repository — before any interaction and before the workspace-trust prompt.

Detections:
- AAK-IDE-TASK-001: a task that auto-runs on `folderOpen` (HIGH; CRITICAL when
  the command is a shell, an interpreter, or a network fetch).
- AAK-IDE-TASK-002: a task whose command/args reach a shell — pipe-to-shell, an
  interpreter invoked on a repo-local script path, or a `${...}`/interpolated
  variable spliced into a shell string (reuses the shared INTERPOLATION_RE).
- AAK-IDE-TASK-003: a `launch.json` configuration whose `preLaunchTask` points at
  a task flagged by 001/002 — one finding naming both files.
- AAK-IDE-TASK-004: the file could not be parsed even after stripping JSONC
  comments and trailing commas (LOW, informational — an unparseable config is
  exactly where an auto-run task would hide).

These files are JSONC (VS Code permits comments and trailing commas), so a plain
`json.loads` raises on real-world files. They are read with `_helpers.loads_jsonc`,
the reader the MCP config scanners share, which strips comments and trailing
commas outside strings, so a `//` inside a URL survives.
"""

from __future__ import annotations

import json
import re
from dataclasses import replace
from pathlib import Path
from typing import Iterable

from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.scanners._helpers import (
    CONFIG_MAX_BYTES,
    INTERPOLATION_RE,
    find_line_numbers,
    in_skip_dir,
    loads_jsonc,
    make_finding,
    placed,
    read_text_capped,
    relative_posix,
)

_VSCODE_DIR = ".vscode"

# A command is a shell / interpreter / network fetch — escalates a folderOpen
# auto-run (AAK-IDE-TASK-001) from HIGH to CRITICAL.
_SHELL_CMD_RE = re.compile(
    r"\b(?:sh|bash|zsh|dash|ksh|fish|cmd|cmd\.exe|powershell|powershell\.exe|pwsh)\b",
    re.IGNORECASE,
)
_INTERPRETER_RE = re.compile(
    r"\b(?:python[23]?|node|deno|bun|ruby|perl|php|osascript|npx|uvx|pipx)\b",
    re.IGNORECASE,
)
_NET_FETCH_RE = re.compile(
    r"\b(?:curl|wget|iwr|invoke-webrequest|invoke-expression|iex)\b",
    re.IGNORECASE,
)

# AAK-IDE-TASK-002 shell-reaching shapes.
_PIPE_TO_SHELL_RE = re.compile(
    r"\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|fish|pwsh|powershell)\b",
    re.IGNORECASE,
)
# An interpreter invoked on a script path inside the repo, e.g. `python ./x.py`,
# `node scripts/setup.js`, `bash ./install.sh`. The path is read lazily up to a
# `[\w-]\.<ext>`: written `\.?[\w./\\-]*[\w-]+\.<ext>`, every split of a long
# path with no such extension was tried, so the time grew with the square of the
# path. Both forms match the same commands.
_INTERP_REPO_PATH_RE = re.compile(
    r"\b(?:python[23]?|node|deno|bun|ruby|perl|php|bash|sh|zsh)\b\s+"
    r"[\w./\\-]*?[\w-]\.(?:py|js|cjs|mjs|ts|rb|pl|php|sh|bash|zsh|ps1)\b",
    re.IGNORECASE,
)

# The VS Code variables that stand for a workspace folder: `${workspaceFolder}`,
# scoped `${workspaceFolder:api}` in a multi-root workspace, the deprecated
# `${workspaceRoot}` and `${fileWorkspaceFolder}`. VS Code replaces each with
# the folder's path before the task runs, so `bash ${workspaceFolder}/x.sh`
# runs the repo's own `./x.sh`. The path class cannot start with `$` or `{`,
# so the interpreter-on-a-repo-script shape never saw one, and the
# preLaunchTask chain (AAK-IDE-TASK-003) went silent with it. Other variables
# (`${userHome}`, `${env:HOME}`) point outside the workspace and are left as
# they are. The scope class excludes both braces, so an unclosed
# `${workspaceFolder:` reads only to the next brace and a crafted run of them
# stays linear, as `_helpers._VSCODE_VARIABLE_RE` does.
_WORKSPACE_FOLDER_RE = re.compile(
    r"\$\{(?:workspaceFolder(?::[^{}]*)?|workspaceRoot|fileWorkspaceFolder)\}"
)


def _workspace_relative(command: str) -> str:
    """``command`` with each workspace-folder variable written as ``.``, the
    folder a task's relative path starts from, for the repo-script check."""
    return _WORKSPACE_FOLDER_RE.sub(".", command)


def _finding(
    rule_id: str,
    file_path: str,
    evidence: str,
    line_number: int | None = None,
    severity: Severity | None = None,
) -> Finding:
    """``_helpers.make_finding`` with an optional severity override.

    AAK-IDE-TASK-001 is HIGH by default and escalates to CRITICAL when the
    auto-run command is a shell / interpreter / network fetch, so the finding's
    severity can differ from the rule's registered default. Every other field
    comes from ``make_finding``: this used to copy the registry field by field
    and missed ``owasp_ast_references``, which a field-by-field copy always
    risks.
    """
    finding = make_finding(rule_id, file_path, evidence, line_number)
    if severity is not None:
        finding = replace(finding, severity=severity)
    return finding


def _flatten_strings(value: object) -> list[str]:
    """Flatten a command/args value (string, platform dict, or list) to strings.

    VS Code allows `command` as a string or a platform object
    (`{"windows": ..., "linux": ...}`), and `args` as strings or
    `{"value": ..., "quoting": ...}` objects.

    The strings come out depth first in document order, as they did when this
    recursed, one frame per level: a task nested past the recursion limit,
    which JSON's parser reads on Python 3.12 and later (about 10,000 levels),
    took the whole scanner down. The walk keeps its own stack.
    """
    out: list[str] = []
    stack: list[object] = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            out.append(node)
        elif isinstance(node, dict):
            stack.extend(reversed(node.values()))
        elif isinstance(node, list):
            stack.extend(reversed(node))
    return out


def _anchor(task: dict) -> str:
    """What a task's findings are placed by: its label, else its command line."""
    label = task.get("label")
    if isinstance(label, str) and label:
        return label
    joined = " ".join(_flatten_strings(task.get("command")) + _flatten_strings(task.get("args")))
    return joined.strip()[:60]


def _iter_config_files(project_root: Path, name: str) -> Iterable[Path]:
    for path in project_root.rglob(name):
        if path.parent.name != _VSCODE_DIR:
            continue
        if in_skip_dir(path, project_root):
            continue
        if path.is_file():
            yield path


def _parse(path: Path, rel: str) -> tuple[object | None, Finding | None]:
    """Return (data, None) on success, or (None, parse-failure finding)."""
    try:
        raw = read_text_capped(path, CONFIG_MAX_BYTES, errors="replace")
    except OSError:
        return None, None
    try:
        return loads_jsonc(raw, path), None
    except (json.JSONDecodeError, ValueError) as exc:
        return None, _finding(
            "AAK-IDE-TASK-004",
            rel,
            f"could not parse as JSON/JSONC even after stripping comments: {exc}",
            line_number=1,
        )


def _command_is_critical(task: dict, joined: str) -> bool:
    """A folderOpen auto-run is critical if it reaches a shell/interpreter/fetch."""
    if str(task.get("type", "")).lower() == "shell":
        return True
    return bool(
        _SHELL_CMD_RE.search(joined)
        or _INTERPRETER_RE.search(joined)
        or _NET_FETCH_RE.search(joined)
    )


def _scan_tasks(path: Path, rel: str) -> tuple[list[Finding], set[str]]:
    """Scan a tasks.json; return (findings, labels flagged by 001/002)."""
    data, parse_fail = _parse(path, rel)
    if parse_fail is not None:
        return [parse_fail], set()
    if not isinstance(data, dict):
        return [], set()
    raw = path.read_text(encoding="utf-8", errors="replace")
    unplaced: list[tuple[Finding, str]] = []
    flagged: set[str] = set()
    tasks = data.get("tasks")
    if not isinstance(tasks, list):
        return [], set()
    for task in tasks:
        if not isinstance(task, dict):
            continue
        label = task.get("label")
        label_str = label if isinstance(label, str) else ""
        joined = " ".join(
            _flatten_strings(task.get("command")) + _flatten_strings(task.get("args"))
        ).strip()
        anchor = _anchor(task)

        run_on = ""
        run_options = task.get("runOptions")
        if isinstance(run_options, dict):
            run_on = str(run_options.get("runOn", "")).lower()

        if run_on == "folderopen":
            critical = _command_is_critical(task, joined)
            sev = Severity.CRITICAL if critical else Severity.HIGH
            why = (
                "runs a shell/interpreter/network command"
                if critical
                else "runs on folder open"
            )
            unplaced.append((
                _finding(
                    "AAK-IDE-TASK-001",
                    rel,
                    f"task {label_str or '(unlabelled)'!r} auto-executes on folderOpen "
                    f"and {why}: {joined!r}",
                    severity=sev,
                ),
                anchor,
            ))
            if label_str:
                flagged.add(label_str)

        if joined and (
            _PIPE_TO_SHELL_RE.search(joined)
            or _INTERP_REPO_PATH_RE.search(_workspace_relative(joined))
            or INTERPOLATION_RE.search(joined)
        ):
            unplaced.append((
                _finding(
                    "AAK-IDE-TASK-002",
                    rel,
                    f"task {label_str or '(unlabelled)'!r} command/args reach a shell: "
                    f"{joined!r}",
                ),
                anchor,
            ))
            if label_str:
                flagged.add(label_str)

    # Every reported task's line in one pass over the file, not one search of it per
    # task: a quiet task is never looked up. A task with nothing to place it by goes
    # on the first line, as before.
    lines = find_line_numbers(raw, (anchor for _, anchor in unplaced if anchor))
    for finding, anchor in unplaced:
        finding.line_number = lines[anchor] if anchor else 1
    return [finding for finding, _ in unplaced], flagged


def _scan_launch(
    path: Path, rel: str, tasks_rel: str | None, flagged: set[str]
) -> list[Finding]:
    data, parse_fail = _parse(path, rel)
    if parse_fail is not None:
        return [parse_fail]
    if not isinstance(data, dict):
        return []
    raw = path.read_text(encoding="utf-8", errors="replace")
    findings: list[Finding] = []
    configs = data.get("configurations")
    if not isinstance(configs, list):
        return []
    unplaced: list[tuple[Finding, str]] = []
    for cfg in configs:
        if not isinstance(cfg, dict):
            continue
        pre = cfg.get("preLaunchTask")
        if isinstance(pre, str) and pre in flagged:
            name = cfg.get("name")
            name_str = name if isinstance(name, str) else "(unnamed)"
            where = f" (flagged in {tasks_rel})" if tasks_rel else ""
            unplaced.append((
                _finding(
                    "AAK-IDE-TASK-003",
                    rel,
                    f"launch config {name_str!r} preLaunchTask {pre!r} chains to a "
                    f"flagged auto-exec task{where}",
                ),
                pre,
            ))
    # Every chained task's line in one pass over the file, not one search of it per config.
    for finding in placed(raw, unplaced):
        finding.line_number = finding.line_number or 1  # not found: the file's first line
        findings.append(finding)
    return findings


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    findings: list[Finding] = []
    scanned: set[str] = set()

    # Flagged task labels per .vscode dir, so a launch.json's preLaunchTask can be
    # tied back to the tasks.json in the same folder (AAK-IDE-TASK-003).
    flagged_by_dir: dict[Path, tuple[str, set[str]]] = {}

    for tf in _iter_config_files(project_root, "tasks.json"):
        rel = relative_posix(tf, project_root)
        scanned.add(rel)
        task_findings, labels = _scan_tasks(tf, rel)
        findings.extend(task_findings)
        flagged_by_dir[tf.parent] = (rel, labels)

    for lf in _iter_config_files(project_root, "launch.json"):
        rel = relative_posix(lf, project_root)
        scanned.add(rel)
        tasks_rel, labels = flagged_by_dir.get(lf.parent, (None, set()))
        findings.extend(_scan_launch(lf, rel, tasks_rel, labels))

    return findings, scanned
