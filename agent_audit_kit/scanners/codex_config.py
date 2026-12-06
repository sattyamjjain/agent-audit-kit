"""Codex `config.toml`: settings that take away the approval prompt, the sandbox, or its network fence.

Codex reads `approval_policy`, `sandbox_mode`, `default_permissions` and
`[sandbox_workspace_write]` from the user's `$CODEX_HOME/config.toml`, from a
profile file `$CODEX_HOME/<name>.config.toml` that `--profile` layers on top, and
from a project's `.codex/config.toml` once the user trusts the project. Before
this module the only Codex key AAK parsed was the model provider (AAK-TRUST-009),
and `agent_trust_surface` matched `approval_mode`, a key Codex does not have, so
a repository that turned approvals and the sandbox off scanned clean.

- AAK-CODEX-001: `approval_policy = "never"`.
- AAK-CODEX-002: `sandbox_mode = "danger-full-access"`, or the built-in
  `default_permissions = ":danger-full-access"` profile; the evidence says when the
  same scope also never asks.
- AAK-CODEX-003: `sandbox_workspace_write.network_access = true` where the mode
  that applies is `workspace-write` or unset.

What is read, and what is not, follows Codex's own pages (read 2026-12-06): its
config reference says Codex ignores `profile`, `profiles`, `model_provider`,
`model_providers`, `openai_base_url` and `notify` in a project-local file, so a
`[profiles.<name>]` table is judged only in the user's files, where Codex before
0.134.0 read it for `--profile` (the reference now documents only profile files,
and says nothing either way about the table). Its subagent page says a custom
agent file (`.codex/agents/*.toml`) "can't override" the parent session's
permissions, provider and MCP servers, so an agent file's `sandbox_mode` or
`approval_policy` changes nothing and is not read. `[mcp_servers]` is the MCP
readers' (`_mcp_dialects`' `codex-toml` dialect); `notify` and the hook tables are
left to the readers that judge commands a settings file runs.

The user's own config is reported one level lower, with a note, as AAK-TRUST-009
reports its provider: the user may have chosen it, and it reaches every project on
the machine rather than arriving with one repository.
"""

from __future__ import annotations

import dataclasses
import re
from pathlib import Path
from typing import Any

from agent_audit_kit import surfaces
from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.scanners._helpers import (
    CONFIG_MAX_BYTES,
    _toml_string_end,
    line_at,
    loads_toml,
    make_finding,
    read_text_capped,
)

_APPROVAL_RULE = "AAK-CODEX-001"
_SANDBOX_RULE = "AAK-CODEX-002"
_NETWORK_RULE = "AAK-CODEX-003"

_NEVER = "never"
_FULL_ACCESS = "danger-full-access"
_FULL_ACCESS_PROFILE = ":danger-full-access"
_WORKSPACE_WRITE = "workspace-write"

#: The user's own config, one level below the rule's severity (`tests/test_findings_match_registry.py`).
_USER_SEVERITY = {Severity.HIGH: Severity.MEDIUM, Severity.MEDIUM: Severity.LOW}
_USER_NOTE = "; this is your user config, so you may have set it on purpose"
_PROJECT_NOTE = " for everyone who trusts this project"

# ---- Where a key is written --------------------------------------------------------
#
# A finding goes on the line of the key it reports, which can be the first line
# holding the key's name only by luck: a comment, a profile table or an agent's
# instructions can name it first. So the file is read once, key by key, with the
# table each key sits in: `[profiles.ci]` then `approval_policy = ...` is
# `profiles.ci.approval_policy`, as is the dotted key written at the top level. A
# value is skipped to its end with the parse helpers' own string reader, so a key
# inside a multi-line string or a multi-line array is no key.

_BARE_PART = r"[A-Za-z0-9_-]+"
_QUOTED_PART = r'"(?:[^"\\\n]|\\.)*"' + r"|'[^'\n]*'"
_PART = rf"(?:{_BARE_PART}|{_QUOTED_PART})"
_DOTTED = rf"{_PART}(?:[ \t]*\.[ \t]*{_PART})*"
_KEY_RE = re.compile(rf"[ \t]*({_DOTTED})[ \t]*=")
_HEADER_RE = re.compile(rf"[ \t]*(\[\[?)[ \t]*({_DOTTED})[ \t]*\]")
_PART_RE = re.compile(_PART)
# What can end a value, or start something that must be skipped whole.
_VALUE_STOP_RE = re.compile(r"[\[\]{}\"'#\n]")


def _parts(dotted: str) -> tuple[str, ...]:
    """A dotted key's parts, a quoted part without its quotes (escapes are left as written)."""
    return tuple(p[1:-1] if p[0] in "\"'" else p for p in _PART_RE.findall(dotted))


def _value_end(text: str, at: int) -> int:
    """The offset of the newline that ends the value starting at `at` (or the text's end).

    Strings are skipped whole, a comment to its line's end, and a newline inside an
    array or an inline table does not end the value. Linear: the cursor only moves on.
    """
    depth, pos, n = 0, at, len(text)
    while pos < n:
        m = _VALUE_STOP_RE.search(text, pos)
        if m is None:
            return n
        char, where = m.group(), m.start()
        if char in "\"'":
            pos, _spans_lines = _toml_string_end(text, where)
            continue
        if char == "#":
            newline = text.find("\n", where)
            pos = n if newline < 0 else newline
            continue
        if char == "\n":
            if depth == 0:
                return where
        elif char in "[{":
            depth += 1
        else:
            depth = max(0, depth - 1)
        pos = where + 1
    return n


def _key_lines(text: str) -> dict[tuple[str, ...], int]:
    """The line of every key and table header, by its full dotted path (first one wins).

    The keys of an array of tables (`[[x]]`) are left out: no rule here reads one.
    """
    lines: dict[tuple[str, ...], int] = {}
    table: tuple[str, ...] | None = ()
    pos, n = 0, len(text)
    while pos < n:
        newline = text.find("\n", pos)
        line_end = n if newline < 0 else newline
        header = _HEADER_RE.match(text, pos, line_end)
        if header is not None:
            table = _parts(header.group(2)) if header.group(1) == "[" else None
            if table is not None:
                lines.setdefault(table, line_at(text, pos))
            pos = line_end + 1
            continue
        key = _KEY_RE.match(text, pos, line_end)
        if key is None:
            pos = line_end + 1
            continue
        if table is not None:
            lines.setdefault(table + _parts(key.group(1)), line_at(text, pos))
        pos = _value_end(text, key.end()) + 1
    return lines


def _line(lines: dict[tuple[str, ...], int], key: tuple[str, ...]) -> int | None:
    """The line of `key`, else of the nearest table or key above it that is written."""
    for size in range(len(key), 0, -1):
        found = lines.get(key[:size])
        if found is not None:
            return found
    return None


# ---- What each scope sets ------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class _Scope:
    """The top level of a file, or one legacy `[profiles.<name>]` table in a user file.

    Attributes:
        prefix: The key path of the scope (`()` or `("profiles", name)`).
        values: The scope's own table.
        parent: The file's top level for a profile (whose values a profile inherits), else None.
    """

    prefix: tuple[str, ...]
    values: dict[str, Any]
    parent: dict[str, Any] | None = None

    def own(self, key: str) -> Any:
        return self.values.get(key)

    def applies(self, key: str) -> Any:
        """The value that holds in this scope: its own, else the file's."""
        if key in self.values or self.parent is None:
            return self.values.get(key)
        return self.parent.get(key)

    @property
    def where(self) -> str:
        return f" in [profiles.{self.prefix[1][:100]}]" if self.prefix else ""


def _scopes(config: dict[str, Any], is_user_file: bool) -> list[_Scope]:
    scopes = [_Scope((), config)]
    profiles = config.get("profiles")
    if is_user_file and isinstance(profiles, dict):
        scopes.extend(
            _Scope(("profiles", str(name)), table, config)
            for name, table in profiles.items() if isinstance(table, dict)
        )
    return scopes


def _network_access(scope: _Scope) -> bool:
    table = scope.own("sandbox_workspace_write")
    return isinstance(table, dict) and table.get("network_access") is True


def _scope_findings(scope: _Scope, rel_path: str, note: str) -> list[tuple[Finding, tuple[str, ...]]]:
    """The findings one scope's own keys make, each with the key path it is placed by."""
    found: list[tuple[Finding, tuple[str, ...]]] = []
    if scope.own("approval_policy") == _NEVER:
        found.append((make_finding(
            _APPROVAL_RULE, rel_path,
            f'{rel_path}: approval_policy is "never"{scope.where}, so Codex runs commands '
            f"without asking{note}",
        ), (*scope.prefix, "approval_policy")))
    never_asks = scope.applies("approval_policy") == _NEVER
    also = '; approval_policy is "never" too, so nothing asks before they run' if never_asks else ""
    for key, value in (("sandbox_mode", _FULL_ACCESS), ("default_permissions", _FULL_ACCESS_PROFILE)):
        if scope.own(key) == value:
            found.append((make_finding(
                _SANDBOX_RULE, rel_path,
                f'{rel_path}: {key} is "{value}"{scope.where}, so the commands Codex runs have no '
                f"filesystem or network sandbox{also}{note}",
            ), (*scope.prefix, key)))
    mode = scope.applies("sandbox_mode")
    if _network_access(scope) and mode in (_WORKSPACE_WRITE, None):
        stated = f'sandbox_mode "{_WORKSPACE_WRITE}"' if mode else "no sandbox_mode set"
        found.append((make_finding(
            _NETWORK_RULE, rel_path,
            f"{rel_path}: [sandbox_workspace_write] network_access is true{scope.where} with {stated}, "
            f"so commands in the sandbox can reach the network{note}",
        ), (*scope.prefix, "sandbox_workspace_write", "network_access")))
    return found


def _file_findings(path: Path, rel_path: str, is_user_file: bool) -> list[Finding] | None:
    """The findings of one config file, or None when it is not read (over the cap, unparsable).

    The file's keys are located only when a finding needs a line, in one pass.
    """
    try:
        text = read_text_capped(path, CONFIG_MAX_BYTES, errors="replace")
        config = loads_toml(text, path)
    except (OSError, ValueError):  # TOMLDecodeError and RefusedTOML are ValueErrors
        return None
    note = _USER_NOTE if is_user_file else _PROJECT_NOTE
    unplaced = [item for scope in _scopes(config, is_user_file) for item in _scope_findings(scope, rel_path, note)]
    if not unplaced:
        return []
    lines = _key_lines(text)
    findings: list[Finding] = []
    for finding, key in unplaced:
        finding.line_number = _line(lines, key)
        if is_user_file:
            finding = dataclasses.replace(finding, severity=_USER_SEVERITY[finding.severity])
        findings.append(finding)
    return findings


def _config_files(
    project_root: Path, include_user_config: bool, surface_scope: str = "project",
) -> list[tuple[Path, str, bool]]:
    """(path, path as reported, is the user's own) for every Codex config to read.

    The project's file from the surface table's project rows, then, under
    `include_user_config`, the user's `config.toml` and profile files; under
    `surface_scope="machine"` the user's alone. A `CODEX_HOME` that is the
    project's own `.codex` is read once, as the project's.
    """
    project, user, _system = surfaces.scope_reach(include_user_config, surface_scope)
    found = [
        (loc.path, loc.display, False) for loc in surfaces.root_files(project_root, readers="codex_config")
    ] if project else []
    if user:
        local = {path.resolve() for path, _display, _user in found}
        located = surfaces.host_files(kinds=("settings",), readers="codex_config")
        found.extend((loc.path, loc.display, True) for loc in located if loc.path.resolve() not in local)
    return found


def scan(
    project_root: Path, include_user_config: bool = False, surface_scope: str = "project",
) -> tuple[list[Finding], set[str]]:
    """AAK-CODEX-001, -002 and -003 on the project's Codex config and, under
    `include_user_config`, the user's.

    Args:
        project_root: The project root.
        include_user_config: Also read `$CODEX_HOME/config.toml` and the profile files beside it.
        surface_scope: `machine` reads the user's files alone.

    Returns:
        The findings, and the files read (relative to the root, or absolute in POSIX form).
    """
    findings: list[Finding] = []
    scanned: set[str] = set()
    for path, display, is_user_file in _config_files(project_root, include_user_config, surface_scope):
        found = _file_findings(path, display, is_user_file)
        if found is None:
            continue
        scanned.add(display)
        findings.extend(found)
    return findings, scanned
