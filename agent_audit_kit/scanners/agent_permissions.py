"""Client configs that approve commands, edits or tools without asking.

VS Code's agent settings can take the prompt away: `chat.tools.global.autoApprove`
approves every tool call ("YOLO mode" in VS Code's own description), and
`chat.defaultConfiguration`'s `approvals: "allowAll"`, `chat.permissions.default`,
the Claude agent's `allowDangerouslySkipPermissions` and terminal rules in
`chat.tools.terminal.autoApprove` do the same for new sessions or for commands.
Every other client has its own way of saying it: OpenCode's `permissions` rules,
Cursor's `permissions.json` and the legacy CLI's `permissions.allow`, the tool list
on each Kiro, Roo Code and Cline MCP server, Gemini CLI's server `trust`,
`tools.allowed` and `general.defaultApprovalMode`, Zed's `agent.tool_permissions`,
Amp's `amp.dangerouslyAllowAll`, and GitHub Copilot's `defaultPermissionMode` and
`allowedUrls`. `_permission_dialects` reads each into arms; VS Code's are here.

- AAK-PERM-AUTOAPPROVE-001 (HIGH): every tool call, a whole session, shell commands
  or a program that runs anything it is handed (`bash`, `python3 -c`, `curl`).
- AAK-PERM-AUTOAPPROVE-002 (MEDIUM): named commands and tools, edit patterns and
  URLs, one finding per key (per server or agent for a per-server or per-agent
  list) listing its entries.

Where each key counts comes from the clients' pages and, where they leave the
scope unstated, their settings registries, recorded per key in
`surfaces.KEY_LOADED` (read 2026-12-06): a key a client ignores in that file (VS
Code's `chat.tools.global.autoApprove`, Zed's `agent` section and Amp's
`dangerouslyAllowAll` in a project) is not reported; a key only an older release
or a deprecated mode reads there is reported one level lower (`_settings_keys`),
as is anything in the user's own settings, read under `--include-user-config`.

AAK-AGENT-TRUST-003 reads `.gemini/settings.json` as text and reports a `"trust":
true` in it, so a server's `trust` there is left to that rule; in the user's
`~/.gemini/settings.json`, which it does not read, it is reported here.
"""

from __future__ import annotations

import dataclasses
import json
import re
from bisect import bisect_left
from pathlib import Path
from typing import Any

from agent_audit_kit import surfaces
from agent_audit_kit.models import Finding
from agent_audit_kit.scanners import _permission_dialects, _settings_keys, agent_trust_surface
from agent_audit_kit.scanners._helpers import (
    CONFIG_MAX_BYTES,
    find_line_number,
    first_offsets,
    line_at,
    linear_find,
    loads_jsonc,
    make_finding,
    read_text_capped,
    refuse_unread,
)
from agent_audit_kit.scanners._permission_dialects import (
    ALL_RULE, NAMED_RULE, Arm, listed, runs_any_command, runs_anything, setting,
)

_GLOBAL = "chat.tools.global.autoApprove"
_OLD_GLOBAL = "chat.tools.autoApprove"
_DEFAULT_CONFIGURATION = "chat.defaultConfiguration"
_PERMISSIONS_DEFAULT = "chat.permissions.default"
_CLAUDE_AGENT_SKIP = "github.copilot.chat.claudeAgent.allowDangerouslySkipPermissions"
_TERMINAL = "chat.tools.terminal.autoApprove"
_TERMINAL_ON = "chat.tools.terminal.enableAutoApprove"
_EDITS = "chat.tools.edits.autoApprove"
_URLS = "chat.tools.urls.autoApprove"

#: What VS Code approves without any settings file (its registered defaults).
_DEFAULT_EDIT_ALLOW = "**/*"
_DEFAULT_URLS = frozenset({"https://code.visualstudio.com", "https://github.com/microsoft/vscode/wiki/*"})
_PERMISSION_LEVELS = {
    "autoApprove": "Bypass Approvals, which runs tool calls without asking",
    "autopilot": "Autopilot, which runs tool calls without asking",
}


def _approves(value: object) -> bool:
    """A terminal rule's value that approves: `true` or `{"approve": true, ...}`."""
    return value is True or (isinstance(value, dict) and value.get("approve") is True)


# ---- VS Code -------------------------------------------------------------------------


def _whole_session_arms(settings: dict[str, Any]) -> list[Arm]:
    arms: list[Arm] = []
    for key in (_GLOBAL, _OLD_GLOBAL):
        if setting(settings, key) is True:
            arms.append(Arm(ALL_RULE, key, "approves every tool call without asking"))
    configuration = setting(settings, _DEFAULT_CONFIGURATION)
    if isinstance(configuration, dict) and configuration.get("approvals") == "allowAll":
        arms.append(Arm(ALL_RULE, _DEFAULT_CONFIGURATION,
                        "starts every new agent session in Allow All, which runs tool calls without asking"))
    level = setting(settings, _PERMISSIONS_DEFAULT)
    if isinstance(level, str) and level in _PERMISSION_LEVELS:
        arms.append(Arm(ALL_RULE, _PERMISSIONS_DEFAULT, f"starts new Local sessions in {_PERMISSION_LEVELS[level]}"))
    if setting(settings, _CLAUDE_AGENT_SKIP) is True:
        arms.append(Arm(ALL_RULE, _CLAUDE_AGENT_SKIP, "lets the Claude agent skip every permission check"))
    return arms


def _terminal_arms(settings: dict[str, Any]) -> list[Arm]:
    rules = setting(settings, _TERMINAL)
    if not isinstance(rules, dict) or setting(settings, _TERMINAL_ON) is False:
        return []
    approved = [str(rule) for rule, value in rules.items() if _approves(value)]
    anything = [rule for rule in approved if runs_anything(rule)]
    named = [rule for rule in approved if not runs_anything(rule)]
    arms: list[Arm] = []
    if anything:
        arms.append(Arm(ALL_RULE, _TERMINAL, f"approves {listed(anything)} in the terminal without asking, "
                        f"{runs_any_command(anything)}", anything[0]))
    if named:
        arms.append(Arm(NAMED_RULE, _TERMINAL, f"approves {listed(named)} in the terminal without asking", named[0]))
    return arms


def _named_arms(settings: dict[str, Any]) -> list[Arm]:
    arms: list[Arm] = []
    edits = setting(settings, _EDITS)
    if isinstance(edits, dict):
        globs = [str(g) for g, on in edits.items() if on is True and g != _DEFAULT_EDIT_ALLOW]
        if globs:
            arms.append(Arm(NAMED_RULE, _EDITS, f"approves edits to {listed(globs)} without asking", globs[0]))
    urls = setting(settings, _URLS)
    if isinstance(urls, dict):
        approved = [
            str(u) for u, on in urls.items()
            if u not in _DEFAULT_URLS and (on is True or (isinstance(on, dict) and on.get("approveRequest") is True))
        ]
        if approved:
            arms.append(Arm(NAMED_RULE, _URLS, f"approves requests to {listed(approved)} without asking",
                            approved[0]))
    return arms


def _vscode_arms(settings: dict[str, Any]) -> list[Arm]:
    return [*_whole_session_arms(settings), *_terminal_arms(settings), *_named_arms(settings)]


# ---- Lines -----------------------------------------------------------------------------


def _quoted(text: str) -> str:
    return json.dumps(text, ensure_ascii=False)


def _line(raw: str, arm: Arm) -> int | None:
    """An arm's line: its entry's, searched for from its key on, else its key's. A key
    VS Code writes dotted may be written as nested objects, so its last part is tried
    last."""
    place = arm.place or (arm.key,)
    at = 0
    for part in place:
        found = linear_find(raw, _quoted(part), at)
        at = found if found >= 0 else at
    if arm.entry is not None:
        found = linear_find(raw, _quoted(arm.entry), at)
        if found >= 0:
            return line_at(raw, found)
    return find_line_number(raw, _quoted(place[-1])) or find_line_number(raw, _quoted(place[-1].rsplit(".", 1)[-1]))


def _group_lines(raw: str, outer: str, names: list[str], leaf: str) -> dict[str, int | None]:
    """The line of `leaf` after each name below `outer`, every name in one pass: a
    search per server from the top of the file made a file of N servers cost N times
    its size."""
    start = max(linear_find(raw, _quoted(outer)), 0)
    offsets = first_offsets(raw[start:], [_quoted(name) for name in names])
    leaf_at = [match.start() for match in re.finditer(re.escape(_quoted(leaf)), raw)]
    lines: dict[str, int | None] = {}
    for name, offset in zip(names, offsets):
        if offset < 0:
            lines[name] = None
            continue
        at = bisect_left(leaf_at, start + offset)
        lines[name] = line_at(raw, leaf_at[at] if at < len(leaf_at) else start + offset)
    return lines


def _placed(raw: str, reported: list[tuple[Arm, Finding]]) -> list[Finding]:
    groups: dict[tuple[str, str], list[str]] = {}
    for arm, _finding in reported:
        if arm.group is not None:
            groups.setdefault((arm.place[0], arm.place[-1]), []).append(arm.group)
    lines = {key: _group_lines(raw, key[0], list(dict.fromkeys(names)), key[1]) for key, names in groups.items()}
    for arm, finding in reported:
        if arm.group is not None:
            finding.line_number = lines[(arm.place[0], arm.place[-1])][arm.group]
        else:
            finding.line_number = _line(raw, arm)
    return [finding for _arm, finding in reported]


# ---- Findings ------------------------------------------------------------------------


def _left_to_trust_003(arm: Arm, display: str, scope: str) -> bool:
    """A setting AAK-AGENT-TRUST-003 reports in one of its files (`"trust": true` in a
    project's `.gemini/settings.json`), so one setting is not reported twice."""
    return (
        scope == "project" and bool(arm.flag) and display in agent_trust_surface._SETTINGS_FILES
        and agent_trust_surface._TRUST_FLAG_RE.search(arm.flag) is not None
    )


def _findings(located: surfaces.Located, raw: str, data: dict[str, Any], scope: str) -> list[Finding]:
    client, dialect, display = located.surface.client, located.surface.dialect, located.display
    arms = _vscode_arms(data) if dialect == "vscode-settings" else _permission_dialects.arms(
        data, located.path, dialect, client)
    reported: list[tuple[Arm, Finding]] = []
    for arm in arms:
        key_scope = surfaces.key_scope(client, arm.key, scope)
        steps = surfaces.severity_steps(key_scope.loaded, scope)
        if steps is None or _left_to_trust_003(arm, display, scope):
            continue
        finding = make_finding(arm.rule, display, f"{display}: `{arm.shown or arm.key}` {arm.effect}"
                               f"{_settings_keys.clause(key_scope, scope)}")
        if steps:
            finding = dataclasses.replace(finding, severity=_settings_keys.ONE_LOWER[finding.severity])
        reported.append((arm, finding))
    return _placed(raw, reported)


def _read(located: surfaces.Located) -> tuple[str, dict[str, Any]] | None:
    """The file's text and its settings (a workspace file's `settings` object).

    A file over the cap, or one that does not parse even with comments and
    trailing commas allowed, is reported against the file
    (`_helpers.refuse_unread`): this scanner is the one that reads every
    client's approval settings, so skipped in silence, a broken
    `.cursor/permissions.json` scanned as one that approves nothing.
    """
    try:
        raw = read_text_capped(located.path, CONFIG_MAX_BYTES, errors="replace")
        data = loads_jsonc(raw, located.path)
    except (OSError, ValueError) as exc:  # JSONDecodeError and RefusedJSON are ValueErrors
        refuse_unread(located.path, exc, "JSON with comments (JSONC)")
        return None
    if isinstance(data, dict) and located.path.name.endswith(".code-workspace"):
        data = data.get("settings")
    return (raw, data) if isinstance(data, dict) else (raw, {})


def scan(
    project_root: Path, include_user_config: bool = False, surface_scope: str = "project",
) -> tuple[list[Finding], set[str]]:
    """AAK-PERM-AUTOAPPROVE-001 and -002 on every client's approval settings the
    surface table names at the project root and, under `include_user_config`, in
    the user's home.

    Args:
        project_root: The project root.
        include_user_config: Also read the user's VS Code, Copilot, Cursor, Gemini CLI,
            Cline, Zed and Amp settings.
        surface_scope: `machine` reads the user's files alone.

    Returns:
        The findings, and the files read (relative to the root, or absolute in POSIX form).
    """
    findings: list[Finding] = []
    scanned: set[str] = set()
    for located, scope in _settings_keys.config_files(project_root, "agent_permissions", include_user_config, surface_scope):
        read = _read(located)
        if read is None:
            continue
        raw, settings = read
        scanned.add(located.display)
        findings.extend(_findings(located, raw, settings, scope))
    return findings, scanned
