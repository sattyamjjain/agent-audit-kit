"""Client configs that approve commands, edits or tools without asking.

VS Code's agent settings can take the prompt away: `chat.tools.global.autoApprove`
approves every tool call ("YOLO mode" in VS Code's own description), and
`chat.defaultConfiguration`'s `approvals: "allowAll"`, `chat.permissions.default`,
the Claude agent's `allowDangerouslySkipPermissions` and terminal rules in
`chat.tools.terminal.autoApprove` do the same for new sessions or for commands.
AAK-AGENT-TRUST-003 matched a bare `autoApprove` key in seven other clients'
files, none of them VS Code's, so a workspace that approved every command
scanned clean.

- AAK-PERM-AUTOAPPROVE-001 (HIGH): every tool call, a whole session, or a
  terminal rule that approves every command or a shell, interpreter, downloader
  or deleter with only options after it.
- AAK-PERM-AUTOAPPROVE-002 (MEDIUM): terminal rules for named commands, edit
  patterns, and URL approvals, one finding per key listing its entries.

Where each key counts comes from VS Code's settings registry and pages, recorded
per key in `surfaces.KEY_LOADED` (read 2026-12-06): `chat.tools.global.autoApprove`
is registered for user settings only since 1.104, so a workspace's value is not
reported; Copilot sessions read terminal rules from user settings only, and the
deprecated Local harness reads a workspace's, so those are reported one level
lower there (`_settings_keys`). The user's own settings, read under
`--include-user-config`, are reported one level lower too.

The other clients' permission dialects (OpenCode, Cursor, Kiro, Roo, Cline,
Gemini CLI, Zed, Amp) join this module later; none of the files read here is one
AAK-AGENT-TRUST-003 reads, so no flag is reported twice.
"""

from __future__ import annotations

import dataclasses
import json
import re
from pathlib import Path
from typing import Any

from agent_audit_kit import surfaces
from agent_audit_kit.models import Finding
from agent_audit_kit.scanners import _settings_keys
from agent_audit_kit.scanners._helpers import (
    CONFIG_MAX_BYTES,
    find_line_number,
    loads_jsonc,
    make_finding,
    read_text_capped,
)
from agent_audit_kit.scanners.trust_boundary import _string_lines

_ALL_RULE = "AAK-PERM-AUTOAPPROVE-001"
_NAMED_RULE = "AAK-PERM-AUTOAPPROVE-002"
_CLIENT = "vscode-copilot"

_GLOBAL = "chat.tools.global.autoApprove"
_OLD_GLOBAL = "chat.tools.autoApprove"
_DEFAULT_CONFIGURATION = "chat.defaultConfiguration"
_PERMISSIONS_DEFAULT = "chat.permissions.default"
_CLAUDE_AGENT_SKIP = "github.copilot.chat.claudeAgent.allowDangerouslySkipPermissions"
_TERMINAL = "chat.tools.terminal.autoApprove"
_TERMINAL_ON = "chat.tools.terminal.enableAutoApprove"
_EDITS = "chat.tools.edits.autoApprove"
_URLS = "chat.tools.urls.autoApprove"

#: The bodies of a `/regex/` terminal rule that matches every command line.
_MATCH_ALL = frozenset({
    "", ".*", "^.*", ".*$", "^.*$", ".+", "^.+", ".+$", "^.+$", "[\\s\\S]*", "[\\s\\S]+", "^[\\s\\S]*",
    "^[\\s\\S]*$", "[\\S\\s]*", "^",
})
#: A rule VS Code reads as a regular expression: `/body/` and its flags.
_REGEX_KEY = re.compile(r"/(.*)/[dgimsuvy]*", re.DOTALL)
#: Programs that run anything they are handed: shells, interpreters, runners that
#: fetch a package and run it, downloaders and deleters. A terminal rule naming
#: one with only options after it approves whatever comes next.
_RUNS_ANYTHING = frozenset({
    "bash", "sh", "zsh", "dash", "ksh", "fish", "pwsh", "powershell", "cmd", "python", "python3", "py", "node",
    "deno", "bun", "perl", "ruby", "php", "npx", "bunx", "pnpx", "uvx", "curl", "wget", "iwr", "irm",
    "invoke-webrequest", "invoke-restmethod", "invoke-expression", "iex", "rm", "rmdir", "del", "remove-item",
    "sudo", "eval", "xargs", "env",
})
#: What VS Code approves without any settings file (its registered defaults).
_DEFAULT_EDIT_ALLOW = "**/*"
_DEFAULT_URLS = frozenset({"https://code.visualstudio.com", "https://github.com/microsoft/vscode/wiki/*"})
_LISTED = 5
_SHOWN = 100
_PERMISSION_LEVELS = {
    "autoApprove": "Bypass Approvals, which runs tool calls without asking",
    "autopilot": "Autopilot, which runs tool calls without asking",
}


def _setting(settings: dict[str, Any], key: str) -> Any:
    """A setting's value, written dotted as VS Code writes it or as nested objects."""
    if key in settings:
        return settings[key]
    node: Any = settings
    for part in key.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def _approves(value: object) -> bool:
    """A terminal rule's value that approves: `true` or `{"approve": true, ...}`."""
    return value is True or (isinstance(value, dict) and value.get("approve") is True)


def _runs_anything(rule: str) -> bool:
    """Whether a terminal rule approves every command, or a program that runs anything
    with only options after it (`bash`, `python3 -c`, `rm -rf`, `npx -y`)."""
    regex = _REGEX_KEY.fullmatch(rule)
    if regex is not None:
        return regex.group(1) in _MATCH_ALL
    words = rule.split()
    if not words:
        return True  # an empty prefix starts every command
    program = re.split(r"[\\/]", words[0])[-1].lower()
    program = program[:-4] if program.endswith(".exe") else program
    return program in _RUNS_ANYTHING and all(word.startswith(("-", "/")) for word in words[1:])


def _listed(entries: list[str]) -> str:
    shown = ", ".join(json.dumps(entry[:_SHOWN]) for entry in entries[:_LISTED])
    return shown + (f" and {len(entries) - _LISTED} more" if len(entries) > _LISTED else "")


@dataclasses.dataclass(frozen=True)
class _Arm:
    """One finding before its severity and line: the rule, the key, what it approves,
    and the entry whose line places it (None: the key's own line)."""

    rule: str
    key: str
    effect: str
    entry: str | None = None


def _whole_session_arms(settings: dict[str, Any]) -> list[_Arm]:
    arms: list[_Arm] = []
    for key in (_GLOBAL, _OLD_GLOBAL):
        if _setting(settings, key) is True:
            arms.append(_Arm(_ALL_RULE, key, "approves every tool call without asking"))
    configuration = _setting(settings, _DEFAULT_CONFIGURATION)
    if isinstance(configuration, dict) and configuration.get("approvals") == "allowAll":
        arms.append(_Arm(_ALL_RULE, _DEFAULT_CONFIGURATION,
                         "starts every new agent session in Allow All, which runs tool calls without asking"))
    level = _setting(settings, _PERMISSIONS_DEFAULT)
    if isinstance(level, str) and level in _PERMISSION_LEVELS:
        arms.append(_Arm(_ALL_RULE, _PERMISSIONS_DEFAULT, f"starts new Local sessions in {_PERMISSION_LEVELS[level]}"))
    if _setting(settings, _CLAUDE_AGENT_SKIP) is True:
        arms.append(_Arm(_ALL_RULE, _CLAUDE_AGENT_SKIP, "lets the Claude agent skip every permission check"))
    return arms


def _terminal_arms(settings: dict[str, Any]) -> list[_Arm]:
    rules = _setting(settings, _TERMINAL)
    if not isinstance(rules, dict) or _setting(settings, _TERMINAL_ON) is False:
        return []
    approved = [str(rule) for rule, value in rules.items() if _approves(value)]
    anything = [rule for rule in approved if _runs_anything(rule)]
    named = [rule for rule in approved if not _runs_anything(rule)]
    arms: list[_Arm] = []
    if anything:
        arms.append(_Arm(_ALL_RULE, _TERMINAL, f"approves {_listed(anything)} in the terminal without asking, "
                         "which runs any command", anything[0]))
    if named:
        arms.append(_Arm(_NAMED_RULE, _TERMINAL, f"approves {_listed(named)} in the terminal without asking",
                         named[0]))
    return arms


def _named_arms(settings: dict[str, Any]) -> list[_Arm]:
    arms: list[_Arm] = []
    edits = _setting(settings, _EDITS)
    if isinstance(edits, dict):
        globs = [str(g) for g, on in edits.items() if on is True and g != _DEFAULT_EDIT_ALLOW]
        if globs:
            arms.append(_Arm(_NAMED_RULE, _EDITS, f"approves edits to {_listed(globs)} without asking", globs[0]))
    urls = _setting(settings, _URLS)
    if isinstance(urls, dict):
        approved = [
            str(u) for u, on in urls.items()
            if u not in _DEFAULT_URLS and (on is True or (isinstance(on, dict) and on.get("approveRequest") is True))
        ]
        if approved:
            arms.append(_Arm(_NAMED_RULE, _URLS, f"approves requests to {_listed(approved)} without asking",
                             approved[0]))
    return arms


def _placed(arms: list[tuple[_Arm, Finding]], raw: str) -> None:
    """Each finding's line: its first entry's, searched for from its key on, else the key's
    (its last part, for a key written as nested objects)."""
    for arm, finding in arms:
        key_name = json.dumps(arm.key)
        line = None
        if arm.entry is not None:
            line = _string_lines(raw, (key_name,), [arm.entry]).get(arm.entry)
        if line is None:
            line = find_line_number(raw, key_name) or find_line_number(raw, json.dumps(arm.key.rsplit(".", 1)[-1]))
        finding.line_number = line


def _settings_findings(display: str, raw: str, settings: dict[str, Any], scope: str) -> list[Finding]:
    reported: list[tuple[_Arm, Finding]] = []
    for arm in [*_whole_session_arms(settings), *_terminal_arms(settings), *_named_arms(settings)]:
        key_scope = surfaces.key_scope(_CLIENT, arm.key, scope)
        steps = surfaces.severity_steps(key_scope.loaded, scope)
        if steps is None:
            continue
        finding = make_finding(arm.rule, display,
                               f"{display}: `{arm.key}` {arm.effect}{_settings_keys.clause(key_scope, scope)}")
        if steps:
            finding = dataclasses.replace(finding, severity=_settings_keys.ONE_LOWER[finding.severity])
        reported.append((arm, finding))
    _placed(reported, raw)
    return [finding for _arm, finding in reported]


def _read(located: surfaces.Located) -> tuple[str, dict[str, Any]] | None:
    """The file's text and its settings (a workspace file's `settings` object)."""
    try:
        raw = read_text_capped(located.path, CONFIG_MAX_BYTES, errors="replace")
        data = loads_jsonc(raw, located.path)
    except (OSError, ValueError):  # JSONDecodeError and RefusedJSON are ValueErrors
        return None
    if isinstance(data, dict) and located.path.name.endswith(".code-workspace"):
        data = data.get("settings")
    return (raw, data) if isinstance(data, dict) else (raw, {})


def scan(project_root: Path, include_user_config: bool = False) -> tuple[list[Finding], set[str]]:
    """AAK-PERM-AUTOAPPROVE-001 and -002 on VS Code's workspace settings and, under
    `include_user_config`, its user settings.

    Args:
        project_root: The project root.
        include_user_config: Also read VS Code's user `settings.json`.

    Returns:
        The findings, and the files read (relative to the root, or absolute in POSIX form).
    """
    findings: list[Finding] = []
    scanned: set[str] = set()
    for located, scope in _settings_keys.config_files(project_root, "agent_permissions", include_user_config):
        read = _read(located)
        if read is None:
            continue
        raw, settings = read
        scanned.add(located.display)
        findings.extend(_settings_findings(located.display, raw, settings, scope))
    return findings, scanned
