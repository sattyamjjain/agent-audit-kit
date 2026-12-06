"""Each host's config-gate hook entries, rendered once for the plugin and `aak integrate`.

`HOSTS` gives each host a `HostSpec`: where its project hook file sits (read from
the surface table, `surfaces.CLIENTS`, never spelt here when the table has the
row), the key its hooks sit under, and `render_hooks`, the document a fresh file
would hold. `aak integrate` merges that document's `hooks` into an existing file;
the plugin ships it as the file.

Every per-edit command runs the pinned package offline,
`uvx --offline agent-audit-kit==X hook <host> <event>`, so an edit costs no
network round trip; the session-start command leaves out `--offline`, so the
first session downloads the package once and later edits find it in uv's cache.

Per host (the design's table, `docs/config-gate.md`):

- Claude Code: 12 `PreToolUse` handlers, one per tool (`Write`, `Edit`) and glob in
  `CLAUDE_GLOBS`, each filtered by an `if` permission rule and set to
  `onFailure: block` (safe only because `if` keeps them off unrelated files); one
  `Bash` handler without `onFailure`; `SessionStart` on `startup`; `ConfigChange`
  on the settings and skills sources. 15 handlers: AAK-HOOK-007 reports more than
  15 in one file, so a handler added later must regroup these first, never move
  the rule's threshold (`tests/test_gate.py` holds it).
- Codex: `PreToolUse` on `^apply_patch$` and on `^Bash$`, and `SessionStart`.
- Copilot (`version: 1`): one `preToolUse` handler for `create|edit|bash|powershell`
  with `bash` and `powershell` command lines, and `sessionStart`.
- Cursor (`version: 1`): `preToolUse` on `Write` with `failClosed: true`,
  `beforeShellExecution` with `failClosed: false`, and `sessionStart`.
- Gemini CLI (`.gemini/settings.json` `hooks`, timeouts in milliseconds):
  `BeforeTool` on `write_file|replace|run_shell_command`, and `SessionStart`.
- Kiro and Antigravity: rendered, but their payloads are not captured yet
  (`gate.hosts.UNVERIFIED`).

`on_failure="allow"` writes each host's fail-open form: `--on-failure allow` on
every command, Claude Code's `onFailure: continue`, Cursor's `failClosed: false`.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from agent_audit_kit.gate.hosts import UNVERIFIED

__all__ = [
    "CLAUDE_GLOBS",
    "EDIT_TIMEOUT",
    "HOSTS",
    "HookOptions",
    "HostSpec",
    "SESSION_TIMEOUT",
    "hook_command",
    "render_hooks",
]

#: The paths Claude Code's `if` rules send to the gate: JSON (and JSONC), TOML,
#: Markdown (and `.mdc`), YAML, the `.*rules*` files, and the JSON in the user's home.
CLAUDE_GLOBS: tuple[str, ...] = ("**/*.json*", "**/*.toml", "**/*.md*", "**/*.y*ml", "**/.*rules*", "~/**/*.json")

#: Seconds a per-edit handler may take before the host gives up on it.
EDIT_TIMEOUT = 15
#: Seconds the session-start handler may take: the first one downloads the package.
SESSION_TIMEOUT = 60

#: Antigravity's project hook file. The surface table has no Antigravity row yet
#: (its paths wait for its own documentation), so this is the one path spelt here.
_ANTIGRAVITY_HOOKS = ".agents/hooks.json"


@dataclass(frozen=True)
class HookOptions:
    """What the rendered commands pin and pass on."""

    version: str
    fail_on: str = "high"
    on_failure: str = "block"


@dataclass(frozen=True)
class HostSpec:
    """One host's hook file and how its entries are rendered.

    Attributes:
        id: The `aak hook HOST` name.
        name: The display name.
        client: The `surfaces.CLIENTS` id whose row names the hook file, or None.
        hooks_path: The project path the entries are written to.
        merge_key: The key of that file the entries sit under, merged into an
            existing file's own.
        render_hooks: The document a fresh hook file holds, for `HookOptions`.
    """

    id: str
    name: str
    client: str | None
    hooks_path: str
    merge_key: str
    render_hooks: Callable[[HookOptions], dict[str, Any]]

    @property
    def verified(self) -> bool:
        """Whether a payload captured from a real client backs the host's parser."""
        return self.id not in UNVERIFIED


def _flags(options: HookOptions) -> str:
    out = ""
    if options.fail_on != "high":
        out += f" --fail-on {options.fail_on}"
    if options.on_failure != "block":
        out += f" --on-failure {options.on_failure}"
    return out


def hook_command(host: str, event: str, options: HookOptions) -> str:
    """The command line a hook runs: pinned, and offline for every event but session start."""
    offline = "" if event == "session-start" else " --offline"
    return f"uvx{offline} agent-audit-kit=={options.version} hook {host} {event}{_flags(options)}"


def _command(command: str, timeout: int, **extra: Any) -> dict[str, Any]:
    return {"type": "command", "command": command, "timeout": timeout, **extra}


def _claude(o: HookOptions) -> dict[str, Any]:
    edit = hook_command("claude", "pre-tool-use", o)
    on_failure = "block" if o.on_failure == "block" else "continue"

    def gated(tool: str) -> list[dict[str, Any]]:
        return [
            {"type": "command", "if": f"{tool}({glob})", "command": edit, "timeout": EDIT_TIMEOUT,
             "onFailure": on_failure}
            for glob in CLAUDE_GLOBS
        ]

    return {"hooks": {
        "PreToolUse": [
            {"matcher": "Write", "hooks": gated("Write")},
            {"matcher": "Edit", "hooks": gated("Edit")},
            {"matcher": "Bash", "hooks": [_command(edit, EDIT_TIMEOUT)]},
        ],
        "SessionStart": [
            {"matcher": "startup", "hooks": [_command(hook_command("claude", "session-start", o), SESSION_TIMEOUT)]},
        ],
        "ConfigChange": [
            {"matcher": "user_settings|project_settings|local_settings|skills",
             "hooks": [_command(hook_command("claude", "config-change", o), EDIT_TIMEOUT)]},
        ],
    }}


def _codex(o: HookOptions) -> dict[str, Any]:
    edit = hook_command("codex", "pre-tool-use", o)
    return {"hooks": {
        "PreToolUse": [
            {"matcher": "^apply_patch$", "hooks": [_command(edit, EDIT_TIMEOUT)]},
            {"matcher": "^Bash$", "hooks": [_command(edit, EDIT_TIMEOUT)]},
        ],
        "SessionStart": [{"hooks": [_command(hook_command("codex", "session-start", o), SESSION_TIMEOUT)]}],
    }}


def _copilot(o: HookOptions) -> dict[str, Any]:
    edit, session = hook_command("copilot", "pre-tool-use", o), hook_command("copilot", "session-start", o)
    return {"version": 1, "hooks": {
        "preToolUse": [{"type": "command", "bash": edit, "powershell": edit, "timeoutSec": EDIT_TIMEOUT,
                        "matcher": "create|edit|bash|powershell"}],
        "sessionStart": [{"type": "command", "bash": session, "powershell": session, "timeoutSec": SESSION_TIMEOUT}],
    }}


def _cursor(o: HookOptions) -> dict[str, Any]:
    return {"version": 1, "hooks": {
        "preToolUse": [{"command": hook_command("cursor", "pre-tool-use", o), "matcher": "Write",
                        "failClosed": o.on_failure == "block", "timeout": EDIT_TIMEOUT}],
        "beforeShellExecution": [{"command": hook_command("cursor", "before-shell", o), "failClosed": False,
                                  "timeout": EDIT_TIMEOUT}],
        "sessionStart": [{"command": hook_command("cursor", "session-start", o), "timeout": SESSION_TIMEOUT}],
    }}


def _gemini(o: HookOptions) -> dict[str, Any]:
    return {"hooks": {
        "BeforeTool": [{"matcher": "write_file|replace|run_shell_command",
                        "hooks": [_command(hook_command("gemini", "before-tool", o), EDIT_TIMEOUT * 1000)]}],
        "SessionStart": [{"hooks": [_command(hook_command("gemini", "session-start", o), SESSION_TIMEOUT * 1000)]}],
    }}


def _kiro(o: HookOptions) -> dict[str, Any]:
    return {"version": "v1", "hooks": [{
        "name": "agent-audit-kit config gate", "trigger": "PreToolUse", "matcher": "write",
        "action": {"type": "command", "command": hook_command("kiro", "pre-tool-use", o)},
        "timeout": EDIT_TIMEOUT, "enabled": True,
    }]}


def _antigravity(o: HookOptions) -> dict[str, Any]:
    return {"hooks": {"PreToolUse": [{"hooks": [_command(hook_command("antigravity", "pre-tool-use", o), EDIT_TIMEOUT)]}]}}


def _table_path(client: str, dialect: str) -> str:
    """The project hook file the surface table names for `client` in `dialect`; a
    `*` in it (a folder of hook files) becomes `agent-audit-kit`."""
    from agent_audit_kit import surfaces

    row = next(
        s for s in surfaces.rows(scope="project", kinds=("hooks",)) if s.client == client and s.dialect == dialect
    )
    return row.pattern.replace("*", "agent-audit-kit")


def _hosts() -> dict[str, HostSpec]:
    rows = (
        ("claude", "Claude Code", "claude-code", "claude-settings", _claude),
        ("codex", "OpenAI Codex", "openai-codex", "codex-hooks-json", _codex),
        ("copilot", "GitHub Copilot", "vscode-copilot", "copilot-hooks", _copilot),
        ("cursor", "Cursor and Grok Build", "cursor", "cursor-hooks", _cursor),
        ("gemini", "Gemini CLI", "gemini-cli", "gemini-settings", _gemini),
        ("kiro", "Kiro", "kiro", "kiro-hooks", _kiro),
    )
    out = {
        host: HostSpec(host, name, client, _table_path(client, dialect), "hooks", render)
        for host, name, client, dialect, render in rows
    }
    out["antigravity"] = HostSpec("antigravity", "Antigravity", None, _ANTIGRAVITY_HOOKS, "hooks", _antigravity)
    return out


#: Every host `aak hook` takes, by id.
HOSTS: dict[str, HostSpec] = _hosts()


def render_hooks(host: str, options: HookOptions) -> dict[str, Any]:
    """The hook document for `host` (a fresh hook file's content).

    Raises:
        KeyError: an unknown host.
    """
    return HOSTS[host].render_hooks(options)
