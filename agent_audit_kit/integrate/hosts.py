"""Each host's files: its config-gate hook entries, MCP entry, skills and pointer.

`HOSTS` gives each host a `HostSpec`: where its project hook file sits (read from
the surface table, `surfaces.CLIENTS`, never spelt here when the table has the
row), the key its hooks sit under, and `render_hooks`, the document a fresh file
would hold. `aak integrate` merges that document's `hooks` into an existing file;
the plugin ships it as the file. The same spec names the project files `aak
integrate` writes the other components to: the MCP server map (`McpTarget`), the
skills directory, and the instruction file that takes the pointer
(`InstructionTarget`). A path the table has a client row for is read from that
row; the rest (the shared `.agents/skills/` and `AGENTS.md` paths, and
Antigravity's two files) are spelt here, and `tests/test_integrate.py` holds
every one of them to a surface AAK reads.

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
- OpenCode: no hooks (it has no JSON hook file; a JS plugin would be one), only the
  MCP entry, the skills and the pointer.

`on_failure="allow"` writes each host's fail-open form: `--on-failure allow` on
every command, Claude Code's `onFailure: continue`, Cursor's `failClosed: false`.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Any

from agent_audit_kit.gate.hosts import UNVERIFIED

__all__ = [
    "ALIASES",
    "CLAUDE_GLOBS",
    "EDIT_TIMEOUT",
    "HOSTS",
    "HOOK_HOSTS",
    "HookOptions",
    "HostSpec",
    "InstructionTarget",
    "McpTarget",
    "SERVER_NAME",
    "SESSION_TIMEOUT",
    "hook_command",
    "mcp_entry",
    "render_hooks",
]

#: The key AAK's MCP server sits under in every host's server map.
SERVER_NAME = "agent-audit-kit"

#: Other names `aak integrate` takes for a host: Grok Build reads Cursor's files.
ALIASES: dict[str, str] = {"grok-build": "cursor"}

#: The paths Claude Code's `if` rules send to the gate: JSON (and JSONC), TOML,
#: Markdown (and `.mdc`), YAML, the `.*rules*` files, and the JSON in the user's home.
CLAUDE_GLOBS: tuple[str, ...] = ("**/*.json*", "**/*.toml", "**/*.md*", "**/*.y*ml", "**/.*rules*", "~/**/*.json")

#: Seconds a per-edit handler may take before the host gives up on it.
EDIT_TIMEOUT = 15
#: Seconds the session-start handler may take: the first one downloads the package.
SESSION_TIMEOUT = 60

#: Antigravity's project files. The surface table has no Antigravity row yet, so
#: these are spelt here: the hook file, and the MCP map its docs name
#: (https://antigravity.google/docs/mcp, read 2026-12-07), which the table's
#: `**/*mcp*.json` row reads.
_ANTIGRAVITY_HOOKS = ".agents/hooks.json"
_ANTIGRAVITY_MCP = ".agents/mcp_config.json"

#: The skills directory several hosts share. The table reads it through its
#: `**/SKILL.md` row; each host's own page names it (Codex; Grok Build and Cursor;
#: Gemini CLI, as an alias of `.gemini/skills/`; Antigravity; OpenCode).
_SHARED_SKILLS = ".agents/skills"
#: The instruction file Codex, Antigravity and OpenCode read (the table's format row).
_AGENTS_MD = "AGENTS.md"


@dataclass(frozen=True)
class HookOptions:
    """What the rendered commands pin and pass on."""

    version: str
    fail_on: str = "high"
    on_failure: str = "block"


@dataclass(frozen=True)
class McpTarget:
    """Where a host keeps its project MCP servers and how one is written.

    Attributes:
        path: The project file.
        style: `json` (a key in a JSON object) or `toml` (Codex's managed block).
        servers_key: The key of the server map: `mcpServers`, VS Code's `servers`,
            OpenCode's `mcp`, Codex's `mcp_servers`.
        entry: `command` (`command` and `args`), `vscode` (plus `type: stdio`) or
            `opencode` (`type: local` and one `command` list).
    """

    path: str
    style: str
    servers_key: str
    entry: str = "command"


@dataclass(frozen=True)
class InstructionTarget:
    """The file a host's instruction pointer goes in.

    Attributes:
        path: The project file.
        own_file: True when the file is AAK's alone (a Cursor rule, a Kiro steering
            file), False when the pointer is a block appended to a shared file.
        front_matter: What an own file opens with before the block.
    """

    path: str
    own_file: bool = False
    front_matter: str = ""


@dataclass(frozen=True)
class HostSpec:
    """One host's hook file, how its entries are rendered, and its other files.

    Attributes:
        id: The `aak hook HOST` name (`aak integrate HOST` takes it too).
        name: The display name.
        client: The `surfaces.CLIENTS` id whose rows name the host's files, or None.
        hooks_path: The project path the hook entries are written to; None for a
            host AAK writes no hooks for.
        merge_key: The key of that file the entries sit under, merged into an
            existing file's own.
        render_hooks: The document a fresh hook file holds, for `HookOptions`;
            None with `hooks_path`.
        mcp: Where the MCP entry goes.
        skills_dir: The directory each skill's folder is written under.
        instructions: Where the instruction pointer goes.
        agent: Where the auditor agent goes, or None for a host the plugin ships
            no agent for.
    """

    id: str
    name: str
    client: str | None
    hooks_path: str | None
    merge_key: str
    render_hooks: Callable[[HookOptions], dict[str, Any]] | None
    mcp: McpTarget
    skills_dir: str
    instructions: InstructionTarget
    agent: str | None = None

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


def _row(client: str, kind: str, pattern: str) -> str:
    """`pattern`, once the surface table has it as a project row of `client` and
    `kind`, so a path this module writes cannot drift from the table."""
    from agent_audit_kit import surfaces

    if not any(s.client == client and s.pattern == pattern for s in surfaces.rows(scope="project", kinds=(kind,))):
        raise LookupError(f"the surface table has no {kind} row {pattern!r} for {client}")
    return pattern


def _own(client: str, kind: str, folder_glob: str, name: str) -> str:
    """A file named `name` in the folder a `client` row's glob names (`.cursor/rules/**/*.mdc`)."""
    return _row(client, kind, folder_glob).split("*", 1)[0] + name


#: A Cursor rule the agent pulls in when a task needs it (`alwaysApply: false` with a
#: description), rather than one in every prompt.
_CURSOR_RULE_HEAD = (
    "---\n"
    "description: Checking MCP server, hook, skill and plugin configuration changes with agent-audit-kit\n"
    "alwaysApply: false\n"
    "---\n\n"
)


def _hosts() -> dict[str, HostSpec]:
    agents_md = InstructionTarget(_AGENTS_MD)
    rows = (
        ("claude", "Claude Code", "claude-code", "claude-settings", _claude,
         McpTarget(_row("claude-code", "mcp", ".mcp.json"), "json", "mcpServers"),
         _row("claude-code", "skills", ".claude/skills/*/SKILL.md").split("/*", 1)[0],
         InstructionTarget(_row("claude-code", "instructions", "CLAUDE.md"))),
        ("codex", "OpenAI Codex", "openai-codex", "codex-hooks-json", _codex,
         McpTarget(_row("openai-codex", "mcp", ".codex/config.toml"), "toml", "mcp_servers"),
         _SHARED_SKILLS, agents_md),
        # Copilot in VS Code reads `.vscode/mcp.json` in every release with MCP; VS Code's
        # MCP reference (read 2026-12-07) names no `.github/mcp.json`, which the table's
        # other row carries.
        ("copilot", "GitHub Copilot", "vscode-copilot", "copilot-hooks", _copilot,
         McpTarget(_row("vscode-copilot", "mcp", ".vscode/mcp.json"), "json", "servers", "vscode"),
         # VS Code's agent skills reference lists `.github/skills/` as Copilot's project folder.
         ".github/skills",
         InstructionTarget(_row("vscode-copilot", "instructions", ".github/copilot-instructions.md"))),
        ("cursor", "Cursor and Grok Build", "cursor", "cursor-hooks", _cursor,
         McpTarget(_row("cursor", "mcp", ".cursor/mcp.json"), "json", "mcpServers"),
         _SHARED_SKILLS,
         InstructionTarget(_own("cursor", "instructions", ".cursor/rules/**/*.mdc", "agent-audit-kit.mdc"),
                           own_file=True, front_matter=_CURSOR_RULE_HEAD)),
        ("gemini", "Gemini CLI", "gemini-cli", "gemini-settings", _gemini,
         McpTarget(_row("gemini-cli", "mcp", ".gemini/settings.json"), "json", "mcpServers"),
         _SHARED_SKILLS, InstructionTarget(_row("gemini-cli", "instructions", "GEMINI.md"))),
        # Kiro's skills page names `.kiro/skills/` (and `.agents/skills/` only from Kiro CLI 3.7.1).
        ("kiro", "Kiro", "kiro", "kiro-hooks", _kiro,
         McpTarget(_row("kiro", "mcp", ".kiro/settings/mcp.json"), "json", "mcpServers"),
         ".kiro/skills",
         InstructionTarget(_own("kiro", "instructions", ".kiro/steering/**/*.md", "agent-audit-kit.md"),
                           own_file=True)),
    )
    out = {
        host: HostSpec(host, name, client, _table_path(client, dialect), "hooks", render, mcp, skills, pointer)
        for host, name, client, dialect, render, mcp, skills, pointer in rows
    }
    out["antigravity"] = HostSpec(
        "antigravity", "Antigravity", None, _ANTIGRAVITY_HOOKS, "hooks", _antigravity,
        McpTarget(_ANTIGRAVITY_MCP, "json", "mcpServers"), _SHARED_SKILLS, agents_md,
    )
    out["opencode"] = HostSpec(
        "opencode", "OpenCode", "opencode", None, "hooks", None,
        McpTarget(_row("opencode", "mcp", "opencode.json"), "json", "mcp", "opencode"), _SHARED_SKILLS, agents_md,
    )
    # The plugin ships an auditor agent for Claude Code and Copilot only.
    out["claude"] = replace(
        out["claude"], agent=_own("claude-code", "subagents", ".claude/agents/**/*.md", "aak-auditor.md"))
    out["copilot"] = replace(
        out["copilot"], agent=_own("vscode-copilot", "subagents", ".github/agents/*.md", "aak-auditor.agent.md"))
    return out


#: Every host `aak integrate` takes, by id; the ones with hooks are `aak hook`'s.
HOSTS: dict[str, HostSpec] = _hosts()

#: The hosts AAK writes config-gate hooks for (`gate.hosts.HOSTS`).
HOOK_HOSTS: tuple[str, ...] = tuple(host for host, spec in HOSTS.items() if spec.render_hooks is not None)


def render_hooks(host: str, options: HookOptions) -> dict[str, Any]:
    """The hook document for `host` (a fresh hook file's content).

    Raises:
        KeyError: an unknown host, or one AAK writes no hooks for.
    """
    render = HOSTS[host].render_hooks
    if render is None:
        raise KeyError(host)
    return render(options)


def mcp_entry(host: str, version: str) -> dict[str, Any]:
    """The server entry `aak integrate` puts under the host's server map key: the
    pinned package's `mcp serve`, started by uvx."""
    argv = [f"agent-audit-kit=={version}", "mcp", "serve"]
    style = HOSTS[host].mcp.entry
    if style == "opencode":
        return {"type": "local", "command": ["uvx", *argv], "enabled": True}
    if style == "vscode":
        return {"type": "stdio", "command": "uvx", "args": argv}
    return {"command": "uvx", "args": argv}
