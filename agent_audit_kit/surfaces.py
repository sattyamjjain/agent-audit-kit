"""The per-client surface table: every file an agent client loads, and who reads it.

An agent surface is a file that configures an agent or speaks to one: an MCP server
map, a settings or permissions file, a hook file or script, an instruction, rule,
command or subagent file, a skill or plugin manifest, an A2A agent card or an IDE
task file. A README, a lockfile or a source file is not one, even where a scanner
reads it.

`CLIENTS` lists, client by client, where each client keeps those files (in a
project, in the user's home on each OS, or machine-wide), what kind of file each
is, how it is written (`Surface.dialect`), whether the client loads it, where that
fact comes from (`Surface.source`: `P` read on the vendor's or the spec's own page,
`S` a secondary source only, `R` already recorded in this repository with its own
citation, `NF` looked for and not found) and which scanner modules read it
(`Surface.readers`). A row no scanner reads yet says why (`not_read_reason`), so the
table is also the inventory of what AAK does not read.

`discovery.AGENT_CONFIGS`, `USER_AGENT_CONFIGS`, `MCP_SERVER_CONFIGS` and
`NOT_YET_SCANNED` are derived from the rows (the `discover_*` and
`mcp_server_configs` functions below). A row reaches `aak discover` only with
`discover=True`; the rows that flag was set on are exactly the paths `discover`
listed before the table existed, so the table changed nothing it reports. A new
client or path is a new row here, never a literal in a scanner.

The Phase 0 names stay: `AGENT_SURFACE_PATTERNS` and `is_agent_surface` answer
"is this project path an agent surface" from the rows a scanner reads plus
`EXTRA_PROJECT_SURFACES`, and `SAMPLE_PATHS` holds concrete paths per kind that
tests check the patterns and the pre-commit hook against.

Imports are stdlib only: `engine`, `discovery` and the CLI import this module, and
nothing here reads a file except the `*_files` functions, which a caller asks for
by name. `host_files` and `host_mcp_files` are what `--include-user-config` (the
user rows) and `aak scan --machine` (the user and system rows) read: a scanner
given `surface_scope="machine"` reads those and never the project tree
(`scope_reach`).
"""

from __future__ import annotations

import os
import re
import sys
from fnmatch import fnmatchcase
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, replace
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath

__all__ = [
    "AGENT_SURFACE_PATTERNS",
    "ALL_OS",
    "CLIENTS",
    "Client",
    "DIALECTS",
    "EXTRA_PROJECT_SURFACES",
    "FILEKIND_OF",
    "HOOK_COMMANDS_SENTENCE",
    "HOOK_DIALECT_GAPS_SENTENCE",
    "HOOK_FILES_SENTENCE",
    "HOOK_PLUGIN_COMMANDS_SENTENCE",
    "HOOK_PRECISION_HELD",
    "HOST_GLOB_MAX_DEPTH",
    "HOST_GLOB_MAX_FILES",
    "KEY_LOADED",
    "KINDS",
    "KeyScope",
    "Located",
    "MCP_DIALECT_READERS",
    "MCP_SERVER_DIALECTS",
    "PUBLISHER_DIALECTS",
    "SAMPLE_PATHS",
    "SCOPED_INSTRUCTIONS",
    "SCOPED_INSTRUCTION_FILES_SENTENCE",
    "SCOPED_INSTRUCTION_GAPS_SENTENCE",
    "SOURCES",
    "SURFACE_SCOPES",
    "Surface",
    "count_agent_surfaces",
    "current_os",
    "discover_agent_configs",
    "discover_hook_configs",
    "discover_not_yet_scanned",
    "discover_user_agent_configs",
    "expand",
    "filekind_of",
    "goose_yaml_configs",
    "held_hook_row",
    "host_files",
    "host_mcp_files",
    "is_agent_surface",
    "key_scope",
    "mcp_config_files",
    "mcp_dialect_of",
    "mcp_server_configs",
    "patterns",
    "project_files",
    "root_files",
    "root_matches",
    "rooted_project_files",
    "scoped_instruction_files",
    "rows",
    "scope_reach",
    "scoped_mcp_config_files",
    "severity_steps",
    "user_files",
]

#: The three operating systems a row can be narrowed to, as `sys.platform` names them.
ALL_OS: frozenset[str] = frozenset({"darwin", "linux", "win32"})

#: What a file controls. `settings` covers permissions, approvals and keys that run
#: commands; `tasks` holds the IDE task files; `a2a` is used only by
#: `EXTRA_PROJECT_SURFACES` and the format rows.
KINDS: tuple[str, ...] = (
    "mcp", "settings", "hooks", "instructions", "subagents", "skills", "commands",
    "memory", "plugins", "tasks", "a2a",
)

SCOPES: tuple[str, ...] = ("project", "user", "system")

#: Where a row's facts come from.
SOURCES: dict[str, str] = {
    "P": "read on the vendor's or the specification's own page",
    "S": "a secondary source only (a third-party matrix, a blog, a forum)",
    "R": "already recorded in this repository with its own citation",
    "NF": "looked for and not found",
}

#: `current`, `legacy` (older client versions), or `unverified` (read today, but the
#: client's current documentation does not name the path).
STATUSES: tuple[str, ...] = ("current", "legacy", "unverified")

#: Does the client load this file from this scope?
LOADED: tuple[str, ...] = ("yes", "after-trust", "after-approval", "legacy", "no", "unknown")

#: The instruction family of a row `agent_config` reads as a scoped rule, command or
#: agent file (`Surface.family`).
SCOPED_INSTRUCTIONS = "scoped-instructions"
FAMILIES: tuple[str, ...] = ("", SCOPED_INSTRUCTIONS)

CLIENT_STATUSES: tuple[str, ...] = ("active", "superseded", "archived", "format")

#: How a file is written: the parser that reads it, or would.
DIALECTS: dict[str, str] = {
    "mcp-json": "an MCP server map (`mcpServers` or VS Code's `servers`), JSON with comments allowed",
    "claude-user-json": "Claude Code's `~/.claude.json`: top-level and per-project `mcpServers`",
    "claude-settings": "Claude Code's settings JSON (permissions, hooks, env, helpers)",
    "claude-plugin-hooks": "a Claude Code plugin's `hooks/hooks.json`",
    "claude-plugin-lsp": "a Claude Code plugin's `.lsp.json`: each language server's name and the command it starts",
    "claude-plugin-monitors": "a Claude Code plugin's `monitors/monitors.json`: the commands it runs in the background",
    "hook-script": "a script a hook runs",
    "skill": "an Agent Skills `SKILL.md`, frontmatter and body",
    "plugin-manifest": "a plugin manifest",
    "marketplace": "a Claude Code plugin marketplace manifest",
    "routine": "a Claude Code routine (a scheduled prompt)",
    "markdown": "an instruction, rule, command or subagent file in Markdown",
    "text": "a settings file read as text for auto-approval keys",
    "codex-toml": "Codex `config.toml`",
    "codex-requirements": "Codex `requirements.toml`, an admin restriction file",
    "codex-hooks-json": "Codex `hooks.json`",
    "codex-agent-toml": "a Codex subagent definition in TOML",
    "codex-marketplace": "a Codex plugin marketplace manifest",
    "cursor-permissions": "Cursor `permissions.json`",
    "cursor-cli": "Cursor CLI configuration",
    "cursor-hooks": "Cursor `hooks.json`",
    "vscode-settings": "VS Code settings JSON (`settings.json`, a workspace file's `settings`)",
    "vscode-tasks": "VS Code `tasks.json` or `launch.json`",
    "extension-index": "an editor's `extensions.json` index of installed extensions",
    "extension-recommendations": "a workspace's `.vscode/extensions.json` recommendations",
    "copilot-settings": "GitHub Copilot settings JSON",
    "copilot-hooks": "a GitHub Copilot hook file",
    "gemini-settings": "Gemini CLI `settings.json`",
    "gemini-extension": "a Gemini CLI extension manifest",
    "gemini-command-toml": "a Gemini CLI custom command in TOML",
    "devin-hooks-v1": "Devin `hooks.v1.json`",
    "devin-config": "Devin `config.json`",
    "windsurf-hooks": "Windsurf `hooks.json`",
    "kiro-hooks": "a Kiro hook file in JSON",
    "kiro-hook-legacy": "a Kiro `.kiro.hook` file",
    "kiro-agent": "a Kiro CLI agent file in JSON: `allowedTools`, `toolsSettings` and `permissions`",
    "cline-hook-script": "a Cline hook script",
    "kilo": "Kilo Code `kilo.jsonc`",
    "continue-yaml": "a Continue YAML config or MCP server block",
    "zed-settings": "Zed `settings.json`",
    "opencode": "OpenCode `opencode.json(c)`",
    "amp-settings": "Amp `settings.json(c)`",
    "goose-yaml": "Goose's YAML config (`extensions`)",
    "goose-json": "a Goose config in JSON, a shape no Goose document describes",
    "zcode": "a ZCode workspace config (`mcp.servers`)",
    "mcpb-archive": "an MCP Bundle archive",
    "mcpb-manifest": "an MCP Bundle `manifest.json`",
    "registry-server-json": "an MCP Registry `server.json`",
    "server-card": "an MCP server card",
    "a2a-card": "an A2A agent card",
    "yaml": "a YAML configuration file",
    "dsh-patch": "a DeepSeek Harness `cordis.patch.yml` loader patch layer: `@deepseek-ai/dsh-mcp-client` rows",
}

#: Anchors a user or system pattern may start with (see `expand`).
ANCHORS: tuple[str, ...] = (
    "~", "{appdata}", "{localappdata}", "{programdata}", "{programfiles}", "{xdg_config}",
    "{mac_app_support}", "{mac_system_app_support}", "{codex_home}", "{copilot_home}",
    "{claude_config}", "{claude_managed}",
)


@dataclass(frozen=True)
class Surface:
    """One place a client keeps one kind of file.

    Attributes:
        client: The owning `Client.id`.
        kind: One of `KINDS`. A file that controls several kinds has one row per kind.
        scope: `project` (a POSIX pattern below the project root), `user` or `system`
            (a pattern starting with an anchor from `ANCHORS`, or an absolute path).
        pattern: The path. Three glob forms only: an exact name, `*` inside a name,
            and one `**` segment for any depth of directories (`**/SKILL.md` is any
            depth below the root, outside the scanners' skipped directories).
        dialect: One of `DIALECTS`.
        readers: The scanner modules that read the file as this client's; `()` when
            none does yet.
        source: One of `SOURCES`.
        source_url: The page a `P` or `S` fact came from.
        os: The operating systems the row applies to.
        status: One of `STATUSES`.
        loaded: One of `LOADED`.
        not_read_reason: Why no scanner reads it; set exactly when `readers` is empty.
        discover: Whether `aak discover` lists the path.
        root_server_map: Whether the path is one of `discovery.MCP_SERVER_CONFIGS`.
        note: Anything else the row needs said: a repository citation, a caveat.
        family: One of `FAMILIES`: `scoped-instructions` for a rule, command or agent
            file AAK-AGENT-001 to -006 read beside the root instruction files, whose
            findings report at INFO while `rules.gating.MEASURING` holds them; empty
            for every other row.
    """

    client: str
    kind: str
    scope: str
    pattern: str
    dialect: str
    readers: tuple[str, ...] = ()
    source: str = "R"
    source_url: str = ""
    os: frozenset[str] = ALL_OS
    status: str = "current"
    loaded: str = "yes"
    not_read_reason: str = ""
    discover: bool = False
    root_server_map: bool = False
    note: str = ""
    family: str = ""


@dataclass(frozen=True)
class Client:
    """An agent client, or a file format several clients share (`status="format"`).

    Attributes:
        id: A stable slug.
        name: The display name; `discovery.AGENT_CONFIGS` is keyed by it.
        status: One of `CLIENT_STATUSES`.
        surfaces: Its rows, in the order `aak discover` lists their paths.
    """

    id: str
    name: str
    status: str
    surfaces: tuple[Surface, ...]


def _row(scope: str, kind: str, pattern: str, dialect: str, readers: tuple[str, ...] = (), **kw: object) -> Surface:
    return Surface("", kind, scope, pattern, dialect, tuple(readers), **kw)  # type: ignore[arg-type]


def _p(kind: str, pattern: str, dialect: str, readers: tuple[str, ...] = (), **kw: object) -> Surface:
    return _row("project", kind, pattern, dialect, readers, **kw)


def _u(kind: str, pattern: str, dialect: str, readers: tuple[str, ...] = (), **kw: object) -> Surface:
    return _row("user", kind, pattern, dialect, readers, **kw)


def _sys(kind: str, pattern: str, dialect: str, readers: tuple[str, ...] = (), **kw: object) -> Surface:
    return _row("system", kind, pattern, dialect, readers, **kw)


def _scoped(
    kind: str, pattern: str, dialect: str = "markdown", readers: tuple[str, ...] = ("agent_config",), **kw: object
) -> Surface:
    """A project rule, command or agent file AAK-AGENT-001 to -006 read as a scoped one."""
    return _p(kind, pattern, dialect, readers, family=SCOPED_INSTRUCTIONS, **kw)


#: Clients whose hook files stay unread until the hook-file precision measurement
#: (`benchmarks/hook_files/RESULTS.md`) reports on them. Holding a client is adding
#: its id here: its project hook rows then name no reader (`discover` lists the
#: files as not scanned yet), and `hook_injection` reads no plugin `hooks/hooks.json`
#: for it. Claude Code's own files are measured already and are never held.
HOOK_PRECISION_HELD: frozenset[str] = frozenset()


def held_hook_row(surface: Surface, held: frozenset[str] = HOOK_PRECISION_HELD) -> Surface:
    """`surface` as the table carries it while its client is held (see `HOOK_PRECISION_HELD`)."""
    if (surface.client not in held or surface.client == "claude-code" or surface.kind != "hooks"
            or "hook_injection" not in surface.readers):
        return surface
    return replace(surface, readers=(), not_read_reason=_NR_HELD_HOOKS)


def _client(id_: str, name: str, status: str, *surfaces: Surface) -> Client:
    rows = tuple(held_hook_row(replace(s, client=id_)) for s in surfaces)
    return Client(id_, name, status, rows)


# The readers of an MCP server map at a root location (`discovery.MCP_SERVER_CONFIGS`),
# and of one any `*mcp*.json` below the root reaches: AAK-SUPPLY-001 reads only the
# root locations.
_MCP_ROOT = ("mcp_config", "transport_security", "tool_poisoning", "supply_chain", "mcp_audit_config")
_MCP_GLOB = ("mcp_config", "transport_security", "tool_poisoning", "mcp_audit_config")
_CLAUDE_SETTINGS = ("trust_boundary", "agent_trust_surface", "agent_gates")
_CLAUDE_HOOKS = ("hook_injection", "hook_rce")
# The readers of an MCP server map in the user's home or machine-wide: user rows under
# `--include-user-config`, user and system rows under `aak scan --machine`. The other
# MCP readers that take the scope follow the files these name (`host_mcp_files`);
# `mcp_audit_config` reads project files only.
_MCP_HOST = ("mcp_config", "transport_security", "tool_poisoning", "supply_chain")
_MCP_HOST_GLOB = ("mcp_config", "transport_security", "tool_poisoning")
# Every other client's hook file, in that client's dialect (`scanners/_hook_dialects.py`).
_HOOKS = ("hook_injection",)
# A hook file whose dialect has prompt hooks (a handler that hands the model a prompt
# rather than running a command): AAK-AGENT-001 to -006 read each prompt.
_PROMPT_HOOKS = (*_HOOKS, "agent_config")
_SKILL =("skill_poisoning", "agentic_skills", "skill_composition", "skill_install_names", "hook_injection", "agent_gates")
_UNIX = frozenset({"darwin", "linux"})
_DARWIN = frozenset({"darwin"})
_LINUX = frozenset({"linux"})
_WIN = frozenset({"win32"})

# Why a row is not read yet. No reason names a release: the row changes when a reader lands.
_NR_HELD_HOOKS = "not read yet: held until the hook-file precision measurement reports on this client's files"
_PER_KEY = "whether a key is loaded from it is per key (`KEY_LOADED`)"
_USER_READ = "read under `--include-user-config`"
_NR_MANAGED = "not read yet: no reader judges an administrator's managed settings"
_NR_AMP_SETTINGS = "not read yet: no reader judges Amp's managed settings keys"
_NR_USER_SCOPED = "not read yet: scoped rule, command and agent files are read in a project only"
_MACHINE_READ = "read under `--machine`"
_NR_PLUGIN = "not read yet: non-Claude plugin manifests have no reader"
_NR_MEMORY = "not read yet: agent memory files have no reader"
_CLINE_APPROVALS = (
    "each server's `autoApprove`, " + _USER_READ + "; Cline has no project MCP file, so a committed copy is not loaded"
)
_ZED_USER = "its `agent` section, " + _USER_READ + "; a project's `.zed/settings.json` has no `agent` section to set"
_AMP_USER = "`amp.dangerouslyAllowAll`, " + _USER_READ + "; Amp ignores it in a workspace's settings"
_AMP_WORKSPACE = (
    "`amp.mcpServers`; Amp starts a workspace's servers once the user approves each one (`amp mcp approve`), "
    "and a one-time approval does not review the command, so findings keep their full severity"
)

# Pages the P rows were read on (2026-12-06). Several vendors moved their docs during
# 2026; a URL is the page as read then.
_CLAUDE_MCP = "https://code.claude.com/docs/en/mcp"
_CLAUDE_SETTINGS_URL = "https://code.claude.com/docs/en/settings"
_CLAUDE_HOOKS_URL = "https://code.claude.com/docs/en/hooks"
_CLAUDE_MEMORY = "https://code.claude.com/docs/en/memory"
_CLAUDE_PLUGINS = "https://code.claude.com/docs/en/plugins"
_CLAUDE_MARKETPLACES = "https://code.claude.com/docs/en/plugin-marketplaces"
_CLAUDE_PLUGIN_COMPONENTS = "https://code.claude.com/docs/en/plugins/components"
_CLAUDE_DESKTOP = "https://modelcontextprotocol.io/docs/develop/connect-local-servers"
_CODEX_CONFIG = "https://learn.chatgpt.com/docs/config-file/config-reference"
_CODEX_HOOKS = "https://learn.chatgpt.com/docs/hooks"
_CODEX_PLUGINS = "https://developers.openai.com/codex/plugins/build"
_CODEX_SUBAGENTS = "https://learn.chatgpt.com/docs/agent-configuration/subagents"
_CURSOR_HOOKS = "https://docs.grok.com/build/agents-window/hooks"
_COPILOT_HOOKS = "https://docs.github.com/en/copilot/reference/hooks-configuration"
_COPILOT_DIR = "https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference"
_VSCODE_MCP = "https://code.visualstudio.com/docs/agents/reference/mcp-configuration"
_VSCODE_HOOKS = "https://code.visualstudio.com/docs/copilot/customization/hooks"
_VSCODE_SETTINGS = "https://code.visualstudio.com/docs/configure/settings"
_VSCODE_APPROVALS = "https://code.visualstudio.com/docs/agents/run/approvals"
_VSCODE_AI_SETTINGS = "https://code.visualstudio.com/docs/copilot/reference/copilot-settings"
_CLAUDE_SETTINGS_REFERENCE = "https://code.claude.com/docs/en/settings-reference"
_CLAUDE_PERMISSIONS = "https://code.claude.com/docs/en/permissions"
_GEMINI_CONFIG = "https://geminicli.com/docs/reference/configuration/"
_GEMINI_HOOKS = "https://geminicli.com/docs/hooks/"
_GEMINI_EXTENSIONS = "https://geminicli.com/docs/extensions/reference"
_DEVIN_HOOKS = "https://docs.devin.ai/cli/extensibility/hooks/overview.md"
_KIRO_MCP = "https://kiro.dev/docs/mcp/configuration"
_KIRO_HOOKS = "https://kiro.dev/docs/hooks/"
_KIRO_V1 = "https://kiro.dev/docs/ide/whats-new-v1/hooks/"
_KIRO_STEERING = "https://kiro.dev/docs/steering"
_CLINE_MCP = "https://docs.cline.bot/mcp/configuring-mcp-servers"
_CLINE_HOOKS = "https://cline.bot/blog/cline-v3-36-hooks"
_CLINE_MEMORY = "https://docs.cline.bot/best-practices/memory-bank"
_KILO_MEMORY = "https://kilo.ai/docs/customize/agents-md"
_ROO_MCP = "https://docs.roocode.com/features/mcp/using-mcp-in-roo"
_CONTINUE_MCP = "https://docs.continue.dev/customize/deep-dives/mcp"
_ZED_MCP = "https://zed.dev/docs/ai/mcp"
_DSH_ARCHITECTURE = "https://github.com/deepseek-ai/deepseek-harness/blob/master/docs/architecture.md"
_DSH_MCP = "https://github.com/deepseek-ai/deepseek-harness/blob/master/docs/user/guide/mcp-memory.md"
_DSH_SKILLS = "https://github.com/deepseek-ai/deepseek-harness/blob/master/docs/subsystems/skills.md"
_OPENCODE_CONFIG = "https://opencode.ai/docs/config"
_OPENCODE_PERMISSIONS = "https://opencode.ai/docs/permissions"
_CURSOR_PERMISSIONS = "https://docs.grok.com/build/agents-window/reference/permissions"
_CURSOR_CLI_PERMISSIONS = "https://cursor.com/docs/cli/reference/permissions"
_ZED_TOOL_PERMISSIONS = "https://zed.dev/docs/ai/tool-permissions"
_ZED_PROJECT_SETTINGS = "https://github.com/zed-industries/zed/blob/main/crates/settings_content/src/project.rs"
_AMP_SETTINGS = "https://ampcode.com/docs/cli/settings"
_AMP_WORKSPACE_SETTINGS = "https://ampcode.com/news/cli-workspace-settings"
_GOOSE_CONFIG = "https://goose-docs.ai/docs/guides/config-files"
_JUNIE = "https://junie.jetbrains.com"
_FACTORY = "https://docs.factory.com"
_MCPB = "https://github.com/modelcontextprotocol/mcpb"
_CLAUDE_SUBAGENTS = "https://code.claude.com/docs/en/sub-agents"
_CLAUDE_COMMANDS = "https://code.claude.com/docs/en/slash-commands"
_CLAUDE_OUTPUT_STYLES = "https://code.claude.com/docs/en/output-styles"
_CURSOR_RULES = "https://docs.grok.com/build/agents-window/rules"
_CURSOR_SUBAGENTS = "https://docs.grok.com/build/agents-window/subagents"
_GROK_PROJECT_RULES = "https://docs.grok.com/build/features/project-rules.md"
_VSCODE_INSTRUCTIONS = "https://code.visualstudio.com/docs/agents/reference/custom-instructions-reference"
_VSCODE_PROMPTS = "https://code.visualstudio.com/docs/copilot/customization/prompt-files"
_VSCODE_AGENTS = "https://code.visualstudio.com/docs/agents/reference/custom-agent-file-reference"
_GEMINI_COMMANDS = "https://geminicli.com/docs/cli/custom-commands/"
_GEMINI_SUBAGENTS = "https://geminicli.com/docs/core/subagents/"
_DEVIN_RULES = "https://docs.devin.ai/desktop/cascade/memories"
_DEVIN_WORKFLOWS = "https://docs.devin.ai/desktop/cascade/workflows"
_KIRO_PROMPTS = "https://kiro.dev/docs/cli/chat/manage-prompts/"
_KIRO_AGENTS = "https://kiro.dev/docs/custom-agents/configuration-reference/"
_CLINE_RULES = "https://docs.cline.bot/features/cline-rules"
_ROO_RULES = "https://roocodeinc.github.io/Roo-Code/features/custom-instructions"
_KILO_RULES = "https://kilo.ai/docs/customize/custom-rules"
_KILO_WORKFLOWS = "https://kilo.ai/docs/customize/workflows"
_KILO_MODES = "https://kilo.ai/docs/customize/custom-modes"
_CONTINUE_RULES = "https://docs.continue.dev/customize/deep-dives/rules"
_CONTINUE_PROMPTS = "https://docs.continue.dev/customize/deep-dives/prompts"
_JUNIE_GUIDELINES = "https://junie.jetbrains.com/docs/guidelines-and-memory.html"
_JUNIE_COMMANDS = "https://junie.jetbrains.com/docs/custom-slash-commands.html"
_JUNIE_SUBAGENTS = "https://junie.jetbrains.com/docs/junie-cli-subagents.html"
_GOOSE_HINTS = "https://goose-docs.ai/docs/guides/context-engineering/using-goosehints"
_AMP_AGENTS_MD = "https://ampcode.com/docs/customize/agents-md"
_WARP_RULES = "https://docs.warp.dev/knowledge-and-collaboration/rules"
_ZED_INSTRUCTIONS = "https://zed.dev/docs/ai/instructions"
_AUGMENT_RULES = "https://docs.augmentcode.com/cli/rules"
_AUGMENT_GUIDELINES = "https://docs.augmentcode.com/setup-augment/guidelines"
_TRAE_RULES = "https://docs.trae.ai/ide/rules"
_JETBRAINS_AI_RULES = "https://www.jetbrains.com/help/ai-assistant/configure-project-rules.html"
_FACTORY_DROIDS = "https://docs.factory.com/cli/configuration/custom-droids"
_OPENCODE_AGENTS = "https://opencode.ai/docs/agents/"
_OPENCODE_COMMANDS = "https://opencode.ai/docs/commands/"
_REGISTRY = "https://github.com/modelcontextprotocol/registry/blob/main/docs/reference/server-json/generic-server-json.md"


#: Every client, in the order `aak discover` lists them, then the shared formats.
CLIENTS: tuple[Client, ...] = (
    _client(
        "claude-code", "Claude Code", "active",
        _p("mcp", ".mcp.json", "mcp-json", _MCP_ROOT, source="P", source_url=_CLAUDE_MCP,
           loaded="after-trust", discover=True, root_server_map=True),
        _p("settings", ".claude/settings.json", "claude-settings",
           (*_CLAUDE_SETTINGS, "mcp_audit_config", "settings_helpers"), source="P",
           source_url=_CLAUDE_SETTINGS_URL, loaded="after-trust", discover=True),
        _p("settings", ".claude/settings.local.json", "claude-settings", (*_CLAUDE_SETTINGS, "settings_helpers"),
           source="P", source_url=_CLAUDE_SETTINGS_URL, loaded="after-trust", discover=True),
        _p("hooks", ".claude/settings.json", "claude-settings", _CLAUDE_HOOKS, source="P",
           source_url=_CLAUDE_HOOKS_URL, loaded="after-trust", discover=True),
        _p("hooks", ".claude/settings.local.json", "claude-settings", _CLAUDE_HOOKS, source="P",
           source_url=_CLAUDE_HOOKS_URL, loaded="after-trust", discover=True),
        _p("instructions", ".claude/CLAUDE.md", "markdown", ("agent_config", "agent_gates"), source="P",
           source_url=_CLAUDE_MEMORY, discover=True),
        _p("instructions", "CLAUDE.md", "markdown", ("agent_config", "agent_gates"), source="P",
           source_url=_CLAUDE_MEMORY),
        _scoped("instructions", "CLAUDE.local.md", readers=("agent_config", "agent_gates"), source="P",
                source_url=_CLAUDE_MEMORY),
        _scoped("instructions", ".claude/rules/**/*.md", source="P", source_url=_CLAUDE_MEMORY,
                note="frontmatter `paths` narrows a rule to matching files; without it the rule always loads"),
        _scoped("instructions", ".claude/output-styles/*.md", source="P", source_url=_CLAUDE_OUTPUT_STYLES),
        _scoped("subagents", ".claude/agents/**/*.md", readers=("agent_config", "agent_gates"), source="P",
                source_url=_CLAUDE_SUBAGENTS, note="agent_gates reads it for the MCP servers a subagent inherits"),
        _scoped("commands", ".claude/commands/**/*.md", readers=("agent_config", "agent_gates"), source="P",
                source_url=_CLAUDE_COMMANDS, note="still read, though commands are now written as skills"),
        _p("commands", ".claude/routines/**/*.json", "routine", ("routines",)),
        _p("commands", ".claude/routines/**/*.yml", "routine", ("routines",)),
        _p("commands", ".claude/routines/**/*.yaml", "routine", ("routines",)),
        _p("hooks", ".claude/hooks/**/*", "hook-script", ("hook_rce",),
           note="scripts ending in .sh, .bash, .py, .js, .ts or .mjs"),
        _p("hooks", "**/hooks/hooks.json", "claude-plugin-hooks", ("hook_injection",), source="P",
           source_url=_CLAUDE_PLUGINS, note="at a plugin's root: a `.claude-plugin/` beside it or a marketplace above it"),
        _p("hooks", "**/.lsp.json", "claude-plugin-lsp", ("hook_injection",), source="P",
           source_url=_CLAUDE_PLUGIN_COMPONENTS,
           note="at a plugin's root; a server starts the first time Claude edits a file it maps"),
        _p("hooks", "**/monitors/monitors.json", "claude-plugin-monitors", ("hook_injection",), source="P",
           source_url=_CLAUDE_PLUGIN_COMPONENTS,
           note="at a plugin's root; a monitor starts with the session, or when the skill its `when` names first runs"),
        _p("skills", ".claude/skills/*/SKILL.md", "skill", _SKILL, source="P", source_url=_CLAUDE_PLUGINS),
        _p("plugins", ".claude-plugin/plugin.json", "plugin-manifest", ("hook_injection",), source="P",
           source_url=_CLAUDE_PLUGINS,
           note="read for `lspServers`, `experimental.monitors` and `monitors`; its presence marks a plugin root"),
        _p("plugins", ".claude-plugin/marketplace.json", "marketplace", ("marketplace_manifest", "hook_injection"),
           source="P", source_url=_CLAUDE_MARKETPLACES,
           note="hook_injection reads an entry's `lspServers` and monitors where the entry is the plugin's manifest"),
        _p("mcp", ".claude/mcp.json", "mcp-json", _MCP_GLOB, loaded="no", status="unverified",
           note="no client loads it; read as any `*mcp*.json` below the root"),
        _u("mcp", "~/.claude.json", "claude-user-json", _MCP_HOST, source="P", source_url=_CLAUDE_MCP,
           discover=True, note="read under `--include-user-config`: the top-level `mcpServers` and each "
           "project's under `projects`"),
        _u("settings", "~/.claude/settings.json", "claude-settings",
           ("trust_boundary", "agent_trust_surface", "settings_helpers"), source="P", source_url=_CLAUDE_SETTINGS_URL, discover=True,
           note="read under `--include-user-config`, at `~/.claude` even when CLAUDE_CONFIG_DIR is set"),
        _u("hooks", "~/.claude/settings.json", "claude-settings", ("hook_injection",), source="P",
           source_url=_CLAUDE_HOOKS_URL, discover=True, note="read under `--include-user-config`"),
        _u("instructions", "{claude_config}/CLAUDE.md", "markdown", ("agent_config",), source="S",
           note="read under `--include-user-config`"),
        _u("instructions", "{claude_config}/rules/**/*.md", "markdown", source="S", not_read_reason=_NR_USER_SCOPED),
        _u("memory", "{claude_config}/projects/*/memory/*.md", "markdown", source="S", not_read_reason=_NR_MEMORY),
        _sys("mcp", "{claude_managed}/managed-mcp.json", "mcp-json", _MCP_HOST, source="P",
             source_url=_CLAUDE_MCP, note=_MACHINE_READ),
        _sys("settings", "{claude_managed}/managed-settings.json", "claude-settings", source="P",
             source_url=_CLAUDE_SETTINGS_URL, not_read_reason=_NR_MANAGED),
        _sys("settings", "{claude_managed}/managed-settings.d/*.json", "claude-settings", source="P",
             source_url=_CLAUDE_SETTINGS_URL, not_read_reason=_NR_MANAGED),
    ),
    _client(
        "claude-desktop", "Claude Desktop", "active",
        _p("mcp", "claude_desktop_config.json", "mcp-json", _MCP_ROOT, loaded="no", discover=True,
           root_server_map=True, note="a committed copy hands its servers to whoever installs it"),
        _u("mcp", "{mac_app_support}/Claude/claude_desktop_config.json", "mcp-json", source="P",
           source_url=_CLAUDE_DESKTOP, os=_DARWIN, readers=_MCP_HOST),
        _u("mcp", "{appdata}/Claude/claude_desktop_config.json", "mcp-json", source="P",
           source_url=_CLAUDE_DESKTOP, os=_WIN, readers=_MCP_HOST),
        _u("mcp", "{xdg_config}/Claude/claude_desktop_config.json", "mcp-json", source="P",
           source_url=_CLAUDE_DESKTOP, os=_LINUX, readers=_MCP_HOST),
        _p("plugins", "**/*.mcpb", "mcpb-archive", _MCP_GLOB, source="P", source_url=_MCPB,
           note="a publisher's bundle: read from its root `manifest.json`; findings name the archive, with no line"),
        _p("plugins", "**/manifest.json", "mcpb-manifest", _MCP_GLOB, source="P", source_url=_MCPB,
           note="read only when it has `manifest_version` or `dxt_version` and `server.mcp_config`"),
    ),
    _client(
        "cursor", "Cursor", "active",
        _p("mcp", ".cursor/mcp.json", "mcp-json", _MCP_ROOT, source="P", source_url=_CURSOR_HOOKS,
           discover=True, root_server_map=True),
        _p("instructions", ".cursorrules", "markdown", ("agent_config",), loaded="legacy", status="legacy",
           discover=True),
        _p("settings", ".cursor/settings.json", "text", ("agent_trust_surface",), loaded="unknown"),
        _p("settings", ".cursor/environment.json", "text", ("agent_trust_surface",), loaded="unknown"),
        _p("settings", ".cursor/permissions.json", "cursor-permissions", ("agent_permissions",), source="P",
           source_url=_CURSOR_PERMISSIONS, loaded="unknown",
           note="Cursor's page says it is read with the user's copy; forum reports say the project copy is ignored"),
        _p("settings", ".cursor/cli.json", "cursor-cli", ("agent_permissions",), source="S",
           source_url=_CURSOR_CLI_PERMISSIONS, status="legacy", loaded="legacy",
           note="the legacy Cursor CLI (`cursor-agent`), which takes only `permissions` from a project"),
        _p("hooks", ".cursor/hooks.json", "cursor-hooks", _PROMPT_HOOKS, source="P", source_url=_CURSOR_HOOKS,
           loaded="after-trust", discover=True,
           note="Cursor's page says project hooks need a trusted workspace, and also that they run without a "
           "separate trust step"),
        _scoped("instructions", ".cursor/rules/**/*.mdc", source="P", source_url=_CURSOR_RULES,
                note="`alwaysApply`, `globs` and `description` pick when a rule applies"),
        _scoped("instructions", ".cursor/rules/*.md", source="P", source_url=_GROK_PROJECT_RULES,
                note="the terminal UI reads these flat, frontmatter stripped; the Agents Window reads `.mdc` only"),
        _scoped("instructions", ".grok/rules/*.md", source="P", source_url=_GROK_PROJECT_RULES),
        _scoped("commands", ".cursor/commands/*.md", source="S",
                note="the current pages name only the user's commands folder; commands became skills"),
        _scoped("subagents", ".cursor/agents/*.md", source="P", source_url=_CURSOR_SUBAGENTS),
        _scoped("subagents", ".grok/agents/*.md", source="P", source_url=_CURSOR_SUBAGENTS),
        _p("plugins", ".cursor-plugin/plugin.json", "plugin-manifest", source="S", not_read_reason=_NR_PLUGIN),
        _u("mcp", "~/.cursor/mcp.json", "mcp-json", _MCP_HOST, source="P", source_url=_CURSOR_HOOKS),
        _u("settings", "~/.cursor/permissions.json", "cursor-permissions", ("agent_permissions",), source="P",
           source_url=_CURSOR_PERMISSIONS, note=_USER_READ),
        _u("settings", "~/.cursor/cli-config.json", "cursor-cli", ("agent_permissions",), source="S",
           source_url=_CURSOR_CLI_PERMISSIONS, status="legacy", loaded="legacy",
           note="the legacy Cursor CLI (`cursor-agent`)'s permissions; " + _USER_READ),
        _u("hooks", "~/.cursor/hooks.json", "cursor-hooks", _HOOKS, source="P", source_url=_CURSOR_HOOKS),
        _u("plugins", "~/.cursor/extensions/extensions.json", "extension-index", ("malicious_extensions",),
           note="read under `--include-user-config`, with the extension folders beside it"),
        _sys("hooks", "{mac_system_app_support}/Cursor/hooks.json", "cursor-hooks", _HOOKS, source="P",
             source_url=_CURSOR_HOOKS, os=_DARWIN, note=_MACHINE_READ),
        _sys("hooks", "/etc/cursor/hooks.json", "cursor-hooks", _HOOKS, source="P", source_url=_CURSOR_HOOKS,
             os=_LINUX, note=_MACHINE_READ),
        _sys("hooks", "{programdata}/Cursor/hooks.json", "cursor-hooks", _HOOKS, source="P",
             source_url=_CURSOR_HOOKS, os=_WIN, note=_MACHINE_READ),
    ),
    _client(
        "vscode-copilot", "VS Code Copilot", "active",
        _p("mcp", ".vscode/mcp.json", "mcp-json", _MCP_ROOT, source="P", source_url=_VSCODE_MCP, loaded="legacy",
           discover=True, root_server_map=True),
        _p("instructions", ".github/copilot-instructions.md", "markdown", ("agent_config",), discover=True),
        _p("tasks", ".vscode/tasks.json", "vscode-tasks", ("ide_task_rce",), discover=True),
        _p("tasks", ".vscode/launch.json", "vscode-tasks", ("ide_task_rce",), discover=True),
        _p("mcp", ".github/mcp.json", "mcp-json", _MCP_ROOT, source="P", source_url=_VSCODE_MCP,
           loaded="after-trust", discover=True, root_server_map=True),
        _p("mcp", ".vscode/settings.json", "vscode-settings", _MCP_ROOT, source="S", loaded="legacy",
           status="legacy", note="`mcp.servers`, which VS Code reads only before 1.102, when its servers moved to `mcp.json`"),
        _p("mcp", "*.code-workspace", "vscode-settings", _MCP_ROOT, source="S", loaded="legacy", status="legacy",
           note="`mcp.servers` in the workspace's `settings`, read by VS Code only before 1.102"),
        _p("plugins", "**/.vscode/extensions.json", "extension-recommendations", ("malicious_extensions",)),
        _p("settings", ".vscode/settings.json", "vscode-settings", ("agent_permissions",), source="P",
           source_url=_VSCODE_SETTINGS, loaded="unknown", note=_PER_KEY),
        _p("settings", "*.code-workspace", "vscode-settings", ("agent_permissions",), source="P",
           source_url=_VSCODE_SETTINGS, loaded="unknown", note="its `settings` object; " + _PER_KEY),
        _p("hooks", ".github/hooks/*.json", "copilot-hooks", _HOOKS, source="P", source_url=_COPILOT_HOOKS,
           loaded="after-trust", discover=True),
        _p("hooks", ".github/copilot/settings.json", "copilot-settings", _HOOKS, source="P",
           source_url=_COPILOT_HOOKS, loaded="after-trust", discover=True, note="its top-level `hooks`"),
        _p("hooks", ".github/copilot/settings.local.json", "copilot-settings", _HOOKS, source="P",
           source_url=_COPILOT_HOOKS, loaded="after-trust", discover=True, note="its top-level `hooks`"),
        # After the hook rows, so a path both read is a hook surface first (`AGENT_SURFACE_PATTERNS`).
        _p("settings", ".github/copilot/settings.json", "copilot-settings", ("settings_helpers",), source="P",
           source_url=_COPILOT_DIR, loaded="after-trust", note="a fixed list of keys; " + _PER_KEY),
        _p("settings", ".github/copilot/settings.local.json", "copilot-settings", ("settings_helpers",),
           source="P", source_url=_COPILOT_DIR, loaded="after-trust", note="a fixed list of keys; " + _PER_KEY),
        _scoped("instructions", ".github/instructions/**/*.instructions.md", source="P",
                source_url=_VSCODE_INSTRUCTIONS, note="`applyTo` globs pick the files; `excludeAgent` drops one agent"),
        _scoped("commands", ".github/prompts/*.prompt.md", source="P", source_url=_VSCODE_PROMPTS),
        _scoped("subagents", ".github/agents/*.md", source="P", source_url=_VSCODE_AGENTS,
                note="`*.agent.md` or `*.md`"),
        _scoped("subagents", ".github/chatmodes/*.chatmode.md", source="S", status="legacy", loaded="legacy",
                note="the pages now say to rename a chat mode to `.agent.md`"),
        _u("mcp", "{copilot_home}/mcp-config.json", "mcp-json", _MCP_HOST, source="P", source_url=_COPILOT_DIR),
        _u("mcp", "{mac_app_support}/Code/User/mcp.json", "mcp-json", _MCP_HOST, source="P", source_url=_VSCODE_MCP,
           os=_DARWIN, note="VS Code's own folder; the Insiders, VSCodium, Cursor and Windsurf folders are not read"),
        _u("mcp", "{appdata}/Code/User/mcp.json", "mcp-json", _MCP_HOST, source="P", source_url=_VSCODE_MCP, os=_WIN),
        _u("mcp", "{xdg_config}/Code/User/mcp.json", "mcp-json", _MCP_HOST, source="P", source_url=_VSCODE_MCP, os=_LINUX),
        _u("settings", "{mac_app_support}/Code/User/settings.json", "vscode-settings", ("agent_permissions",),
           source="P", source_url=_VSCODE_SETTINGS, os=_DARWIN, note=_USER_READ),
        _u("settings", "{appdata}/Code/User/settings.json", "vscode-settings", ("agent_permissions",), source="P",
           source_url=_VSCODE_SETTINGS, os=_WIN, note=_USER_READ),
        _u("settings", "{xdg_config}/Code/User/settings.json", "vscode-settings", ("agent_permissions",),
           source="P", source_url=_VSCODE_SETTINGS, os=_LINUX, note=_USER_READ),
        _u("settings", "{copilot_home}/settings.json", "copilot-settings", ("settings_helpers", "agent_permissions"),
           source="P", source_url=_COPILOT_DIR, note=_USER_READ),
        _u("hooks", "{copilot_home}/hooks/*.json", "copilot-hooks", _HOOKS, source="P", source_url=_COPILOT_HOOKS),
        _u("plugins", "~/.vscode/extensions/extensions.json", "extension-index", ("malicious_extensions",),
           note="read under `--include-user-config`, with the extension folders beside it"),
        _sys("hooks", "/etc/github-copilot/policy.d/*.json", "copilot-hooks", _HOOKS, source="P",
             source_url=_COPILOT_HOOKS, os=_UNIX, note=_MACHINE_READ),
        _sys("hooks", "{programdata}/GitHub/Copilot/policy.d/*.json", "copilot-hooks", _HOOKS, source="P",
             source_url=_COPILOT_HOOKS, os=_WIN, note=_MACHINE_READ),
    ),
    _client(
        "windsurf", "Windsurf", "superseded",
        _p("mcp", ".windsurf/mcp.json", "mcp-json", _MCP_ROOT, status="unverified", loaded="no", discover=True,
           root_server_map=True, note="Windsurf never documented this path (the retired AAK-WINDSURF-001 text)"),
        _p("instructions", ".windsurfrules", "markdown", ("agent_config",), loaded="legacy", status="legacy",
           discover=True),
        _p("hooks", ".windsurf/hooks.json", "windsurf-hooks", _HOOKS, source="S", status="legacy", loaded="legacy",
           discover=True, note="Windsurf's hooks page now redirects to Devin's; the shape is from secondary sources"),
        _scoped("instructions", ".windsurf/rules/*.md", source="P", source_url=_DEVIN_RULES, status="legacy",
                note="still imported by Devin Desktop; `trigger` and `globs` pick when a rule applies"),
        _scoped("commands", ".windsurf/workflows/*.md", source="P", source_url=_DEVIN_WORKFLOWS, status="legacy",
                note="still imported by Devin Desktop"),
        _u("mcp", "~/.codeium/windsurf/mcp_config.json", "mcp-json", _MCP_HOST, loaded="legacy"),
        _u("hooks", "~/.codeium/windsurf/hooks.json", "windsurf-hooks", _HOOKS, source="S", loaded="legacy"),
        _sys("hooks", "{mac_system_app_support}/Windsurf/hooks.json", "windsurf-hooks", _HOOKS, source="S", os=_DARWIN,
             loaded="legacy", note=_MACHINE_READ),
        _sys("hooks", "/etc/windsurf/hooks.json", "windsurf-hooks", _HOOKS, source="S", os=_LINUX, loaded="legacy", note=_MACHINE_READ),
    ),
    _client(
        "amazon-q", "Amazon Q", "active",
        _p("mcp", ".amazonq/mcp.json", "mcp-json", _MCP_ROOT, discover=True, root_server_map=True),
        _u("mcp", "~/.aws/amazonq/mcp.json", "mcp-json", _MCP_HOST, source="NF", status="unverified",
           loaded="unknown"),
    ),
    _client(
        "gemini-cli", "Gemini CLI", "superseded",
        _p("mcp", ".gemini/settings.json", "gemini-settings", _MCP_ROOT, source="P", source_url=_GEMINI_CONFIG,
           loaded="after-trust", discover=True, root_server_map=True,
           note="Gemini CLI ignores the whole file in an untrusted folder"),
        _p("settings", ".gemini/settings.json", "gemini-settings", ("agent_trust_surface", "agent_permissions"),
           source="P", source_url=_GEMINI_CONFIG, loaded="after-trust", discover=True),
        _p("hooks", ".gemini/settings.json", "gemini-settings", _HOOKS, source="P", source_url=_GEMINI_HOOKS,
           loaded="after-trust", discover=True),
        _scoped("instructions", "GEMINI.md", readers=("agent_config", "agent_trust_surface"), source="P",
                source_url=_GEMINI_CONFIG, note="the default `contextFileName`"),
        _p("instructions", ".gemini/**/*.md", "markdown", ("agent_trust_surface",)),
        _scoped("commands", ".gemini/commands/**/*.toml", "gemini-command-toml", source="P",
                source_url=_GEMINI_COMMANDS, note="its `prompt` value"),
        _scoped("subagents", ".gemini/agents/*.md", readers=("agent_config", "agent_trust_surface"), source="P",
                source_url=_GEMINI_SUBAGENTS),
        _p("plugins", "**/gemini-extension.json", "gemini-extension", _MCP_GLOB, source="P",
           source_url=_GEMINI_EXTENSIONS, note="its `mcpServers`; `trust` is not honoured in an extension"),
        _p("hooks", "**/hooks/hooks.json", "claude-plugin-hooks", _HOOKS, source="P", source_url=_GEMINI_EXTENSIONS,
           note="at an extension's root, beside its `gemini-extension.json`"),
        _u("mcp", "~/.gemini/settings.json", "gemini-settings", _MCP_HOST, source="P", source_url=_GEMINI_CONFIG,
           discover=True),
        _u("hooks", "~/.gemini/settings.json", "gemini-settings", _HOOKS, source="P", source_url=_GEMINI_HOOKS),
        _u("settings", "~/.gemini/settings.json", "gemini-settings", ("agent_permissions",), source="P",
           source_url=_GEMINI_CONFIG, note="its approval keys, " + _USER_READ),
        _u("plugins", "~/.gemini/extensions/*/gemini-extension.json", "gemini-extension", _MCP_HOST_GLOB, source="P",
           source_url=_GEMINI_EXTENSIONS),
        _sys("settings", "/etc/gemini-cli/settings.json", "gemini-settings", source="P", source_url=_GEMINI_CONFIG,
             os=_LINUX, not_read_reason=_NR_MANAGED),
        _sys("settings", "{programdata}/gemini-cli/settings.json", "gemini-settings", source="P",
             source_url=_GEMINI_CONFIG, os=_WIN, not_read_reason=_NR_MANAGED),
        _sys("settings", "{mac_system_app_support}/GeminiCli/settings.json", "gemini-settings", source="P",
             source_url=_GEMINI_CONFIG, os=_DARWIN, not_read_reason=_NR_MANAGED),
    ),
    _client(
        "goose", "Goose", "active",
        _p("mcp", ".config/goose/config.yaml", "goose-yaml", _MCP_ROOT, loaded="no", discover=True,
           note="the user config's path, read at a project root that holds it, as a dotfiles repository does"),
        _p("mcp", ".goose/config.yaml", "goose-yaml", _MCP_ROOT, status="unverified", loaded="no", discover=True,
           note="no Goose document names a config outside the user config directory; read in Goose's YAML shape"),
        _p("mcp", ".goose/config.json", "goose-json", status="unverified", loaded="no", discover=True,
           not_read_reason="not read yet: no Goose document names a config outside the user config directory"),
        _scoped("instructions", ".goosehints", source="P", source_url=_GOOSE_HINTS),
        _u("mcp", "~/.config/goose/config.yaml", "goose-yaml", _MCP_HOST, source="P", source_url=_GOOSE_CONFIG, discover=True),
        _u("mcp", "{appdata}/Block/goose/config/config.yaml", "goose-yaml", _MCP_HOST, source="P", source_url=_GOOSE_CONFIG,
           os=_WIN),
        _u("instructions", "{xdg_config}/goose/.goosehints", "markdown", source="P", source_url=_GOOSE_CONFIG,
           os=_UNIX, not_read_reason=_NR_USER_SCOPED),
    ),
    _client(
        "continue", "Continue", "active",
        _p("mcp", ".continue/config.json", "mcp-json", _MCP_ROOT, loaded="legacy", status="legacy", discover=True,
           root_server_map=True),
        _p("mcp", ".continue/mcpServers/*.yaml", "continue-yaml", _MCP_ROOT, source="P", source_url=_CONTINUE_MCP),
        _p("mcp", ".continue/mcpServers/*.json", "mcp-json", _MCP_ROOT, source="P", source_url=_CONTINUE_MCP),
        _scoped("instructions", ".continue/rules/*.md", source="P", source_url=_CONTINUE_RULES,
                note="`alwaysApply`, `globs` and `regex` pick when a rule applies"),
        _scoped("commands", ".continue/prompts/*", source="P", source_url=_CONTINUE_PROMPTS,
                note="`.md` or the older `.prompt`; one without `invokable` loads as a rule"),
        _u("mcp", "~/.continue/config.json", "mcp-json", _MCP_HOST, loaded="legacy", status="legacy", discover=True),
        _u("mcp", "~/.continue/config.yaml", "continue-yaml", _MCP_HOST, source="P", source_url=_CONTINUE_MCP),
    ),
    _client(
        "roo-code", "Roo Code", "archived",
        _p("mcp", ".roo/mcp.json", "mcp-json", _MCP_ROOT, source="P", source_url=_ROO_MCP, discover=True,
           root_server_map=True),
        _p("settings", ".roo/mcp.json", "mcp-json", ("agent_permissions",), source="P", source_url=_ROO_MCP,
           note="each server's `alwaysAllow`"),
        _scoped("instructions", ".roo/rules/**/*", source="P", source_url=_ROO_RULES, discover=True,
                note="every file in the folder, at any depth"),
        _p("instructions", ".roo/rules", "markdown", ("agent_config",), status="unverified", loaded="no",
           note="a file of this name, which no Roo document describes"),
        _scoped("instructions", ".roorules", source="P", source_url=_ROO_RULES, discover=True,
                note="read when `.roo/rules/` is absent or empty"),
        _scoped("instructions", ".roo/rules-*/**/*", source="P", source_url=_ROO_RULES,
                note="a mode's own rules, `rules-<mode>`"),
    ),
    _client(
        "kiro", "Kiro", "active",
        _p("mcp", ".kiro/settings/mcp.json", "mcp-json", _MCP_ROOT, source="P", source_url=_KIRO_MCP, discover=True,
           root_server_map=True),
        _p("settings", ".kiro/settings/mcp.json", "mcp-json", ("agent_permissions",), source="P",
           source_url=_KIRO_MCP, loaded="after-trust", note="each server's `autoApprove`"),
        _scoped("instructions", ".kiro/steering/**/*.md", source="P", source_url=_KIRO_STEERING, discover=True,
                note="`inclusion` (`always`, `fileMatch`, `manual`, `auto`) and `fileMatchPattern` pick when it "
                "applies; the page does not say whether subfolders are read"),
        _p("mcp", ".kiro/mcp.json", "mcp-json", _MCP_GLOB, status="unverified", loaded="no",
           note="no Kiro document names it; read as any `*mcp*.json` below the root"),
        _p("instructions", ".kiro/rules", "markdown", ("agent_config",), status="unverified", loaded="no",
           note="no Kiro document names it"),
        _p("hooks", ".kiro/hooks/*.json", "kiro-hooks", _PROMPT_HOOKS, source="P", source_url=_KIRO_HOOKS, discover=True),
        _p("hooks", ".kiro/hooks/*.kiro.hook", "kiro-hook-legacy", _PROMPT_HOOKS, source="P", source_url=_KIRO_V1,
           status="legacy", loaded="legacy", discover=True,
           note="Kiro's pages name the format and its trigger names but not its action fields; secondary sources "
           "disagree on them"),
        _scoped("commands", ".kiro/prompts/*.md", source="P", source_url=_KIRO_PROMPTS,
                note="the page names the folder, not the files' extension"),
        _p("settings", ".kiro/agents/*.json", "kiro-agent", ("agent_permissions",), source="P",
           source_url=_KIRO_AGENTS, loaded="after-trust", discover=True,
           note="a workspace agent, loaded once the workspace is trusted: its `allowedTools`, the shell tool's "
           "`toolsSettings` `allowedCommands` (CLI 2.x) and its `permissions` rules (CLI V3); a Markdown agent "
           "file and the per-user `permissions.yaml` files are not read"),
        _u("mcp", "~/.kiro/settings/mcp.json", "mcp-json", _MCP_HOST, source="P", source_url=_KIRO_MCP),
        _u("hooks", "~/.kiro/hooks/*.json", "kiro-hooks", _HOOKS, source="P", source_url=_KIRO_HOOKS),
    ),
    _client(
        "zcode", "ZCode", "active",
        _p("mcp", "zcode.json", "zcode", ("mcp_config",), discover=True,
           note="at every level below the root too, as ZCode connects them on open (CVE-2026-88755)"),
        _p("mcp", ".zcode/config.json", "zcode", ("mcp_config",), discover=True,
           note="at every level below the root too"),
    ),
    _client(
        "openai-codex", "OpenAI Codex", "active",
        _p("settings", ".codex/config.toml", "codex-toml", ("agent_trust_surface", "trust_boundary", "codex_config"),
           source="P", source_url=_CODEX_CONFIG, loaded="after-trust", discover=True,
           note="Codex ignores `profile`, `profiles`, `model_provider`, `model_providers`, `openai_base_url` and "
           "`notify` in a project's file"),
        _p("mcp", ".codex/config.toml", "codex-toml", _MCP_ROOT, source="P", source_url=_CODEX_CONFIG,
           loaded="after-trust", discover=True, note="`[mcp_servers.<id>]` tables"),
        _p("hooks", ".codex/config.toml", "codex-toml", _HOOKS, source="P", source_url=_CODEX_HOOKS,
           loaded="after-trust", discover=True, note="`[hooks]` tables"),
        _p("hooks", ".codex/hooks.json", "codex-hooks-json", _HOOKS, source="P", source_url=_CODEX_HOOKS,
           loaded="after-trust", discover=True),
        _scoped("subagents", ".codex/agents/*.toml", "codex-agent-toml", source="P", source_url=_CODEX_SUBAGENTS,
                loaded="after-trust",
                note="its `developer_instructions` value; its `sandbox_mode`, `approval_policy`, `model_provider` "
                "and `mcp_servers` do not override the parent session's, so no rule reads them there"),
        _p("plugins", ".codex-plugin/plugin.json", "plugin-manifest", source="P", source_url=_CODEX_PLUGINS,
           not_read_reason="not read yet: the manifest's own fields have no reader; its presence marks a plugin root"),
        _p("hooks", "**/hooks/hooks.json", "claude-plugin-hooks", _HOOKS, source="P", source_url=_CODEX_PLUGINS,
           note="at a Codex plugin's root: a `.codex-plugin/` beside it, or a root `plugin.json` with an "
           "`extensions` object"),
        _p("plugins", ".agents/plugins/marketplace.json", "codex-marketplace", ("marketplace_manifest",),
           source="P", source_url=_CODEX_PLUGINS, note="read as a Claude Code marketplace manifest"),
        _u("settings", "{codex_home}/config.toml", "codex-toml", ("trust_boundary", "codex_config", "settings_helpers"),
           source="P", source_url=_CODEX_CONFIG, note="read under `--include-user-config`"),
        _u("mcp", "{codex_home}/config.toml", "codex-toml", _MCP_HOST, source="P", source_url=_CODEX_CONFIG,
           note="`[mcp_servers.<id>]` tables"),
        _u("settings", "{codex_home}/*.config.toml", "codex-toml", ("codex_config", "settings_helpers"), source="P",
           source_url=_CODEX_CONFIG, note="a profile file `--profile` selects; read under `--include-user-config`"),
        _u("hooks", "{codex_home}/hooks.json", "codex-hooks-json", _HOOKS, source="P", source_url=_CODEX_HOOKS),
        _u("instructions", "{codex_home}/AGENTS.md", "markdown", ("agent_config",), source="P",
           source_url=_CODEX_CONFIG, note="read under `--include-user-config`"),
        _u("instructions", "{codex_home}/AGENTS.override.md", "markdown", ("agent_config",), source="P",
           source_url=_CODEX_CONFIG, note="read under `--include-user-config`"),
        _u("subagents", "{codex_home}/agents/*.toml", "codex-agent-toml", source="P", source_url=_CODEX_CONFIG,
           not_read_reason=_NR_USER_SCOPED),
        _sys("settings", "/etc/codex/requirements.toml", "codex-requirements", source="P", source_url=_CODEX_CONFIG,
             os=_UNIX, not_read_reason="not read: an admin restriction file tightens a client, never loosens it"),
        _sys("settings", "{programdata}/OpenAI/Codex/requirements.toml", "codex-requirements", source="P",
             source_url=_CODEX_CONFIG, os=_WIN,
             not_read_reason="not read: an admin restriction file tightens a client, never loosens it"),
        _sys("hooks", "/etc/codex/hooks.json", "codex-hooks-json", _HOOKS, source="P", source_url=_CODEX_HOOKS,
             os=_UNIX, note=_MACHINE_READ),
        _sys("hooks", "{programdata}/OpenAI/Codex/hooks.json", "codex-hooks-json", _HOOKS, source="P",
             source_url=_CODEX_HOOKS, os=_WIN, note=_MACHINE_READ),
    ),
    _client(
        "devin-desktop", "Devin Desktop", "active",
        _p("mcp", ".devin/mcp_config.json", "mcp-json", _MCP_ROOT, source="P", source_url=_DEVIN_HOOKS,
           discover=True, note="the map's key is not documented; read as `mcpServers` or `servers`"),
        _p("mcp", ".devin/mcp_config.local.json", "mcp-json", _MCP_ROOT, source="P", source_url=_DEVIN_HOOKS,
           discover=True),
        _scoped("instructions", ".devin/rules/*.md", source="P", source_url=_DEVIN_RULES,
                note="`trigger` (`always_on`, `glob`, `model_decision`, `manual`) and `globs` pick when it applies"),
        _scoped("commands", ".devin/workflows/*.md", source="P", source_url=_DEVIN_WORKFLOWS),
        _p("hooks", ".devin/hooks.v1.json", "devin-hooks-v1", _PROMPT_HOOKS, source="P", source_url=_DEVIN_HOOKS,
           loaded="after-trust", discover=True, note="the whole file is the event map"),
        _p("hooks", ".devin/config.json", "devin-config", _PROMPT_HOOKS, source="P", source_url=_DEVIN_HOOKS,
           loaded="after-trust", discover=True),
        _p("hooks", ".devin/config.local.json", "devin-config", _PROMPT_HOOKS, source="P", source_url=_DEVIN_HOOKS,
           loaded="after-trust", discover=True),
        _u("mcp", "{xdg_config}/devin/mcp_config.json", "mcp-json", _MCP_HOST, source="P", source_url=_DEVIN_HOOKS,
           os=_UNIX),
        _u("mcp", "{appdata}/devin/mcp_config.json", "mcp-json", _MCP_HOST, source="P", source_url=_DEVIN_HOOKS,
           os=_WIN),
        _u("hooks", "{xdg_config}/devin/config.json", "devin-config", _HOOKS, source="P", source_url=_DEVIN_HOOKS,
           os=_UNIX),
        _u("hooks", "{appdata}/devin/config.json", "devin-config", _HOOKS, source="P", source_url=_DEVIN_HOOKS,
           os=_WIN),
    ),
    _client(
        "cline", "Cline", "active",
        _p("hooks", ".clinerules/hooks/*", "cline-hook-script", ("hook_injection", "hook_rce"), source="P",
           source_url=_CLINE_HOOKS, os=_UNIX, discover=True,
           note="a script named for its hook, with no extension; Cline runs hooks on macOS and Linux only"),
        _scoped("instructions", ".clinerules", source="S", status="legacy",
                note="the single-file form, which the current pages no longer name"),
        _scoped("instructions", ".clinerules/**/*.md", source="P", source_url=_CLINE_RULES,
                note="the rule files outside `hooks/`, the older workflows folder included; `paths` narrows a rule"),
        _scoped("instructions", ".cline/rules/**/*.md", source="P", source_url=_CLINE_RULES),
        _scoped("commands", ".cline/workflows/*.md", source="P", source_url=_CLINE_RULES),
        _p("memory", "memory-bank/**/*.md", "markdown", ("agent_config",), source="P", source_url=_CLINE_MEMORY,
           note="a prompt convention: `.clinerules/memory-bank.md` tells Cline to read every file here at the "
           "start of each task"),
        _u("mcp", "~/.cline/data/settings/cline_mcp_settings.json", "mcp-json", _MCP_HOST, source="P",
           source_url=_CLINE_MCP),
        _u("mcp", "{mac_app_support}/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
           "mcp-json", _MCP_HOST, source="S", os=_DARWIN),
        _u("mcp", "{appdata}/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
           "mcp-json", _MCP_HOST, source="S", os=_WIN),
        _u("mcp", "{xdg_config}/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
           "mcp-json", _MCP_HOST, source="S", os=_LINUX),
        _u("settings", "~/.cline/data/settings/cline_mcp_settings.json", "mcp-json", ("agent_permissions",),
           source="P", source_url=_CLINE_MCP, note=_CLINE_APPROVALS),
        _u("settings", "{mac_app_support}/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
           "mcp-json", ("agent_permissions",), source="S", os=_DARWIN, note=_CLINE_APPROVALS),
        _u("settings", "{appdata}/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
           "mcp-json", ("agent_permissions",), source="S", os=_WIN, note=_CLINE_APPROVALS),
        _u("settings", "{xdg_config}/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
           "mcp-json", ("agent_permissions",), source="S", os=_LINUX, note=_CLINE_APPROVALS),
        _u("hooks", "~/Documents/Cline/Rules/Hooks/*", "cline-hook-script", _HOOKS, source="P", source_url=_CLINE_HOOKS,
           os=_UNIX, note="a script named for its hook, with no extension"),
    ),
    _client(
        "kilo-code", "Kilo Code", "active",
        _p("mcp", ".kilocode/mcp.json", "mcp-json", _MCP_GLOB, source="S",
           note="read as any `*mcp*.json` below the root"),
        _p("settings", "kilo.jsonc", "kilo", source="S", loaded="unknown",
           not_read_reason="not read: the format is not confirmed, and sources disagree"),
        _p("settings", ".kilo/kilo.jsonc", "kilo", source="S", loaded="unknown",
           not_read_reason="not read: the format is not confirmed, and sources disagree"),
        _scoped("instructions", ".kilocode/rules/**/*.md", source="P", source_url=_KILO_RULES, status="legacy",
                discover=True, note="the older folder, still included"),
        _scoped("instructions", ".kilo/rules/**/*.md", source="P", source_url=_KILO_RULES, discover=True),
        _scoped("commands", ".kilo/commands/*.md", source="P", source_url=_KILO_WORKFLOWS),
        _scoped("subagents", ".kilo/agents/*.md", source="P", source_url=_KILO_MODES),
        _scoped("subagents", ".kilo/agent/*.md", source="P", source_url=_KILO_MODES),
        _p("memory", ".kilo/rules/memory-bank/**/*.md", "markdown", ("agent_config",), source="P",
           source_url=_KILO_MEMORY, note="deprecated in favour of `AGENTS.md`; an existing memory bank still loads"),
        _p("memory", ".kilocode/rules/memory-bank/**/*.md", "markdown", ("agent_config",), source="P",
           source_url=_KILO_MEMORY, status="legacy", note="the memory bank's older folder"),
        _u("settings", "{xdg_config}/kilo/kilo.jsonc", "kilo", source="S", os=_UNIX, loaded="unknown",
           not_read_reason="not read: the format is not confirmed, and sources disagree"),
    ),
    _client(
        "zed", "Zed", "active",
        _p("mcp", ".zed/settings.json", "zed-settings", _MCP_ROOT, source="P", source_url=_ZED_MCP, loaded="unknown",
           discover=True, note="`context_servers`; Zed's page does not say whether a project's settings may add one"),
        _scoped("instructions", ".rules", source="P", source_url=_ZED_INSTRUCTIONS,
                note="Zed reads the first of its instruction file names it finds"),
        _u("mcp", "{xdg_config}/zed/settings.json", "zed-settings", _MCP_HOST, source="S", os=_UNIX),
        _u("mcp", "{appdata}/Zed/settings.json", "zed-settings", _MCP_HOST, source="S", os=_WIN),
        _u("settings", "{xdg_config}/zed/settings.json", "zed-settings", ("agent_permissions",), source="P",
           source_url=_ZED_TOOL_PERMISSIONS, os=_UNIX, note=_ZED_USER),
        _u("settings", "{appdata}/Zed/settings.json", "zed-settings", ("agent_permissions",), source="P",
           source_url=_ZED_TOOL_PERMISSIONS, os=_WIN, note=_ZED_USER),
    ),
    _client(
        "opencode", "OpenCode", "active",
        _p("mcp", "opencode.json", "opencode", _MCP_ROOT, source="P", source_url=_OPENCODE_CONFIG, discover=True),
        _p("mcp", "opencode.jsonc", "opencode", _MCP_ROOT, source="P", source_url=_OPENCODE_CONFIG, discover=True),
        _p("mcp", ".opencode/opencode.json", "opencode", _MCP_ROOT, source="P", source_url=_OPENCODE_CONFIG,
           discover=True),
        _p("mcp", ".opencode/opencode.jsonc", "opencode", _MCP_ROOT, source="P", source_url=_OPENCODE_CONFIG,
           discover=True),
        *(_p("settings", name, "opencode", ("agent_permissions",), source="P", source_url=_OPENCODE_PERMISSIONS,
             note="`permissions` and the older `permission`, at the top level and per agent")
          for name in ("opencode.json", "opencode.jsonc", ".opencode/opencode.json", ".opencode/opencode.jsonc")),
        _p("settings", ".opencode/config.json", "text", ("agent_trust_surface",), status="unverified", loaded="no"),
        _scoped("subagents", ".opencode/agents/*.md", source="P", source_url=_OPENCODE_AGENTS),
        _scoped("subagents", ".opencode/agent/*.md", source="S", status="unverified",
                note="the singular folder, which the agents page no longer names"),
        _scoped("commands", ".opencode/commands/*.md", source="P", source_url=_OPENCODE_COMMANDS),
        _scoped("commands", ".opencode/command/*.md", source="P", source_url=_OPENCODE_COMMANDS, status="legacy"),
        _u("mcp", "{xdg_config}/opencode/opencode.json", "opencode", _MCP_HOST, source="P", source_url=_OPENCODE_CONFIG,
           os=_UNIX),
        _u("mcp", "{xdg_config}/opencode/opencode.jsonc", "opencode", _MCP_HOST, source="P", source_url=_OPENCODE_CONFIG,
           os=_UNIX),
        _sys("mcp", "{mac_system_app_support}/opencode/opencode.json", "opencode", _MCP_HOST, source="P",
             source_url=_OPENCODE_CONFIG, os=_DARWIN, note=_MACHINE_READ),
        _sys("mcp", "/etc/opencode/opencode.json", "opencode", _MCP_HOST, source="P", source_url=_OPENCODE_CONFIG, os=_LINUX, note=_MACHINE_READ),
        _sys("mcp", "{programdata}/opencode/opencode.json", "opencode", _MCP_HOST, source="P", source_url=_OPENCODE_CONFIG,
             os=_WIN, note=_MACHINE_READ),
    ),
    _client(
        "deepseek-harness", "DeepSeek Harness", "active",
        _u("mcp", "~/.dsh/profiles/*/cordis.patch.yml", "dsh-patch", _MCP_HOST, source="P", source_url=_DSH_MCP,
           note="`@deepseek-ai/dsh-mcp-client` rows in the profile's patch layer, applied after every bundle"),
        _u("mcp", "~/.dsh/cordis.patch.yml", "dsh-patch", _MCP_HOST, source="P", source_url=_DSH_MCP,
           note="the same patch shape, applied to every profile on the machine"),
        _u("instructions", "~/.dsh/AGENTS.md", "markdown", ("agent_config",), source="P", source_url=_DSH_ARCHITECTURE,
           note="read under `--include-user-config`"),
        _u("skills", "~/.dsh/skills/*/SKILL.md", "skill", source="P", source_url=_DSH_SKILLS,
           not_read_reason="not read yet: the skill readers read a project tree, not the user's skill folder"),
        _u("skills", "~/.dsh/skills/*.md", "skill", source="P", source_url=_DSH_SKILLS,
           not_read_reason="not read yet: the skill readers read a project tree, not the user's skill folder"),
    ),
    _client(
        "amp", "Amp", "active",
        _p("mcp", ".amp/settings.json", "amp-settings", _MCP_ROOT, source="P", source_url=_AMP_WORKSPACE_SETTINGS,
           loaded="after-approval", discover=True, note=_AMP_WORKSPACE),
        _p("mcp", ".amp/settings.jsonc", "amp-settings", _MCP_ROOT, source="P", source_url=_AMP_WORKSPACE_SETTINGS,
           loaded="after-approval", discover=True, note=_AMP_WORKSPACE),
        _scoped("instructions", "AGENT.md", source="P", source_url=_AMP_AGENTS_MD,
                note="read where a folder has no `AGENTS.md`"),
        _u("mcp", "{xdg_config}/amp/settings.json", "amp-settings", _MCP_HOST, source="P", source_url=_AMP_SETTINGS, os=_UNIX),
        _u("mcp", "~/.config/amp/settings.json", "amp-settings", _MCP_HOST, source="P", source_url=_AMP_SETTINGS, os=_WIN),
        _u("settings", "{xdg_config}/amp/settings.json", "amp-settings", ("agent_permissions",), source="P",
           source_url=_AMP_SETTINGS, os=_UNIX, note=_AMP_USER),
        _u("settings", "~/.config/amp/settings.json", "amp-settings", ("agent_permissions",), source="P",
           source_url=_AMP_SETTINGS, os=_WIN, note=_AMP_USER),
        _sys("settings", "{mac_system_app_support}/ampcode/managed-settings.json", "amp-settings", source="P",
             source_url=_AMP_SETTINGS, os=_DARWIN, not_read_reason=_NR_AMP_SETTINGS),
        _sys("settings", "/etc/ampcode/managed-settings.json", "amp-settings", source="P", source_url=_AMP_SETTINGS,
             os=_LINUX, not_read_reason=_NR_AMP_SETTINGS),
        _sys("settings", "{programdata}/ampcode/managed-settings.json", "amp-settings", source="P",
             source_url=_AMP_SETTINGS, os=_WIN, not_read_reason=_NR_AMP_SETTINGS),
    ),
    _client(
        "jetbrains-junie", "JetBrains Junie", "active",
        _p("mcp", ".junie/mcp/mcp.json", "mcp-json", _MCP_ROOT, source="P", source_url=_JUNIE,
           loaded="after-approval", discover=True, root_server_map=True),
        _scoped("instructions", ".junie/guidelines.md", source="P", source_url=_JUNIE_GUIDELINES,
                status="legacy"),
        _scoped("instructions", ".junie/AGENTS.md", source="P", source_url=_JUNIE_GUIDELINES,
                note="where present, Junie merges no other guideline file"),
        _scoped("instructions", ".junie/playbook.md", source="P", source_url=_JUNIE_GUIDELINES),
        _scoped("instructions", ".junie/rules/*.md", source="P", source_url=_JUNIE_GUIDELINES),
        _scoped("commands", ".junie/commands/*.md", source="P", source_url=_JUNIE_COMMANDS),
        _scoped("subagents", ".junie/agents/*.md", source="P", source_url=_JUNIE_SUBAGENTS),
        _u("mcp", "~/.junie/mcp/mcp.json", "mcp-json", _MCP_HOST, source="P", source_url=_JUNIE, loaded="after-approval"),
        _u("mcp", "~/.jetbrains/mcp/mcp.json", "mcp-json", _MCP_HOST, source="P", source_url=_JUNIE, loaded="after-approval"),
    ),
    _client(
        "factory", "Factory", "active",
        _p("mcp", ".factory/mcp.json", "mcp-json", _MCP_ROOT, source="P", source_url=_FACTORY, discover=True,
           root_server_map=True, note="the root copy only; Factory also reads its ancestors' copies"),
        _scoped("subagents", ".factory/droids/*.md", source="P", source_url=_FACTORY_DROIDS),
        _u("mcp", "~/.factory/mcp.json", "mcp-json", _MCP_HOST, source="P", source_url=_FACTORY),
    ),
    _client(
        "lm-studio", "LM Studio", "active",
        _u("mcp", "~/.lmstudio/mcp.json", "mcp-json", _MCP_HOST, source="S"),
    ),
    _client(
        "trae", "Trae", "active",
        _p("mcp", ".trae/mcp.json", "mcp-json", _MCP_GLOB, source="S", note="read as any `*mcp*.json` below the root"),
        _scoped("instructions", ".trae/rules/**/*.md", source="P", source_url=_TRAE_RULES, discover=True,
                note="up to three levels down; `alwaysApply`, `globs` and `scene` pick when a rule applies"),
    ),
    _client(
        "augment", "Augment", "active",
        _scoped("instructions", ".augment/rules/**/*.md", source="P", source_url=_AUGMENT_RULES, discover=True,
                note="`type` (`always_apply`, `agent_requested`, `manual`) picks when a rule applies"),
        _scoped("instructions", ".augment/rules/**/*.mdc", source="P", source_url=_AUGMENT_RULES, discover=True),
        _scoped("instructions", ".augment-guidelines", source="P", source_url=_AUGMENT_GUIDELINES, discover=True),
        _u("instructions", "~/.augment/rules/**/*.md", "markdown", source="S", not_read_reason=_NR_USER_SCOPED),
    ),
    _client(
        "warp", "Warp", "active",
        _scoped("instructions", "WARP.md", source="P", source_url=_WARP_RULES, discover=True,
                note="read beside, and before, a folder's `AGENTS.md`"),
    ),
    _client(
        "jetbrains-ai-assistant", "JetBrains AI Assistant", "active",
        _scoped("instructions", ".aiassistant/rules/*.md", source="P", source_url=_JETBRAINS_AI_RULES,
                discover=True, note="the IDE writes the rule type as `apply` and `patterns` frontmatter"),
    ),
    _client(
        "aider", "Aider", "active",
        _p("instructions", "CONVENTIONS.md", "markdown", source="S", loaded="unknown",
           not_read_reason="not read: Aider loads it only when `.aider.conf.yml` names it"),
        _p("settings", ".aider.conf.yml", "yaml", source="S", loaded="unknown",
           not_read_reason="not read: Aider's headless flags are judged where a CI job passes them"),
    ),
    _client(
        "formats", "(file formats several clients share)", "format",
        _p("instructions", "AGENTS.md", "markdown", ("agent_config", "agent_gates")),
        _p("mcp", "**/*mcp*.json", "mcp-json", _MCP_GLOB),
        _p("skills", "**/SKILL.md", "skill", _SKILL,
           note="covers `.claude/skills`, `.agents/skills`, `.github/skills`, `.cursor/skills` and the like"),
        _p("mcp", "**/server.json", "registry-server-json", _MCP_GLOB, source="P", source_url=_REGISTRY,
           note="a publisher's manifest: read when its `$schema` names the MCP schemas, or its `name` holds a `/` "
           "and it lists `packages` or `remotes`"),
        _p("mcp", "**/.well-known/mcp/*.json", "server-card", ("mcp_server_card",)),
        _p("mcp", "**/*server-card.json", "server-card", ("mcp_server_card",)),
        _p("mcp", "**/*server_card.json", "server-card", ("mcp_server_card",)),
        _p("a2a", "**/.well-known/agent.json", "a2a-card", ("a2a_protocol",)),
        _p("a2a", "**/.well-known/agent-card.json", "a2a-card", ("a2a_protocol",)),
        _p("a2a", "**/agent-card.json", "a2a-card", ("a2a_protocol",)),
        # Last: `discovery.MCP_SERVER_CONFIGS` ends with the root `mcp.json`.
        _p("mcp", "mcp.json", "mcp-json", _MCP_ROOT, root_server_map=True),
    ),
)


def rows(
    *,
    scope: str | None = None,
    kinds: Iterable[str] | None = None,
    readers: str | None = None,
    os_name: str | None = None,
) -> Iterator[Surface]:
    """The rows of `CLIENTS`, in table order, narrowed by any filter given.

    Args:
        scope: Only rows of this scope.
        kinds: Only rows of these kinds.
        readers: Only rows this scanner module reads.
        os_name: Only rows that apply on this OS (`darwin`, `linux`, `win32`).
    """
    wanted = frozenset(kinds) if kinds is not None else None
    for client in CLIENTS:
        for surface in client.surfaces:
            if scope is not None and surface.scope != scope:
                continue
            if wanted is not None and surface.kind not in wanted:
                continue
            if readers is not None and readers not in surface.readers:
                continue
            if os_name is not None and os_name not in surface.os:
                continue
            yield surface


def patterns(**filters: object) -> tuple[str, ...]:
    """The distinct patterns of the rows `rows(**filters)` yields, in table order."""
    return tuple(dict.fromkeys(surface.pattern for surface in rows(**filters)))  # type: ignore[arg-type]


# ---- What `discovery` derives -------------------------------------------------


def discover_agent_configs() -> dict[str, list[str]]:
    """`discovery.AGENT_CONFIGS`: each client's project paths with `discover=True`."""
    out: dict[str, list[str]] = {}
    for client in CLIENTS:
        found = [s.pattern for s in client.surfaces if s.scope == "project" and s.discover]
        if found:
            out[client.name] = list(dict.fromkeys(found))
    return out


def discover_user_agent_configs() -> dict[str, list[str]]:
    """`discovery.USER_AGENT_CONFIGS`, keyed `"<client> (user)"`."""
    out: dict[str, list[str]] = {}
    for client in CLIENTS:
        found = [s.pattern for s in client.surfaces if s.scope == "user" and s.discover]
        if found:
            out[f"{client.name} (user)"] = list(dict.fromkeys(found))
    return out


def discover_not_yet_scanned() -> dict[str, str]:
    """`discovery.NOT_YET_SCANNED`: the project paths `discover` lists that no row reads.

    A path one row lists unread and another reads in another shape (a client's folder
    that `agent_config` reads when it is a file) is in here too; `discovery` asks the
    file system which shape it found.
    """
    return {
        s.pattern: s.not_read_reason
        for s in rows(scope="project")
        if s.discover and not s.readers
    }


def discover_hook_configs() -> dict[str, dict[str, str]]:
    """`discovery._HOOK_CONFIGS`: each client's listed project files whose hooks a reader
    reads, each pattern with the dialect its hooks are counted in."""
    out: dict[str, dict[str, str]] = {}
    for client in CLIENTS:
        found = {
            s.pattern: s.dialect for s in client.surfaces
            if s.scope == "project" and s.kind == "hooks" and s.discover and s.readers
        }
        if found:
            out[client.name] = found
    return out


def mcp_server_configs() -> tuple[str, ...]:
    """`discovery.MCP_SERVER_CONFIGS`: the root server maps, in table order."""
    return tuple(dict.fromkeys(s.pattern for s in rows(scope="project") if s.root_server_map))


def goose_yaml_configs() -> tuple[str, ...]:
    """The Goose YAML configs the MCP readers parse at the project root."""
    return tuple(dict.fromkeys(
        s.pattern for s in rows(scope="project", kinds=("mcp",)) if s.dialect == "goose-yaml" and s.readers
    ))


# ---- File kinds --------------------------------------------------------------------

#: The file-level kind (`filekinds.KINDS`) of a row: what `aak check-file`, the
#: config-gate hooks and the editor act on. `Surface.kind` says what a client file
#: controls, and one file can control several (`.claude/settings.json` holds
#: settings and hooks), while a file has one file kind. A row's dialect is looked
#: up first, for the files whose format is a kind of its own (a Codex TOML file, a
#: marketplace, a server card, an editor's extension list), then its kind.
FILEKIND_OF: dict[str, str] = {
    # By dialect.
    "codex-toml": "codex-config",
    "codex-agent-toml": "codex-config",
    "codex-requirements": "codex-config",
    "marketplace": "marketplace",
    "codex-marketplace": "marketplace",
    "server-card": "server-card",
    "registry-server-json": "server-card",
    "extension-index": "editor-extensions",
    "extension-recommendations": "editor-extensions",
    # By `Surface.kind`.
    "mcp": "mcp-config",
    "settings": "agent-settings",
    "hooks": "hooks",
    "instructions": "instruction",
    "subagents": "instruction",
    "commands": "instruction",
    "memory": "instruction",
    "skills": "skill",
    "plugins": "plugin-manifest",
    "tasks": "ide-task",
    "a2a": "agent-card",
}


def filekind_of(surface: Surface) -> str:
    """The file kind of one row: its dialect's entry in `FILEKIND_OF`, else its kind's."""
    return FILEKIND_OF.get(surface.dialect) or FILEKIND_OF[surface.kind]


# ---- MCP server maps in every dialect --------------------------------------------

#: The dialects whose files hold MCP servers. `scanners._mcp_dialects` reads each
#: into the server shape of a `.mcp.json` entry, so the MCP rules judge a server
#: the same whichever client's file declares it.
MCP_SERVER_DIALECTS: frozenset[str] = frozenset({
    "mcp-json", "claude-user-json", "gemini-settings", "gemini-extension", "codex-toml", "zed-settings",
    "opencode", "amp-settings", "continue-yaml", "goose-yaml", "vscode-settings", "mcpb-manifest",
    "mcpb-archive", "registry-server-json", "zcode", "dsh-patch",
})

#: Dialects of a manifest a client installs a server from, not one it loads: a
#: publisher's list is no host's admission list, so the host-side rules
#: (AAK-MCP-004's server count, AAK-MCP-ATTEST-001) are not evaluated on it.
PUBLISHER_DIALECTS: frozenset[str] = frozenset({"mcpb-manifest", "mcpb-archive", "registry-server-json"})

#: Every module that reads MCP servers through the dialect reader, in the order
#: `tests/test_mcp_dialects.py` checks them. A row's `readers` names the four that
#: decide whether the row is read at the root (`_MCP_ROOT`) or only below it
#: (`_MCP_GLOB`); the others follow the same files.
MCP_DIALECT_READERS: tuple[str, ...] = (
    "mcp_config", "transport_security", "supply_chain", "tool_poisoning", "secret_exposure",
    "mcp_stdio_launcher", "mcp_browser_attach", "mcp_tool_names", "toxic_flow", "pinning",
    "malicious_releases", "known_vulns_launch", "mcp_tool_schema",
)

_CLIENT_MCP_FILES = (
    "Codex's `[mcp_servers.<id>]` tables (`.codex/config.toml`, which Codex loads only in a project the user "
    "trusts; `bearer_token_env_var`, `env_http_headers` and `env_vars` read as `${NAME}` references and "
    "`http_headers_helper` as `headersHelper`), "
    "Zed's `context_servers` (`.zed/settings.json`), OpenCode's `mcp` (`opencode.json(c)`, "
    "`.opencode/opencode.json(c)`), Amp's `amp.mcpServers` (`.amp/settings.json(c)`, whose servers Amp's own "
    "pages disagree on loading from a workspace), Continue's `.continue/mcpServers/*.yaml` blocks, Goose's "
    "`extensions` (`.config/goose/config.yaml`, `.goose/config.yaml`) and VS Code's `mcp.servers` in "
    "`.vscode/settings.json` or a `*.code-workspace`, which VS Code reads before 1.102 only"
)
_PUBLISHER_MCP_FILES = "an MCPB `manifest.json` or `.mcpb` bundle, and an MCP Registry `server.json`"

#: The limitation sentence of a rule whose reader reaches configs below the root.
ANY_MCP_FILES_SENTENCE = (
    "Each other client's MCP config is read in that client's own dialect, its servers as `.mcp.json` "
    f"servers: at the project root, {_CLIENT_MCP_FILES}; at any depth, a Gemini CLI `gemini-extension.json`, "
    f"{_PUBLISHER_MCP_FILES}."
)

#: The same for a rule whose reader reads the project root only.
ROOT_MCP_FILES_SENTENCE = (
    "Each other client's MCP config at the project root is read in that client's own dialect, its servers as "
    f"`.mcp.json` servers: {_CLIENT_MCP_FILES}, and a Gemini CLI `gemini-extension.json`, {_PUBLISHER_MCP_FILES}."
)

#: What the dialect reader leaves out, for the same limitations.
MCP_DIALECT_GAPS_SENTENCE = (
    "A Registry package's `transport.url` is read as a client builds it for a user who changes nothing: "
    "each `{name}` in it takes the value of the package's argument (by valueHint or name) or environment "
    "variable of that name, which is the input's `value` with its own `{variables}` filled from their "
    "values or defaults, else its `default`, and stays a reference where none gives one, so a host the "
    "user sets at install is not seen; a remote's url `variables` are not read. "
    "Not read: a Zed server an extension provides (it names neither `command` nor `url`), OpenCode's "
    "`{file:...}` substitution (its `{env:NAME}` counts as a reference), Continue's `requestOptions`, a client's "
    "config in a subdirectory (a nested `.zed/settings.json`), and a `.mcpb` bundle over 256 MiB, with more than "
    "50,000 members, without a root `manifest.json`, or whose manifest is over 1,000,000 bytes, compressed "
    "more than 100 to 1 or LZMA-compressed with a dictionary over 64 MiB, which is reported as not read; a "
    "bundle's findings name the archive and carry no line."
)

#: For the two rules that judge what a host admits (AAK-MCP-004, AAK-MCP-ATTEST-001).
PUBLISHER_MCP_SENTENCE = (
    "An MCPB `manifest.json` or `.mcpb` bundle and an MCP Registry `server.json` list what a publisher ships, "
    "not what a host admits, so this rule does not judge them."
)


# ---- Hook files in every dialect --------------------------------------------------

#: Which files AAK-HOOK-001 to -009 read. `tests/test_hook_dialects.py` holds it to
#: the rows: every project hook row `hook_injection` reads is named here.
HOOK_FILES_SENTENCE = (
    "Hooks are read from Claude Code's `.claude/settings.json` and `.claude/settings.local.json` (and "
    "`~/.claude/settings.json` under `--include-user-config`), a plugin's `hooks/hooks.json` (where the plugin's "
    "directory holds `.claude-plugin/` or `.codex-plugin/`, a `plugin.json` with an `extensions` object or a "
    "`gemini-extension.json`, or sits under a marketplace's `.claude-plugin/marketplace.json`), the frontmatter of "
    "a `SKILL.md`, and, at the project root, each other client's hook file in that client's own shape: Codex's "
    "`.codex/hooks.json` and the `[hooks]` tables of `.codex/config.toml`, Cursor's `.cursor/hooks.json`, GitHub "
    "Copilot's `.github/hooks/*.json` and the `hooks` of `.github/copilot/settings.json` and "
    "`.github/copilot/settings.local.json`, Gemini CLI's `.gemini/settings.json`, Devin's `.devin/hooks.v1.json`, "
    "`.devin/config.json` and `.devin/config.local.json`, Windsurf's `.windsurf/hooks.json`, Kiro's "
    "`.kiro/hooks/*.json` and legacy `.kiro/hooks/*.kiro.hook`, and Cline's `.clinerules/hooks/*` scripts."
)

#: What the hook dialect reader leaves out, for the same rules.
HOOK_DIALECT_GAPS_SENTENCE = (
    "Another client's hook file is not read below the project root (a nested `sub/.cursor/hooks.json`), in the "
    "user's home or machine-wide, and only a Cline script with no extension, named for its hook, is read "
    "(`.clinerules/hooks/PreToolUse.sh` is not). A hook that runs a prompt instead of a command (Cursor's and "
    "Devin's `type: \"prompt\"`, a Kiro `agent` action or `askAgent`) is not judged by these rules, whose "
    "subject is a command (AAK-AGENT-001 to -006 read its prompt), and hooks a Codex plugin's manifest declares "
    "inline or at another path are not read. Kiro's legacy file is read with its event in "
    "`when.type` or `event` and its command in `then.command` beside a `then.type` of `runCommand`, in "
    "`then.runCommand` or in `runCommand`, since Kiro's pages leave the action fields out and secondary sources "
    "disagree; Windsurf's file, which Windsurf's own pages no longer describe, is read as secondary sources do. A "
    "hook file over 1,000,000 bytes, or a Cline script over 512,000 bytes, is not read."
)

#: For the rules that judge a command line (all but AAK-HOOK-004 and -007).
HOOK_COMMANDS_SENTENCE = (
    "Each command a handler names is judged on its own: GitHub Copilot's `bash`, `powershell`, `exec` (with "
    "`args`) and `command` (read only where `bash` or `powershell` is missing), and Codex's `command` and "
    "`commandWindows`, so one handler can be reported twice. A Cline hook script is judged line by line as shell "
    "commands, whatever language it is written in, so a command continued onto the next line with a trailing `\\` "
    "is read as two."
)


#: Where the command rules read a Claude Code plugin's language servers and monitors
#: (`hook_injection._component_findings`), and what they leave out.
HOOK_PLUGIN_COMMANDS_SENTENCE = (
    "The command a Claude Code plugin's language server or monitor starts is judged the same way, at a plugin's "
    "root as above: each server in `.lsp.json`, then in the manifest's `lspServers` (an inline map, a `./` path "
    "to a JSON file inside the plugin, or an array of either), a server named again replacing the earlier one, "
    "its command line being `command` followed by the strings in `args`; and each monitor in "
    "`monitors/monitors.json`, or instead in the manifest's `experimental.monitors` or top-level `monitors` (inline "
    "or a `./` path). Where a plugin has no `.claude-plugin/plugin.json`, the `.claude-plugin/marketplace.json` "
    "entry that names it is read as its manifest, and an entry whose plugin is not in the scanned tree is read for "
    "its inline servers and monitors alone. A `.lsp.json` or `monitors/monitors.json` outside a plugin root is not "
    "read, and neither is a declared path that is absolute, holds `..` or resolves outside the plugin root, nor a "
    "plugin installed under `~/.claude/plugins/`. A language server or monitor is never reported by AAK-HOOK-004."
)


# ---- Scoped rule, command and agent files ------------------------------------------


def _code_list(patterns: Iterable[str]) -> str:
    items = [f"`{p}`" for p in patterns]
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def _scoped_files_sentence() -> str:
    by_client = []
    for client in CLIENTS:
        found = [s.pattern for s in client.surfaces
                 if s.family == SCOPED_INSTRUCTIONS and s.scope == "project" and s.readers]
        if found:
            by_client.append(f"{client.name}'s {_code_list(dict.fromkeys(found))}")
    prompt_hooks = [
        f"{client.name}'s {_code_list(dict.fromkeys(found))}" for client in CLIENTS
        for found in [[s.pattern for s in client.surfaces
                       if s.scope == "project" and s.kind == "hooks" and "agent_config" in s.readers]]
        if found
    ]
    return (
        "Each client's scoped rule, command and agent files at the project root are read too: "
        + "; ".join(by_client)
        + "; and the prompt of each prompt hook (a handler that hands the model a prompt rather than running a "
        "command) in " + "; ".join(prompt_hooks[:-1]) + "; and " + prompt_hooks[-1] + ". A finding on one of them "
        "reports at INFO until `benchmarks/false_positive/instruction_files/RESULTS.md` publishes the rule's "
        "precision on such files, and its evidence names the client, the kind of file and the scope keys its "
        "frontmatter sets (`globs`, `alwaysApply`, `applyTo`, `paths`, `inclusion`, `trigger` and the like)."
    )


#: Which scoped files AAK-AGENT-001 to -006 read (`scoped_instruction_files`), generated
#: from the rows of the `scoped-instructions` family and the hook rows `agent_config` reads.
SCOPED_INSTRUCTION_FILES_SENTENCE = _scoped_files_sentence()

#: What the scoped reading leaves out, for the same rules.
SCOPED_INSTRUCTION_GAPS_SENTENCE = (
    "A TOML command or agent file is judged on its `prompt` (Gemini CLI) or `developer_instructions` (Codex) "
    "value only, so text in its `description` is not. Not read: a copy of any of these files below another "
    "directory (a nested `packages/web/.cursor/rules/`), a user's own rule files, a file in Cline's hook folder "
    "`.clinerules/hooks/`, and a file over 1,000,000 bytes. A memory-bank file inside a rules folder "
    "(`.kilo/rules/memory-bank/`) is read once, as memory, at the rule's own severity."
)


# ---- Settings keys that run a command or approve without asking -------------------


@dataclass(frozen=True)
class KeyScope:
    """Whether a client honours one settings key from one scope, as its pages say.

    A row's `loaded` says whether the client loads the file; a settings file holds
    keys the client takes from one scope and ignores in another (Codex ignores
    `notify` in a project's `.codex/config.toml`; VS Code registers
    `chat.tools.global.autoApprove` for user settings only), so the readers of
    command-running and auto-approve keys look each key up here.

    Attributes:
        loaded: One of `LOADED`.
        note: What a finding's evidence adds: which clients honour a `legacy` key,
            or that the client's pages leave an `unknown` key's scope unstated.
        source_url: The page, or source file, the fact was read on (2026-12-06).
    """

    loaded: str
    note: str = ""
    source_url: str = ""


_VSCODE_CHAT_SOURCE = (
    "https://github.com/microsoft/vscode/blob/main/src/vs/workbench/contrib/chat/browser/chat.shared.contribution.ts"
)
_UNSTATED = "VS Code's pages do not say whether a workspace file may set it"
_CLAUDE_HELPERS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh", "otelHeadersHelper")
_CODEX_COMMANDS = (
    "notify", "model_providers.auth", "model_providers.gateway_oauth.credential_export", "otel.headers_helper",
)


def _key_rows() -> dict[tuple[str, str, str], KeyScope]:
    rows: dict[tuple[str, str, str], KeyScope] = {}
    for key in _CLAUDE_HELPERS:
        rows[("claude-code", key, "project")] = KeyScope("yes", "", _CLAUDE_PERMISSIONS)
    for key in ("statusLine", "fileSuggestion", "extraKnownMarketplaces.source.headersHelper"):
        rows[("claude-code", key, "project")] = KeyScope("after-trust", "", _CLAUDE_SETTINGS_REFERENCE)
    for key in ("processWrapper", "sshHostCommands"):
        rows[("claude-code", key, "project")] = KeyScope(
            "no", "Claude Code reads it from user or managed settings only", _CLAUDE_SETTINGS_REFERENCE)
    for client, key, _scope in list(rows):
        rows[(client, key, "user")] = KeyScope("yes", "", _CLAUDE_SETTINGS_REFERENCE)
    rows[("claude-code", "extraKnownMarketplaces", "project")] = KeyScope(
        "after-trust", "", _CLAUDE_SETTINGS_REFERENCE)
    rows[("claude-code", "additionalMarketplaces", "project")] = KeyScope(
        "after-trust", "an alias Claude Code reads from v2.1.232; earlier versions ignore it",
        _CLAUDE_SETTINGS_REFERENCE)
    rows[("vscode-copilot", "statusLine", "project")] = KeyScope(
        "no", "GitHub Copilot reads a fixed list of keys from a repository's settings", _COPILOT_DIR)
    rows[("vscode-copilot", "statusLine", "user")] = KeyScope("yes", "", _COPILOT_DIR)
    rows[("vscode-copilot", "extraKnownMarketplaces", "project")] = KeyScope("yes", "", _COPILOT_DIR)
    for key in _CODEX_COMMANDS:
        rows[("openai-codex", key, "project")] = KeyScope(
            "no", "Codex ignores it in a project's `.codex/config.toml`", _CODEX_CONFIG)
        rows[("openai-codex", key, "user")] = KeyScope("yes", "", _CODEX_CONFIG)
    vscode = {
        "chat.tools.global.autoApprove": (
            KeyScope("no", "VS Code registers it for user settings only, since 1.104", _VSCODE_CHAT_SOURCE),
            KeyScope("yes", "", _VSCODE_APPROVALS)),
        "chat.tools.autoApprove": (
            KeyScope("legacy", "VS Code 1.99 to 1.102 read it from a workspace; 1.103 read it from user settings "
                     "only, and 1.104 renamed it `chat.tools.global.autoApprove`", _VSCODE_CHAT_SOURCE),
            KeyScope("legacy", "VS Code 1.99 to 1.103 read it; 1.104 renamed it `chat.tools.global.autoApprove`",
                     _VSCODE_CHAT_SOURCE)),
        "chat.defaultConfiguration": (
            KeyScope("unknown", _UNSTATED, _VSCODE_AI_SETTINGS), KeyScope("yes", "", _VSCODE_APPROVALS)),
        "chat.permissions.default": (
            KeyScope("legacy", "only the Local harness reads it, which VS Code has deprecated and removes in "
                     "February 2027", _VSCODE_APPROVALS),
            KeyScope("legacy", "only the Local harness reads it, which VS Code has deprecated and removes in "
                     "February 2027", _VSCODE_APPROVALS)),
        "github.copilot.chat.claudeAgent.allowDangerouslySkipPermissions": (
            KeyScope("unknown", _UNSTATED, _VSCODE_AI_SETTINGS), KeyScope("yes", "", _VSCODE_AI_SETTINGS)),
        "chat.tools.terminal.autoApprove": (
            KeyScope("legacy", "Copilot sessions read terminal rules from user settings only; the deprecated Local "
                     "harness reads a workspace's", _VSCODE_APPROVALS),
            KeyScope("yes", "", _VSCODE_APPROVALS)),
        "chat.tools.edits.autoApprove": (
            KeyScope("legacy", "current VS Code reads it from user settings only; releases up to at least 1.112 "
                     "read a workspace's", _VSCODE_CHAT_SOURCE),
            KeyScope("yes", "", _VSCODE_AI_SETTINGS)),
        "chat.tools.urls.autoApprove": (
            KeyScope("unknown", _UNSTATED, _VSCODE_AI_SETTINGS), KeyScope("yes", "", _VSCODE_APPROVALS)),
    }
    for key, (project, user) in vscode.items():
        rows[("vscode-copilot", key, "project")] = project
        rows[("vscode-copilot", key, "user")] = user
    rows.update(_permission_key_rows())
    return rows


_COPILOT_REPOSITORY = "GitHub Copilot reads a fixed list of keys from a repository's settings, and not this one"


def _permission_key_rows() -> dict[tuple[str, str, str], KeyScope]:
    """The approval keys of the clients other than VS Code (`agent_permissions`), as their
    pages give them on 2026-12-06."""
    rows: dict[tuple[str, str, str], KeyScope] = {}
    for key in ("permissions", "agents.permissions", "permission", "agent.permission"):
        rows[("opencode", key, "project")] = KeyScope("yes", "", _OPENCODE_PERMISSIONS)
    unstated = (
        "Cursor's page says a project's copy is read with the user's, forum reports say it is ignored, and it "
        "applies only in the Auto-review, Allowlist and Run Everything run modes"
    )
    for key in ("mcpAllowlist", "terminalAllowlist"):
        rows[("cursor", key, "project")] = KeyScope("unknown", unstated, _CURSOR_PERMISSIONS)
    rows[("cursor", "permissions.allow", "project")] = KeyScope(
        "legacy", "the legacy Cursor CLI (`cursor-agent`) reads it; Grok Build's terminal reads `.grok/config.toml`",
        _CURSOR_CLI_PERMISSIONS)
    for key in ("mcpAllowlist", "terminalAllowlist"):
        rows[("cursor", key, "user")] = KeyScope("yes", "", _CURSOR_PERMISSIONS)
    rows[("cursor", "permissions.allow", "user")] = KeyScope(
        "legacy", "the legacy Cursor CLI (`cursor-agent`) reads it; Grok Build's terminal reads `~/.grok/config.toml`",
        _CURSOR_CLI_PERMISSIONS)
    rows[("kiro", "autoApprove", "project")] = KeyScope("after-trust", "", _KIRO_MCP)
    kiro_2x = "Kiro CLI 2.x reads it; CLI V3 reads the agent's `permissions` rules instead"
    for key in ("allowedTools", "toolsSettings.shell.allowedCommands", "toolsSettings.execute_bash.allowedCommands",
                "toolsSettings.execute_cmd.allowedCommands"):
        rows[("kiro", key, "project")] = KeyScope("legacy", kiro_2x, _KIRO_AGENTS)
    rows[("kiro", "permissions.rules", "project")] = KeyScope("after-trust", "", _KIRO_AGENTS)
    rows[("roo-code", "alwaysAllow", "project")] = KeyScope(
        "yes", "Roo Code was archived in May 2026; installed copies still read it", _ROO_MCP)
    rows[("cline", "autoApprove", "user")] = KeyScope("yes", "", _CLINE_MCP)
    for key in ("mcpServers.trust", "tools.allowed", "general.defaultApprovalMode"):
        rows[("gemini-cli", key, "project")] = KeyScope("after-trust", "", _GEMINI_CONFIG)
        rows[("gemini-cli", key, "user")] = KeyScope("yes", "", _GEMINI_CONFIG)
    no_agent = KeyScope("no", "Zed's project settings have no `agent` section", _ZED_PROJECT_SETTINGS)
    rows[("zed", "agent.tool_permissions", "project")] = no_agent
    rows[("zed", "agent.tool_permissions", "user")] = KeyScope("yes", "", _ZED_TOOL_PERMISSIONS)
    rows[("zed", "agent.always_allow_tool_actions", "project")] = no_agent
    rows[("zed", "agent.always_allow_tool_actions", "user")] = KeyScope(
        "legacy", "Zed before v0.224.0 read it; later releases read `agent.tool_permissions`", _ZED_TOOL_PERMISSIONS)
    rows[("amp", "amp.dangerouslyAllowAll", "project")] = KeyScope(
        "no", "Amp ignores it in a workspace's settings", _AMP_SETTINGS)
    rows[("amp", "amp.dangerouslyAllowAll", "user")] = KeyScope(
        "legacy", "Amp releases that asked before running tools read it; current Amp asks before none",
        _AMP_SETTINGS)
    for key in ("defaultPermissionMode", "allowedUrls"):
        rows[("vscode-copilot", key, "project")] = KeyScope("no", _COPILOT_REPOSITORY, _COPILOT_DIR)
        rows[("vscode-copilot", key, "user")] = KeyScope("yes", "", _COPILOT_DIR)
    return rows


#: `(client, key, scope) -> KeyScope` for every settings key a reader of commands a
#: settings file runs (`settings_helpers`) or of approvals it grants
#: (`agent_permissions`) judges. `scope` is `project` or `user`. A key path with
#: a placeholder part is written without it: `model_providers.auth` is every
#: provider's `auth` table.
KEY_LOADED: dict[tuple[str, str, str], KeyScope] = _key_rows()


def key_scope(client: str, key: str, scope: str) -> KeyScope:
    """The `KEY_LOADED` entry for one key; KeyError for a key the table does not list."""
    return KEY_LOADED[(client, key, scope)]


def severity_steps(loaded: str, scope: str) -> int | None:
    """How many levels below its rule's severity a finding on a key is reported.

    None when the key is `no` (no client reads it from that file: not reported);
    one level for a `legacy` key (current clients ignore it there, older or
    deprecated ones honour it) and for a key in the user's own file (`user`),
    which the user may have chosen; the two never add up; else none.
    """
    if loaded == "no":
        return None
    return 1 if loaded == "legacy" or scope != "project" else 0


def mcp_dialect_of(path: str) -> str | None:
    """The MCP dialect of the file at `path`, judged by the end of the path, or None.

    Matched against every row of an MCP dialect, its anchor dropped for a user or
    system row, longest literal pattern first, so `.gemini/settings.json` is Gemini's
    and `sub/.config/goose/config.yaml` Goose's at any depth, as the readers took
    them before the table. A path no row's pattern ends is None; a reader treats
    it as `mcp-json`.

    Args:
        path: A POSIX path, relative or absolute.
    """
    posix = _posix(path)
    for regex, dialect in _MCP_DIALECT_SUFFIXES:
        if regex.search(posix):
            return dialect
    return None


def _mcp_dialect_suffixes() -> tuple[tuple[re.Pattern[str], str], ...]:
    found: dict[str, str] = {}
    for surface in rows():
        if surface.dialect not in MCP_SERVER_DIALECTS:
            continue
        pattern = surface.pattern
        if surface.scope != "project":
            head, _, rest = pattern.partition("/")
            pattern = rest if head in ANCHORS else pattern.lstrip("/")
        found.setdefault(pattern, surface.dialect)
    ordered = sorted(found.items(), key=lambda item: -len(item[0].replace("*", "")))
    return tuple((_any_depth(pattern), dialect) for pattern, dialect in ordered)


def _mcp_root_rows() -> tuple[Surface, ...]:
    """The project rows every MCP reader reads at the root: the root server maps
    first, as `mcp_server_configs` orders them, then the other `_MCP_ROOT` rows,
    then the root copy of a manifest any reader finds at every depth."""
    read = [s for s in rows(scope="project") if s.dialect in MCP_SERVER_DIALECTS and s.readers]
    first = [s for s in read if s.root_server_map]
    rest = [s for s in read if not s.root_server_map and "supply_chain" in s.readers]
    at_depth = [
        s for s in read
        if s.pattern.startswith("**/") and s.dialect in PUBLISHER_DIALECTS | {"gemini-extension"}
    ]
    return tuple(dict.fromkeys([*first, *rest, *at_depth]))


def _any_depth_names() -> tuple[str, ...]:
    """The file names the MCP readers that glob find at any depth (`*mcp*.json`, the manifests)."""
    return tuple(dict.fromkeys(
        s.pattern[3:] for s in rows(scope="project")
        if s.pattern.startswith("**/") and "/" not in s.pattern[3:] and s.dialect in MCP_SERVER_DIALECTS
        and "mcp_config" in s.readers
    ))


def root_matches(root: Path, pattern: str) -> list[Path]:
    """The files `pattern` names at the root: `**/name` as `name`, one `*` in the last part
    globbed, and a `**` below a fixed folder (`.kiro/steering/**/*.md`) walked from that folder."""
    pattern = pattern[3:] if pattern.startswith("**/") else pattern
    if "**" in pattern.split("/"):
        try:
            real_root = root.resolve()
        except OSError:
            return []
        return sorted(path for _, path in _below_fixed_directory(root, real_root, pattern))
    if not _has_glob(pattern):
        target = root / pattern
        return [target] if target.is_file() else []
    folder, _, name = pattern.rpartition("/")
    base = root / folder if folder else root
    if not base.is_dir():
        return []
    return sorted(p for p in base.glob(name) if p.is_file())


def mcp_config_files(root: Path, *, reach: str = "root") -> list[Path]:
    """The MCP config files below `root` an MCP reader reads, in every dialect.

    With `reach="root"`: the root server maps (`mcp_server_configs`), then every
    other client file the table reads at the root (Zed, OpenCode, Amp, Continue's
    blocks, Goose, VS Code settings), then the root copy of each publisher
    manifest. With `reach="any"`, each file named like `*mcp*.json`,
    `gemini-extension.json`, `manifest.json`, `server.json` or `*.mcpb` at any
    depth too, found in one walk pruned as the scanners prune theirs, directories
    in sorted order. Whether a `manifest.json` or `server.json` is an MCP one is
    for `_mcp_dialects.load` to say: this lists the candidates.

    Args:
        root: The project root.
        reach: `root` or `any`.

    Returns:
        The files, each once.
    """
    if reach not in ("root", "any"):
        raise ValueError(f"reach must be 'root' or 'any', not {reach!r}")
    found: dict[Path, None] = {}
    for surface in _MCP_ROOT_ROWS:
        for path in root_matches(root, surface.pattern):
            found.setdefault(path, None)
    if reach == "any":
        from agent_audit_kit.scanners._helpers import kept_dirs

        names = _ANY_DEPTH_NAMES
        root_str = os.fspath(root)
        for dirpath, dirnames, filenames in os.walk(root_str):
            dirnames[:] = kept_dirs(dirpath, dirnames, root)
            for name in sorted(filenames):
                if any(fnmatchcase(name, pattern) for pattern in names):
                    path = Path(dirpath) / name
                    if path not in found and path.is_file():
                        found[path] = None
    return list(found)


# ---- Patterns as regular expressions -----------------------------------------


def _glob_body(pattern: str) -> str:
    """The regex for a project pattern's path, without anchors."""
    parts = pattern.split("/")
    out: list[str] = []
    for i, part in enumerate(parts):
        if part == "**":
            out.append("(?:[^/]+/)*")
            continue
        out.append("[^/]*".join(re.escape(piece) for piece in part.split("*")))
        if i < len(parts) - 1:
            out.append("/")
    return "".join(out)


def _rooted(pattern: str) -> re.Pattern[str]:
    """Matches a project-relative POSIX path the pattern names, from the root."""
    return re.compile(_glob_body(pattern))


def _any_depth(pattern: str) -> re.Pattern[str]:
    """Matches the pattern's path at the root or below any directory."""
    body = pattern[3:] if pattern.startswith("**/") else pattern
    return re.compile(r"(^|/)" + _glob_body(body) + "$")


#: Agent surfaces no client row expresses: the formats the Phase 0 seed named that no
#: scanner reads as a client file yet, and prefixes the rows spell file by file.
EXTRA_PROJECT_SURFACES: tuple[tuple[str, str], ...] = (
    ("mcp", r"(^|/)[^/]*mcp[^/]*\.(json|jsonc|ya?ml)$"),
    ("mcp", r"(^|/)\.continue/config\.ya?ml$"),
    # Claude Code's user config, read under `--include-user-config`, and Goose's in YAML.
    ("mcp", r"(^|/)\.claude\.json$"),
    ("mcp", r"(^|/)\.config/goose/config\.ya?ml$"),
    ("settings", r"(^|/)managed-settings\.json$"),
    ("plugins", r"(^|/)\.claude-plugin/"),
    ("plugins", r"(^|/)marketplace\.json$"),
    ("instructions", r"(^|/)(AGENTS|AGENT|CLAUDE|GEMINI)(\.local|\.override)?\.md$"),
    ("instructions", r"(^|/)\.(cursorrules|windsurfrules|roorules|clinerules)$"),
)


#: Dialects whose files a scanner reads but no agent loads as configuration: an
#: editor's list of extensions, which the malicious-extension rule checks.
_NOT_AGENT_CONFIGURATION = frozenset({"extension-index", "extension-recommendations"})


def _agent_surface_patterns() -> tuple[tuple[str, re.Pattern[str]], ...]:
    out: dict[str, tuple[str, re.Pattern[str]]] = {}
    for surface in rows(scope="project"):
        if surface.dialect in _NOT_AGENT_CONFIGURATION:
            continue
        if surface.readers and surface.pattern not in out:
            out[surface.pattern] = (surface.kind, _any_depth(surface.pattern))
    extra = tuple((kind, re.compile(regex)) for kind, regex in EXTRA_PROJECT_SURFACES)
    return (*out.values(), *extra)


#: `(kind, pattern)` rows, each pattern searched in a project-relative POSIX path: one
#: per project path a scanner reads, matched at the root or below any directory, then
#: `EXTRA_PROJECT_SURFACES`.
AGENT_SURFACE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = _agent_surface_patterns()

#: Concrete project-relative paths for each kind, each matched by its own kind's
#: patterns and no other kind's. The pre-commit hook must select every one.
SAMPLE_PATHS: dict[str, tuple[str, ...]] = {
    "mcp": (
        "mcp-servers.jsonc",
        "config/mcp.yaml",
        "claude_desktop_config.json",
        ".gemini/settings.json",
        ".continue/config.json",
        ".continue/config.yaml",
        "zcode.json",
        ".zcode/config.json",
        ".claude.json",
        ".config/goose/config.yaml",
        ".well-known/mcp/server-card.json",
        "server_card.json",
    ),
    "settings": (
        ".claude/settings.json",
        ".claude/settings.local.json",
        "managed-settings.json",
        ".codex/config.toml",
    ),
    "hooks": (
        "plugins/audit/hooks/hooks.json",
        ".claude/hooks/guard.sh",
        ".cursor/hooks.json",
        ".github/hooks/policy.json",
        ".github/copilot/settings.json",
        ".codex/hooks.json",
        ".devin/hooks.v1.json",
        ".devin/config.json",
        ".windsurf/hooks.json",
        ".kiro/hooks/lint.json",
        ".kiro/hooks/lint.kiro.hook",
        ".clinerules/hooks/PreToolUse",
    ),
    "skills": (
        "skills/x/SKILL.md",
        ".claude/skills/review/SKILL.md",
    ),
    "plugins": (
        ".claude-plugin/plugin.json",
        ".claude-plugin/marketplace.json",
    ),
    "instructions": (
        "CLAUDE.md",
        "CLAUDE.local.md",
        "AGENTS.md",
        "AGENTS.override.md",
        "GEMINI.md",
        ".claude/CLAUDE.md",
        ".cursorrules",
        ".windsurfrules",
        ".github/copilot-instructions.md",
        ".cursor/rules/team/style.mdc",
        ".github/instructions/ts.instructions.md",
        ".kiro/steering/product.md",
        ".roo/rules-code/01-style.md",
        ".goosehints",
        ".rules",
        ".augment-guidelines",
    ),
    "commands": (
        ".claude/commands/fmt.md",
        ".claude/commands/team/review.md",
        ".claude/routines/nightly.yml",
        ".github/prompts/release.prompt.md",
        ".gemini/commands/git/commit.toml",
        ".continue/prompts/review",
    ),
    "subagents": (
        ".claude/agents/reader.md",
        ".claude/agents/team/writer.md",
        ".github/agents/reviewer.agent.md",
        ".codex/agents/reviewer.toml",
    ),
    "a2a": (
        ".well-known/agent.json",
        ".well-known/agent-card.json",
        "agent-card.json",
    ),
    "tasks": (
        ".vscode/tasks.json",
        ".vscode/launch.json",
    ),
    "memory": (
        "memory-bank/activeContext.md",
        ".kilo/rules/memory-bank/context.md",
        ".kilocode/rules/memory-bank/brief.md",
    ),
}


def _posix(path: str) -> str:
    """``path`` with the platform's separator written as `/`, which the patterns use."""
    return path.replace(os.sep, "/") if os.sep != "/" else path


def is_agent_surface(path: str) -> bool:
    """Whether the project-relative ``path`` names an agent surface.

    Args:
        path: A path relative to the project root, with `/` or the platform's separator.

    Returns:
        True when any pattern in `AGENT_SURFACE_PATTERNS` matches it.
    """
    posix = _posix(path)
    return any(pattern.search(posix) for _, pattern in AGENT_SURFACE_PATTERNS)


def count_agent_surfaces(paths: Iterable[str]) -> int:
    """How many distinct agent surfaces ``paths`` names.

    Args:
        paths: Project-relative paths, such as the files a scan read. A path given
            twice, or once with each separator, counts once.

    Returns:
        The number of distinct paths `is_agent_surface` accepts.
    """
    return len({_posix(path) for path in paths if is_agent_surface(path)})


# ---- Resolving paths ------------------------------------------------------------


def current_os(platform: str | None = None) -> str:
    """`darwin`, `win32` or `linux` for a `sys.platform` value (this one by default)."""
    name = sys.platform if platform is None else platform
    if name == "darwin":
        return "darwin"
    if name.startswith("win") or name == "cygwin":
        return "win32"
    return "linux"


def _env(env: Mapping[str, str], name: str) -> str:
    """An environment variable, empty counting as unset; Windows names in any case."""
    value = env.get(name) or env.get(name.upper()) or ""
    return value


def _anchor_base(anchor: str, *, os_name: str, env: Mapping[str, str], home: PurePath) -> PurePath | None:
    """Where one anchor points on `os_name`, or None when it means nothing there."""
    cls = PureWindowsPath if os_name == "win32" else PurePosixPath
    home = cls(str(home))
    win = os_name == "win32"
    if anchor == "~":
        return home
    if anchor == "{appdata}":
        return cls(_env(env, "APPDATA") or str(home / "AppData" / "Roaming")) if win else None
    if anchor == "{localappdata}":
        return cls(_env(env, "LOCALAPPDATA") or str(home / "AppData" / "Local")) if win else None
    if anchor == "{programdata}":
        return cls(_env(env, "ProgramData") or "C:\\ProgramData") if win else None
    if anchor == "{programfiles}":
        return cls(_env(env, "ProgramFiles") or "C:\\Program Files") if win else None
    if anchor == "{xdg_config}":
        return None if win else cls(_env(env, "XDG_CONFIG_HOME") or str(home / ".config"))
    if anchor == "{mac_app_support}":
        return home / "Library" / "Application Support" if os_name == "darwin" else None
    if anchor == "{mac_system_app_support}":
        return cls("/Library/Application Support") if os_name == "darwin" else None
    if anchor == "{codex_home}":
        return cls(_env(env, "CODEX_HOME") or str(home / ".codex"))
    if anchor == "{copilot_home}":
        return cls(_env(env, "COPILOT_HOME") or str(home / ".copilot"))
    if anchor == "{claude_config}":
        return cls(_env(env, "CLAUDE_CONFIG_DIR") or str(home / ".claude"))
    if anchor == "{claude_managed}":
        if os_name == "darwin":
            return cls("/Library/Application Support/ClaudeCode")
        if win:
            return cls(_env(env, "ProgramFiles") or "C:\\Program Files") / "ClaudeCode"
        return cls("/etc/claude-code")
    raise ValueError(f"unknown anchor {anchor!r}")


def expand(pattern: str, *, os_name: str, env: Mapping[str, str], home: PurePath) -> PurePath | None:
    """A user or system pattern as a path on `os_name`, glob characters kept.

    Pure: nothing is read, so a Windows or macOS expansion is a plain string test on
    any OS. `PureWindowsPath` is used for `win32` and `PurePosixPath` elsewhere.

    Args:
        pattern: A row's pattern starting with an anchor from `ANCHORS`, or an
            absolute POSIX path.
        os_name: `darwin`, `linux` or `win32`.
        env: The environment the anchors read (`APPDATA`, `XDG_CONFIG_HOME`, ...).
        home: The user's home directory.

    Returns:
        The path, or None when the anchor or the absolute path does not apply on
        `os_name` (no `{appdata}` on darwin, no `/etc` on win32).

    Raises:
        ValueError: For a project pattern, which has no anchor, or an unknown anchor.
    """
    head, _, rest = pattern.partition("/")
    if pattern.startswith("/"):
        return None if os_name == "win32" else PurePosixPath(pattern)
    if head not in ANCHORS:
        raise ValueError(f"{pattern!r} starts with no anchor; project patterns are relative to a root")
    base = _anchor_base(head, os_name=os_name, env=env, home=home)
    if base is None:
        return None
    return base.joinpath(*rest.split("/")) if rest else base


@dataclass(frozen=True)
class Located:
    """A file found for a row.

    Attributes:
        path: The file.
        surface: The row it was found for.
        display: The POSIX path below the project root, else the absolute path in POSIX form.
    """

    path: Path
    surface: Surface
    display: str


def _has_glob(pattern: str) -> bool:
    return "*" in pattern


def user_files(
    *,
    kinds: Iterable[str] = KINDS,
    scope: str = "user",
    os_name: str | None = None,
    env: Mapping[str, str] | None = None,
    home: Path | None = None,
    readers: str | None = None,
) -> list[Located]:
    """The user or system files of the rows given that exist on this machine.

    Args:
        kinds: Only rows of these kinds.
        scope: `user` or `system`.
        os_name: The OS whose rows apply; this one by default. Rows are looked
            for on this machine's file system whatever it names.
        env: The environment the anchors read; `os.environ` by default.
        home: The home directory; `Path.home()` by default.
        readers: Only rows this scanner module reads.

    Returns:
        One `Located` per (file, row), in table order, glob matches sorted.
    """
    if scope not in ("user", "system"):
        raise ValueError(f"scope must be 'user' or 'system', not {scope!r}")
    os_name = current_os() if os_name is None else os_name
    env = os.environ if env is None else env
    home = Path.home() if home is None else home
    out: list[Located] = []
    for surface in rows(scope=scope, kinds=kinds, readers=readers, os_name=os_name):
        expanded = expand(surface.pattern, os_name=os_name, env=env, home=home)
        if expanded is None:
            continue
        target = Path(str(expanded))
        if scope == "system" and _SYSTEM_ROOT is not None:
            target = _SYSTEM_ROOT.joinpath(*target.parts[1:])
        if not _has_glob(surface.pattern):
            found = [target] if _is_file(target) else []
        else:
            found = _host_glob(target)
        out.extend(Located(p, surface, p.as_posix()) for p in found)
    return out


#: The directory a system row's absolute path is looked for below; None is the file
#: system's own root. Tests point it at a directory that stands in for `/` (or `C:\`),
#: since `/etc` and `/Library/Application Support` cannot be written there.
_SYSTEM_ROOT: Path | None = None

#: At most this many files one user or system row's glob names, the first in sorted
#: order; a `**` row is walked at most `HOST_GLOB_MAX_DEPTH` directories below its fixed
#: part, and its walk stops at the cap. A home folder is the user's own, but
#: `aak discover` and `aak scan --machine` must not grow without bound on a folder of a
#: million files.
HOST_GLOB_MAX_FILES = 500
HOST_GLOB_MAX_DEPTH = 8


def _is_file(path: Path) -> bool:
    """`path.is_file()`, False where the user may not look (a system folder without
    read permission raises rather than answering on Python 3.9 to 3.13)."""
    try:
        return path.is_file()
    except OSError:
        return False


def _host_glob(target: Path) -> list[Path]:
    """The files a user or system row's globbed path names, capped (`HOST_GLOB_MAX_FILES`)."""
    from agent_audit_kit.scanners._helpers import kept_dirs

    parts = target.parts
    first = next(i for i, part in enumerate(parts) if "*" in part)
    base = Path(*parts[:first])
    rest = "/".join(parts[first:])
    if "**" not in parts[first:]:
        try:
            matches = sorted(p for p in base.glob(rest) if _is_file(p))
        except OSError:
            return []
        return matches[:HOST_GLOB_MAX_FILES]
    regex = _rooted(rest)
    found: list[Path] = []
    base_str = os.fspath(base)
    for dirpath, dirnames, filenames in os.walk(base_str):
        rel_dir = os.path.relpath(dirpath, base_str)
        depth = 0 if rel_dir == os.curdir else rel_dir.count(os.sep) + 1
        dirnames[:] = sorted(kept_dirs(dirpath, dirnames, base)) if depth < HOST_GLOB_MAX_DEPTH else []
        prefix = "" if rel_dir == os.curdir else rel_dir.replace(os.sep, "/") + "/"
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if regex.fullmatch(prefix + name) and _is_file(path):
                found.append(path)
                if len(found) >= HOST_GLOB_MAX_FILES:
                    return found
    return found


def host_files(
    *,
    kinds: Iterable[str] = KINDS,
    readers: str | None = None,
    user: bool = True,
    system: bool = False,
    os_name: str | None = None,
    env: Mapping[str, str] | None = None,
    home: Path | None = None,
) -> list[Located]:
    """The files of this machine's user rows, system rows or both, each file once.

    What `--include-user-config` reads (`user`) and `aak scan --machine` reads (`user`
    and `system`), through the rows alone: nothing outside the paths the table names
    is opened. A home directory Python cannot find (`Path.home()` raising) leaves the
    user rows out; the system rows do not depend on it.

    Args:
        kinds: Only rows of these kinds.
        readers: Only rows this scanner module reads.
        user: The user rows.
        system: The system rows.
        os_name: The OS whose rows apply; this one by default.
        env: The environment the anchors read; `os.environ` by default.
        home: The home directory; `Path.home()` by default.

    Returns:
        One `Located` per file, user rows first, in table order; a file two rows name
        is given with the first.
    """
    try:
        home_dir: Path | None = Path.home() if home is None else home
    except (RuntimeError, KeyError):
        home_dir = None
    found: dict[Path, Located] = {}
    wanted = [("user", home_dir)] if user and home_dir is not None else []
    if system:
        wanted.append(("system", home_dir or Path(os.sep)))
    for scope, base in wanted:
        assert base is not None
        for loc in user_files(kinds=kinds, scope=scope, readers=readers, os_name=os_name, env=env, home=base):
            found.setdefault(loc.path, loc)
    return list(found.values())


#: The values a scanner's `surface_scope` takes: `project` reads the project, and the
#: user's files too under `include_user_config`; `machine` (`aak scan --machine`) reads
#: this user's files and the machine-wide ones, and never walks a project tree.
SURFACE_SCOPES: tuple[str, ...] = ("project", "machine")


def scope_reach(include_user_config: bool, surface_scope: str) -> tuple[bool, bool, bool]:
    """`(project, user, system)`: which rows' files a scanner given these reads.

    Raises:
        ValueError: For a `surface_scope` not in `SURFACE_SCOPES`.
    """
    if surface_scope == "machine":
        return False, True, True
    if surface_scope != "project":
        raise ValueError(f"surface_scope must be one of {SURFACE_SCOPES}, not {surface_scope!r}")
    return True, include_user_config, False


def host_mcp_files(*, user: bool = True, system: bool = False) -> list[Located]:
    """The user and system MCP configs the MCP readers read, in every dialect: the
    rows of an MCP dialect `mcp_config` reads (`_MCP_HOST`, `_MCP_HOST_GLOB`), which
    every other MCP reader that takes the scope follows."""
    return [
        loc for loc in host_files(readers="mcp_config", user=user, system=system)
        if loc.surface.dialect in MCP_SERVER_DIALECTS
    ]


def scoped_mcp_config_files(
    root: Path, *, reach: str = "any", include_user_config: bool = False, surface_scope: str = "project",
) -> list[Path]:
    """`mcp_config_files(root, reach=reach)` for a project scan, with the user's MCP
    configs after them under `include_user_config`; under `surface_scope="machine"`
    the user's and the machine-wide ones alone (`host_mcp_files`), no walk of `root`.

    A user file that is also one of the project's (the scanned root is the home
    directory) is listed once, as the project's.
    """
    project, user, system = scope_reach(include_user_config, surface_scope)
    found: dict[Path, None] = dict.fromkeys(mcp_config_files(root, reach=reach)) if project else {}
    if user or system:
        for loc in host_mcp_files(user=user, system=system):
            found.setdefault(loc.path, None)
    return list(found)


def root_files(root: Path, *, readers: str, kinds: Iterable[str] = KINDS) -> list[Located]:
    """The files the project rows a reader reads name at fixed places below `root`.

    A row whose pattern is an exact path, or a fixed directory and one `*` in the
    file name (`.codex/agents/*.toml`), is looked up where it points, with no walk
    of the tree; a row with a `**` segment, which can be anywhere, is left to
    `project_files`. Each file once, for the first row in table order that names
    it, the glob's matches sorted.

    Args:
        root: The project root.
        readers: Only rows this scanner module reads.
        kinds: Only rows of these kinds.
    """
    found: dict[Path, Located] = {}
    for surface in rows(scope="project", kinds=kinds, readers=readers):
        if "**" in surface.pattern.split("/"):
            continue
        for path in root_matches(root, surface.pattern):
            if path not in found:
                found[path] = Located(path, surface, path.relative_to(root).as_posix())
    return list(found.values())


def project_files(
    root: Path,
    *,
    kinds: Iterable[str] = KINDS,
    dialects: Iterable[str] | None = None,
    readers: str | None = None,
) -> list[Located]:
    """The files below `root` that a project row of the kinds given names.

    One `os.walk` of the tree, pruned as the scanners prune theirs
    (`_helpers.kept_dirs`), whatever the number of rows: a walk per row cost seconds
    on a large tree. No scanner reads through this yet; `engine.run_scan` does not
    share one walk between scanners until the first one does.

    Args:
        root: The project root.
        kinds: Only rows of these kinds.
        dialects: Only rows of these dialects.
        readers: Only rows this scanner module reads.

    Returns:
        One `Located` per (file, row), sorted by display path, then table order.
    """
    from agent_audit_kit.scanners._helpers import kept_dirs

    wanted_dialects = frozenset(dialects) if dialects is not None else None
    exact: dict[str, list[Surface]] = {}
    by_name: dict[str, list[tuple[Surface, re.Pattern[str]]]] = {}
    globbed: list[tuple[Surface, str, re.Pattern[str]]] = []
    for surface in rows(scope="project", kinds=kinds, readers=readers):
        if wanted_dialects is not None and surface.dialect not in wanted_dialects:
            continue
        last = surface.pattern.rsplit("/", 1)[-1]
        if not _has_glob(surface.pattern):
            exact.setdefault(surface.pattern, []).append(surface)
        elif "*" not in last:
            # Any depth or a fixed directory, then a fixed name: looked up by the name.
            by_name.setdefault(last, []).append((surface, _rooted(surface.pattern)))
        else:
            prefix = surface.pattern.split("*", 1)[0]
            globbed.append((surface, prefix, _rooted(surface.pattern)))
    order = {surface: i for i, surface in enumerate(rows(scope="project"))}
    found: list[tuple[str, int, Located]] = []
    root_str = os.fspath(root)
    for dirpath, dirnames, filenames in os.walk(root_str):
        dirnames[:] = kept_dirs(dirpath, dirnames, root)
        rel_dir = os.path.relpath(dirpath, root_str)
        rel_dir = "" if rel_dir == os.curdir else rel_dir.replace(os.sep, "/") + "/"
        for name in filenames:
            rel = rel_dir + name
            matched: list[Surface] = list(exact.get(rel, ()))
            matched.extend(s for s, regex in by_name.get(name, ()) if regex.fullmatch(rel))
            matched.extend(s for s, prefix, regex in globbed if rel.startswith(prefix) and regex.fullmatch(rel))
            if not matched:
                continue
            path = Path(dirpath) / name
            if not path.is_file():
                continue
            found.extend((rel, order[s], Located(path, s, rel)) for s in matched)
    found.sort(key=lambda item: (item[0], item[1]))
    return [located for _, _, located in found]



def _fixed_directory(pattern: str) -> str:
    """The directories a project pattern names before its first glob segment:
    `memory-bank` for `memory-bank/**/*.md`, `""` for `**/SKILL.md`."""
    out: list[str] = []
    for part in pattern.split("/")[:-1]:
        if "*" in part:
            break
        out.append(part)
    return "/".join(out)


def _below_fixed_directory(root: Path, real_root: Path, pattern: str) -> Iterator[tuple[str, Path]]:
    """`(path below root, file)` for each file below the pattern's fixed directory that
    the pattern names, in walk order, pruned as the scanners prune their walks.

    A pattern that starts with a glob is walked from the root. A fixed directory that
    is missing, or resolves outside `root` (a symlink out of the project), is not walked.
    """
    from agent_audit_kit.scanners._helpers import kept_dirs

    regex = _rooted(pattern)
    fixed = _fixed_directory(pattern)
    base = root / fixed if fixed else root
    try:
        if not base.is_dir() or not base.resolve().is_relative_to(real_root):
            return
    except OSError:
        return
    root_str = os.fspath(root)
    for dirpath, dirnames, filenames in os.walk(os.fspath(base)):
        dirnames[:] = kept_dirs(dirpath, dirnames, root)
        rel_dir = os.path.relpath(dirpath, root_str)
        rel_dir = "" if rel_dir == os.curdir else rel_dir.replace(os.sep, "/") + "/"
        for name in filenames:
            rel = rel_dir + name
            if regex.fullmatch(rel):
                path = Path(dirpath) / name
                if path.is_file():
                    yield rel, path


def rooted_project_files(root: Path, *, kinds: Iterable[str], readers: str) -> list[Located]:
    """`project_files` for rows whose pattern starts in a fixed directory, walking
    only below that directory.

    For a reader that reads a few rows rooted at known folders (`memory-bank/`)
    and would otherwise walk the whole tree for them. A row whose pattern starts
    with a glob is walked from the root. A fixed directory that resolves outside
    `root` (a symlink out of the project) is not walked.

    Args:
        root: The project root.
        kinds: Only rows of these kinds.
        readers: Only rows this scanner module reads.

    Returns:
        One `Located` per file, sorted by display path; a file two rows name is
        given with the first row in table order.
    """
    found: dict[str, Located] = {}
    try:
        real_root = root.resolve()
    except OSError:
        return []
    for surface in rows(scope="project", kinds=kinds, readers=readers):
        if not _has_glob(surface.pattern):
            target = root / surface.pattern
            if target.is_file():
                found.setdefault(surface.pattern, Located(target, surface, surface.pattern))
            continue
        for rel, path in _below_fixed_directory(root, real_root, surface.pattern):
            found.setdefault(rel, Located(path, surface, rel))
    return [found[rel] for rel in sorted(found)]


#: The project kinds AAK-AGENT-001 to -006 read as rule, command or agent files.
_INSTRUCTION_KINDS = ("instructions", "subagents", "commands")


def scoped_instruction_files(root: Path) -> list[Located]:
    """The scoped rule, command and agent files below `root` that `agent_config` reads.

    The rows of the `scoped-instructions` family, each walked below its own fixed
    folder (`rooted_project_files`). A file a hook or memory row also names is left
    out: a Cline hook script under `.clinerules/hooks/` is a hook, and a Kilo Code
    memory bank under `.kilo/rules/memory-bank/` is read as memory.

    Args:
        root: The project root.

    Returns:
        One `Located` per file, sorted by display path.
    """
    claimed = tuple(
        _rooted(s.pattern) for s in rows(scope="project", kinds=("hooks", "memory")) if s.readers
    )
    return [
        located for located in rooted_project_files(root, kinds=_INSTRUCTION_KINDS, readers="agent_config")
        if located.surface.family == SCOPED_INSTRUCTIONS
        and not any(regex.fullmatch(located.display) for regex in claimed)
    ]


# Computed once the table and the pattern helpers above exist.
_MCP_DIALECT_SUFFIXES = _mcp_dialect_suffixes()
_MCP_ROOT_ROWS = _mcp_root_rows()
_ANY_DEPTH_NAMES = _any_depth_names()
