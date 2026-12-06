from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from agent_audit_kit import surfaces
from agent_audit_kit.scanners import _hook_dialects
from agent_audit_kit.scanners._helpers import (
    CONFIG_MAX_BYTES,
    is_zcode_workspace_config,
    iter_hook_handlers,
    loads_json,
    loads_jsonc,
    mcp_server_maps,
    read_text_capped,
)
from agent_audit_kit.scanners._mcp_dialects import load as load_mcp_config


@dataclass
class DiscoveredAgent:
    """Represents an AI coding agent discovered on the filesystem.

    Attributes:
        name: Human-readable agent name (e.g. "Claude Code", "Cursor").
        config_files: Absolute paths to configuration files found.
        mcp_server_count: Number of MCP servers defined across configs.
        hook_count: Number of hooks defined across configs.
        not_scanned_files: Absolute paths of the client's files found that no
            scanner reads yet (`NOT_YET_SCANNED`); `config_files` holds the rest.
    """

    name: str
    config_files: list[str] = field(default_factory=list)
    mcp_server_count: int = 0
    hook_count: int = 0
    not_scanned_files: list[str] = field(default_factory=list)


#: Each platform's files in a project, where the client that loads them keeps
#: them: the project rows of `surfaces.CLIENTS` with `discover=True`, in table
#: order. A path counts as scanned only when a reader reads it
#: (`tests/test_discovery_reader_parity.py`); a real client file that no reader
#: covers yet is also in `NOT_YET_SCANNED`, so `aak discover` can say so.
AGENT_CONFIGS: dict[str, list[str]] = surfaces.discover_agent_configs()

#: Client files `aak discover` reports as found but not scanned, each with why no
#: reader covers it yet: the rows `discover` lists that no scanner reads. A path
#: leaves this table when its row names a reader;
#: `tests/test_discovery_reader_parity.py` fails on a path that is in both.
NOT_YET_SCANNED: dict[str, str] = surfaces.discover_not_yet_scanned()

#: Paths in `NOT_YET_SCANNED` that agent_config reads when they are a file: a path one
#: row lists unread as a client's folder and another reads as a file of that name.
#: Empty since the scoped instruction rows read Roo Code's `.roo/rules/` folder.
_SCANNED_WHEN_A_FILE = frozenset(
    path for path in NOT_YET_SCANNED if path in surfaces.patterns(scope="project", readers="agent_config")
)

#: The Goose configs the MCP readers parse, as YAML, at the project root
#: (through `scanners._mcp_dialects`, which reads Goose's `extensions` as servers).
GOOSE_YAML_CONFIGS: tuple[str, ...] = surfaces.goose_yaml_configs()

#: The project-relative paths of the files that hold an MCP server map
#: (`mcpServers`, or VS Code's `servers`): the rows with `root_server_map=True`, in
#: table order, ending with the root `mcp.json`. Every scanner that reads "the MCP
#: configs" at the project root reads this tuple, so a server is judged the same
#: wherever it is declared and a new client location is added once, as a row.
#:
#: `.claude/mcp.json` is deliberately absent: Claude Code's MCP documentation
#: names `.mcp.json` at the project root as the project-scoped config, and no
#: client loads `.claude/mcp.json`. The scanners that glob `*mcp*.json` still
#: read it, as they read any such file below the root.
MCP_SERVER_CONFIGS: tuple[str, ...] = surfaces.mcp_server_configs()

_MCP_SERVER_CONFIG_SET = frozenset(MCP_SERVER_CONFIGS)
_MCP_SERVER_CONFIG_NAMES = frozenset(path.rsplit("/", 1)[-1] for path in MCP_SERVER_CONFIGS)


def is_mcp_server_config(path: Path, project_root: Path) -> bool:
    """Whether `path` is one of `MCP_SERVER_CONFIGS` of the project at `project_root`.

    Matched by the path below the root, in POSIX form, never by the file name:
    `.cursor/settings.json` is not one, and neither is `sub/.cursor/mcp.json`,
    a nested project's config, which the root-anchored readers have never read
    (the scanners that glob `*mcp*.json` read it as any other such file). A path
    outside `project_root` is not one. The name is compared first, so a walk
    that asks this of every file pays a set lookup for most of them.

    Args:
        path: The file, absolute or relative to the working directory.
        project_root: The root of the project being scanned.

    Returns:
        True when the path below `project_root` is listed in `MCP_SERVER_CONFIGS`.
    """
    if path.name not in _MCP_SERVER_CONFIG_NAMES:
        return False
    try:
        rel = path.relative_to(project_root)
    except ValueError:
        return False
    return rel.as_posix() in _MCP_SERVER_CONFIG_SET


#: The home-directory files `aak discover` lists without PATH: the user rows of
#: `surfaces.CLIENTS` with `discover=True`, keyed `"<client> (user)"`.
USER_AGENT_CONFIGS: dict[str, list[str]] = surfaces.discover_user_agent_configs()

# The listed project files whose hooks a reader reads, keyed by agent name, each
# pattern with the dialect its hooks are counted in.
_HOOK_CONFIGS: dict[str, dict[str, str]] = surfaces.discover_hook_configs()


def _count_hooks(data: dict) -> int:
    """Count the hooks in a parsed JSON config.

    Hooks are expected under a top-level ``"hooks"`` key as a dict mapping
    event names to lists of entries. Claude Code documents each entry as a
    matcher group whose own ``hooks`` array holds the handlers, so the count is
    of handlers, the same count AAK-HOOK-007 uses; counting entries reported a
    group of twelve hooks as one.

    Args:
        data: Parsed JSON data from a config file.

    Returns:
        Total number of hooks found.
    """
    hooks = data.get("hooks", {})
    if not isinstance(hooks, dict):
        return 0
    return sum(1 for _ in iter_hook_handlers(hooks))


def _is_scanned(rel: str, full: Path) -> bool:
    """Whether a reader reads the client file at `rel` (see `NOT_YET_SCANNED`)."""
    if rel not in NOT_YET_SCANNED:
        return True
    return rel in _SCANNED_WHEN_A_FILE and full.is_file()


def _found(project_root: Path, rel: str) -> list[Path]:
    """What a listed path names in the project: the path when it exists, or each file
    its glob matches (`surfaces.root_matches`), sorted."""
    if "*" in rel:
        return surfaces.root_matches(project_root, rel)
    full = project_root / rel
    return [full] if full.exists() else []


def _hook_count(path: Path, dialect: str) -> int:
    """The hooks a client file defines, as AAK-HOOK-007 counts them."""
    if dialect != "claude-settings":
        return _hook_dialects.count(path, dialect)
    # Claude Code's settings stay strict JSON: Claude Code rejects a comment or a
    # trailing comma in them, and skips the file, hooks included.
    try:
        data = loads_json(read_text_capped(path, CONFIG_MAX_BYTES, encoding=None, errors="replace"), path)
    except (json.JSONDecodeError, OSError):
        return 0
    return _count_hooks(data) if isinstance(data, dict) else 0


def _project_agent(name: str, paths: list[str], project_root: Path) -> DiscoveredAgent | None:
    """The platform `name` as found in the project, or None when none of its files is.

    A file no reader covers is listed under `not_scanned_files`, not
    `config_files`, and is not opened: the counts come from the scanned files.
    """
    agent = DiscoveredAgent(name=name)
    hook_dialects = _HOOK_CONFIGS.get(name, {})
    scanned: list[tuple[str, Path]] = []
    for rel in paths:
        for full in _found(project_root, rel):
            if _is_scanned(rel, full):
                agent.config_files.append(str(full))
                scanned.append((rel, full))
            else:
                agent.not_scanned_files.append(str(full))
    if not agent.config_files and not agent.not_scanned_files:
        return None
    for rel, full in scanned:
        _count_servers(agent, full, project_root)
        if rel in hook_dialects:
            agent.hook_count += _hook_count(full, hook_dialects[rel])
    return agent


#: The MCP dialects counted below as JSON, with a client's settings beside them.
_COUNTED_AS_JSON = frozenset({"mcp-json", "zcode", "gemini-settings"})


def _count_servers(agent: DiscoveredAgent, fp: Path, project_root: Path) -> None:
    """Add the MCP servers the config `fp` declares to `agent`'s count."""
    dialect = surfaces.mcp_dialect_of(fp.relative_to(project_root).as_posix())
    if dialect is not None and dialect not in _COUNTED_AS_JSON:
        # A client's own dialect (Goose's YAML `extensions`, Zed's `context_servers`,
        # OpenCode's `mcp`, Amp's `amp.mcpServers`): its servers as the MCP rules read them.
        config = load_mcp_config(fp, dialect, encoding=None)
        if config is not None:
            agent.mcp_server_count += sum(len(smap.servers) for smap in config.maps)
        return
    if fp.suffix != ".json":
        return

    # An MCP config is read the way VS Code reads `.vscode/mcp.json`, comments
    # and trailing commas allowed. Claude Code's settings files stay strict
    # JSON: Claude Code rejects a comment or a trailing comma in them, and skips
    # the file, hooks included. So does ZCode, whose workspace files hold MCP
    # servers under names without "mcp" in them.
    zcode = is_zcode_workspace_config(fp)
    # Continue's `.continue/config.json` holds a server map without "mcp" in
    # its name; it was counted as none.
    is_mcp_config = "mcp" in fp.name.lower() or is_mcp_server_config(fp, project_root)
    if not (is_mcp_config or zcode):
        return  # no server map: a settings or hook file, whose hooks `_hook_count` reads
    try:
        text = read_text_capped(fp, CONFIG_MAX_BYTES, encoding=None, errors="replace")
        data = loads_jsonc(text, fp) if is_mcp_config else loads_json(text, fp)
    except (json.JSONDecodeError, OSError):
        return

    # Count MCP servers from mcp config files, under either key: VS Code's
    # `.vscode/mcp.json` uses `servers`, so reading only `mcpServers` reported
    # every VS Code workspace as 0.
    agent.mcp_server_count += sum(len(servers) for _, servers in mcp_server_maps(data, fp))


def discover_agents(
    project_root: Path | None = None,
    verbose: bool = False,
) -> list[DiscoveredAgent]:
    """Discover AI coding agents configured in a project or user home.

    Scans for known configuration file patterns associated with popular
    AI coding agents. For project-level configs, also counts MCP servers
    and hooks found in JSON config files, and the servers of Goose's YAML one.

    Args:
        project_root: Path to the project directory. If None, only
            user-level configs are checked.
        verbose: Reserved for future use (debug output).

    Returns:
        A list of DiscoveredAgent instances for each agent whose
        configuration files were found.
    """
    agents: list[DiscoveredAgent] = []

    # Project-level discovery
    if project_root:
        for name, paths in AGENT_CONFIGS.items():
            agent = _project_agent(name, paths, project_root)
            if agent is not None:
                agents.append(agent)

    # User-level discovery. A pattern's anchor resolves for this OS, `~` to the
    # same directory `Path.expanduser` gives; one that means nothing here (an
    # `{appdata}` path on macOS) is skipped.
    os_name = surfaces.current_os()
    home = Path.home()
    for name, paths in USER_AGENT_CONFIGS.items():
        found = []
        for p in paths:
            expanded = surfaces.expand(p, os_name=os_name, env=os.environ, home=home)
            if expanded is None:
                continue
            full = Path(str(expanded))
            if full.exists():
                found.append(str(full))
        if found:
            agents.append(DiscoveredAgent(name=name, config_files=found))

    return agents
