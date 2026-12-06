"""Which agent clients a project or this machine configures (`aak discover`).

Two views of the same files. `discover_agents` is the list `aak discover` has
always printed (the `count` and `agents` keys of its JSON, deprecated): each
client's project files with `discover=True` and its home-directory files in
`USER_AGENT_CONFIGS`. `inventory` is the `discover-v1` inventory: every file of
every row of the surface table that exists here, project rows with
`discover=True` under PATH and every client's user and system rows for this OS,
each with its size, its modification time, whether it parsed and, for an MCP
config or a hook file, a summary of its servers or hooks. Nothing outside the
paths the table names is opened, and no value a config holds beyond a server's
name, its launcher, the package spec it fetches and its URL host enters the
inventory: no environment value, header, argument or token.
"""

from __future__ import annotations

import datetime as _dt
import getpass
import hashlib
import json
import os
import platform
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass, field
from pathlib import Path, PurePath
from typing import Any

from agent_audit_kit import surfaces
from agent_audit_kit.scanners import _hook_dialects
from agent_audit_kit.scanners._helpers import (
    CONFIG_MAX_BYTES,
    collecting_refusals,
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


# ---- The discover-v1 inventory ------------------------------------------------

#: The `schemaVersion` of `aak discover --format json` (`schema/discover-v1.schema.json`).
INVENTORY_SCHEMA = "discover-v1"

#: Mixed into `--redact-identity`'s hashes so a redacted host or user name is not
#: the plain SHA-256 of the name. Fixed, so one machine's hash is the same in every
#: inventory and a fleet can still join them; a short name can still be guessed.
_IDENTITY_SALT = "agent-audit-kit/discover-v1/identity:"


@dataclass
class ServerSummary:
    """One MCP server an inventoried config declares, without its secrets.

    Attributes:
        name: The server's key in its config.
        transport: `stdio`, `http`, `sse` or `unknown`.
        launcher: The basename of its command (`npx`, `uvx`, `docker`, `node`), or
            "" for a remote server.
        package: The package spec or image its launcher fetches, as the
            launcher grammar reads it (`_launchers`), credentials masked; "" when
            it fetches none.
        host: The URL host of a remote server, or "".
        disabled: Whether the config switches it off (`disabled: true`, `enabled: false`).
    """

    name: str
    transport: str
    launcher: str
    package: str
    host: str
    disabled: bool


@dataclass
class FoundSurface:
    """One client file found on this machine or in the project.

    Attributes:
        client_id: The `surfaces.Client.id` whose row names it.
        kind: The kind of the first row naming it; `kinds` lists every one.
        scope: `project`, `user` or `system`.
        pattern: The row's pattern, its anchor unexpanded.
        path: The absolute path in POSIX form.
        size_bytes: Its size (0 for a directory or one that cannot be read).
        modified: Its modification time, ISO 8601 UTC, or "".
        parse: `ok`, `error` (unreadable or not valid in its dialect), `refused`
            (a hostile file the capped readers refused), or `not-parsed` (a kind
            the inventory does not open, or a file no scanner reads yet).
        scanned: Whether a scanner reads it: a project file in a project scan, a
            user file under `--include-user-config` or `--machine`, a system file
            under `--machine`.
        kinds: Every row kind naming this file for this client, in table order.
        mcp_servers: Its MCP servers, for an MCP config that parsed.
        hook_count: Its hooks, counted as AAK-HOOK-007 counts them.
        hook_events: The events those hooks run on, sorted.
    """

    client_id: str
    kind: str
    scope: str
    pattern: str
    path: str
    size_bytes: int = 0
    modified: str = ""
    parse: str = "not-parsed"
    scanned: bool = False
    kinds: list[str] = field(default_factory=list)
    mcp_servers: list[ServerSummary] = field(default_factory=list)
    hook_count: int = 0
    hook_events: list[str] = field(default_factory=list)


@dataclass
class Inventory:
    """What `aak discover` found, before it is written out (`inventory_payload`).

    Attributes:
        scope: `machine` without a project, `project+machine` with one.
        project_root: The project's absolute path in POSIX form, or None.
        os_name: `darwin`, `linux` or `win32`: the OS whose rows were looked for.
        home: The home directory the user rows were expanded against, or None.
        generated_at: When, ISO 8601 UTC (`SOURCE_DATE_EPOCH` when set).
        surfaces: Every file found, project rows first, in table order.
    """

    scope: str
    project_root: str | None
    os_name: str
    home: str | None
    generated_at: str
    surfaces: list[FoundSurface] = field(default_factory=list)


def _iso(moment: _dt.datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _generated_at(env: Mapping[str, str]) -> str:
    """Now, or `SOURCE_DATE_EPOCH` when set, as ISO 8601 UTC."""
    epoch = env.get("SOURCE_DATE_EPOCH", "").strip()
    if epoch.isdigit():
        return _iso(_dt.datetime.fromtimestamp(int(epoch), tz=_dt.timezone.utc))
    return _iso(_dt.datetime.now(tz=_dt.timezone.utc))


def _server_summary(name: object, server: dict[str, Any]) -> ServerSummary:
    """A server in the `.mcp.json` shape, as the inventory shows it: no value of its
    env, headers or arguments beyond the package spec its launcher fetches."""
    from agent_audit_kit.redaction import redact_evidence
    from agent_audit_kit.scanners._helpers import url_host
    from agent_audit_kit.scanners._launchers import basename, invocation_packages, run_image

    raw_command, raw_url, raw_args = server.get("command"), server.get("url"), server.get("args")
    command = raw_command if isinstance(raw_command, str) else ""
    url = raw_url if isinstance(raw_url, str) else ""
    argv: list[str] = [command, *(str(a) for a in raw_args)] if isinstance(raw_args, list) else [command]
    package = ""
    if command:
        launched = [p for p in invocation_packages(argv) if not p.extra]
        package = launched[0].spec if launched else (run_image(argv) or "")
    transport = "stdio" if command else "unknown"
    if not command and url:
        transport = "sse" if str(server.get("type", "")).lower() == "sse" else "http"
    return ServerSummary(
        name=str(name),
        transport=transport,
        launcher=basename(command) if command else "",
        package=redact_evidence(package) if package else "",
        host=(url_host(url) or "") if url and not command else "",
        disabled=server.get("disabled") is True or server.get("enabled") is False,
    )


def _stat(found: FoundSurface, path: Path) -> bool:
    """Fill `found`'s size and time from `path`; False when it cannot be stat'ed."""
    try:
        st = path.stat()
    except OSError:
        found.parse = "error"
        return False
    found.size_bytes = st.st_size if path.is_file() else 0
    found.modified = _iso(_dt.datetime.fromtimestamp(st.st_mtime, tz=_dt.timezone.utc))
    return True


def _read_mcp(found: FoundSurface, path: Path, dialect: str) -> str:
    """Summarise an MCP config's servers into `found`; returns its parse status."""
    with collecting_refusals() as refused:
        config = load_mcp_config(path, dialect, encoding=None)
    if config is None:
        return "refused" if refused else "error"
    found.mcp_servers.extend(_server_summary(name, server) for name, server, _map in config.servers())
    return "ok"


def _hook_handlers(path: Path, dialect: str) -> list[tuple[str, dict[str, Any]]] | None:
    """A hook file's `(event, handler)` pairs, or None when it does not parse."""
    if dialect != "claude-settings":
        loaded = _hook_dialects.load(path, dialect, path.as_posix())
        return list(loaded.handlers) if loaded is not None else None
    try:
        data = loads_json(read_text_capped(path, CONFIG_MAX_BYTES, encoding=None, errors="replace"), path)
    except (json.JSONDecodeError, OSError):
        return None
    return list(iter_hook_handlers(data.get("hooks"))) if isinstance(data, dict) else []


def _read_hooks(found: FoundSurface, path: Path, dialect: str) -> str:
    """Count a hook file's hooks into `found`; returns its parse status."""
    with collecting_refusals() as refused:
        handlers = _hook_handlers(path, dialect)
    if handlers is None:
        return "refused" if refused else "error"
    found.hook_count += len(handlers)
    found.hook_events = sorted(set(found.hook_events) | {str(event) for event, _handler in handlers})
    return "ok"


#: The hook dialects the inventory counts hooks in: Claude Code's settings and every
#: dialect `_hook_dialects` reads.
_COUNTED_HOOK_DIALECTS = frozenset({"claude-settings", "cline-hook-script"}) | _hook_dialects.DIALECTS


def _examine(found: FoundSurface, path: Path, rows: list[surfaces.Surface]) -> None:
    """Stat `path` and, when a scanner reads it, parse what the inventory shows of it."""
    if not _stat(found, path) or not found.scanned or not path.is_file():
        return
    statuses: list[str] = []
    for row in rows:
        if not row.readers:
            continue
        if row.dialect in surfaces.MCP_SERVER_DIALECTS and not found.mcp_servers:
            statuses.append(_read_mcp(found, path, row.dialect))
        elif row.kind == "hooks" and row.dialect in _COUNTED_HOOK_DIALECTS and not found.hook_count:
            statuses.append(_read_hooks(found, path, row.dialect))
    for worst in ("refused", "error", "ok"):
        if worst in statuses:
            found.parse = worst
            return


def _project_found(project_root: Path) -> list[tuple[Path, surfaces.Surface]]:
    """`(file, row)` for each project row `discover` lists, as `discover_agents` finds them."""
    out: list[tuple[Path, surfaces.Surface]] = []
    for surface in surfaces.rows(scope="project"):
        if surface.discover:
            out.extend((full, surface) for full in _found(project_root, surface.pattern))
    return out


def _host_found(os_name: str, env: Mapping[str, str], home: Path | None) -> list[tuple[Path, surfaces.Surface]]:
    """`(file, row)` for every user and system row of this OS whose file exists."""
    out: list[tuple[Path, surfaces.Surface]] = []
    if home is not None:
        out.extend((loc.path, loc.surface) for loc in surfaces.user_files(os_name=os_name, env=env, home=home))
    system = surfaces.user_files(scope="system", os_name=os_name, env=env, home=home or Path(os.sep))
    out.extend((loc.path, loc.surface) for loc in system)
    return out


def _group(found: Iterable[tuple[Path, surfaces.Surface]]) -> dict[tuple[str, Path], list[surfaces.Surface]]:
    """The rows naming each (client, file), in table order."""
    grouped: dict[tuple[str, Path], list[surfaces.Surface]] = {}
    for path, surface in found:
        rows = grouped.setdefault((surface.client, path), [])
        if surface not in rows:
            rows.append(surface)
    return grouped


def _found_surface(client: str, path: Path, rows: list[surfaces.Surface], project_root: Path | None) -> FoundSurface:
    """One inventory entry: the file, the rows naming it, and what it holds."""
    first = rows[0]
    scanned = any(row.readers for row in rows)
    if first.scope == "project" and project_root is not None:
        scanned = scanned and _is_scanned(path.relative_to(project_root).as_posix(), path)
    found = FoundSurface(
        client_id=client, kind=first.kind, scope=first.scope, pattern=first.pattern,
        path=path.as_posix(), scanned=scanned, kinds=list(dict.fromkeys(row.kind for row in rows)),
    )
    _examine(found, path, rows)
    return found


def inventory(
    project_root: Path | None = None,
    *,
    os_name: str | None = None,
    env: Mapping[str, str] | None = None,
    home: Path | None = None,
) -> Inventory:
    """Every agent client file on this machine, and in `project_root` when given.

    Args:
        project_root: A project whose `discover` rows are listed too, or None.
        os_name: The OS whose user and system rows apply; this one by default.
        env: The environment the anchors read; `os.environ` by default.
        home: The home directory; `Path.home()` by default. A home Python cannot
            find leaves the user rows out.

    Returns:
        The inventory: project files first, then user and system files, each
        (client, file) once, in table order.
    """
    os_name = surfaces.current_os() if os_name is None else os_name
    env = os.environ if env is None else env
    if home is None:
        try:
            home = Path.home()
        except (RuntimeError, KeyError):
            home = None
    found = _project_found(project_root) if project_root is not None else []
    grouped = _group([*found, *_host_found(os_name, env, home)])
    return Inventory(
        scope="project+machine" if project_root is not None else "machine",
        project_root=project_root.as_posix() if project_root is not None else None,
        os_name=os_name,
        home=home.as_posix() if home is not None else None,
        generated_at=_generated_at(env),
        surfaces=[_found_surface(client, path, rows, project_root) for (client, path), rows in grouped.items()],
    )


# ---- Writing it out ---------------------------------------------------------------


def _redacted_name(name: str) -> str:
    """`sha256:` and the first 12 hex digits of the salted SHA-256 of `name`."""
    return "sha256:" + hashlib.sha256((_IDENTITY_SALT + name).encode("utf-8")).hexdigest()[:12]


def _under_home(path: str, home: str | None) -> str:
    """`path` as `~/...` when it is under `home`; unchanged when `home` is None."""
    if not home:
        return path
    base = home.rstrip("/")
    if path == base or path.startswith(base + "/"):
        return "~" + path[len(base):]
    return path


def _identity(inv: Inventory, redact: bool) -> tuple[dict[str, str], dict[str, str]]:
    """The `host` and `user` objects."""
    try:
        user_name = getpass.getuser()
    except (KeyError, OSError, ImportError):  # no login name for this uid
        user_name = ""
    host_name = platform.node()
    host = {"name": host_name, "os": inv.os_name, "osVersion": platform.release(), "arch": platform.machine()}
    user = {"name": user_name, "home": inv.home or ""}
    if redact:
        host["name"] = _redacted_name(host_name) if host_name else ""
        user["name"] = _redacted_name(user_name) if user_name else ""
        user["home"] = "~" if inv.home else ""
    return host, user


def _surface_payload(found: FoundSurface, home: str | None) -> dict[str, Any]:
    return {
        "kind": found.kind,
        "kinds": found.kinds,
        "scope": found.scope,
        "pattern": found.pattern,
        "path": _under_home(found.path, home),
        "sizeBytes": found.size_bytes,
        "modified": found.modified,
        "parse": found.parse,
        "scanned": found.scanned,
        "mcpServers": [
            {"name": s.name, "transport": s.transport, "launcher": s.launcher, "package": s.package,
             "host": s.host, "disabled": s.disabled}
            for s in found.mcp_servers
        ],
        "hookCount": found.hook_count,
        "hookEvents": found.hook_events,
    }


def _legacy_payload(agents: list[DiscoveredAgent], home: str | None) -> list[dict[str, Any]]:
    """The deprecated `agents` entries, paths under the home as `~/...` when redacting."""
    out: list[dict[str, Any]] = []
    for agent in agents:
        entry = asdict(agent)
        if home:
            for key in ("config_files", "not_scanned_files"):
                entry[key] = [_under_home(PurePath(p).as_posix(), home) for p in entry[key]]
        out.append(entry)
    return out


def inventory_payload(
    inv: Inventory, *, version: str, redact_identity: bool = False, legacy: list[DiscoveredAgent] | None = None,
) -> dict[str, Any]:
    """The `discover-v1` document `aak discover --format json` writes.

    Args:
        inv: The inventory.
        version: The AgentAuditKit release writing it.
        redact_identity: Replace the host and user names with salted hashes, the
            home directory with `~`, and every path under it with its `~/` form.
        legacy: `discover_agents`' list, written as the deprecated `count` and
            `agents` keys with their old meaning.
    """
    host, user = _identity(inv, redact_identity)
    home = inv.home if redact_identity else None
    by_client: dict[str, list[dict[str, Any]]] = {}
    for found in inv.surfaces:
        by_client.setdefault(found.client_id, []).append(_surface_payload(found, home))
    clients = [
        {"id": client.id, "name": client.name, "status": client.status, "surfaces": by_client[client.id]}
        for client in surfaces.CLIENTS if client.id in by_client
    ]
    agents = legacy or []
    return {
        "schemaVersion": INVENTORY_SCHEMA,
        "tool": {"name": "agent-audit-kit", "version": version},
        "generatedAt": inv.generated_at,
        "host": host,
        "user": user,
        "scope": inv.scope,
        "projectRoot": _under_home(inv.project_root, home) if inv.project_root else None,
        "summary": {
            "clients": len(clients),
            "surfaces": len(inv.surfaces),
            "mcpServers": sum(len(f.mcp_servers) for f in inv.surfaces),
            "hooks": sum(f.hook_count for f in inv.surfaces),
        },
        "clients": clients,
        "count": len(agents),
        "agents": _legacy_payload(agents, home),
    }
