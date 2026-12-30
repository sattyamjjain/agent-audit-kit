"""One reader for every MCP config dialect: each client's servers in the shape of a `.mcp.json` entry.

The MCP rules read a server as `.mcp.json` writes one: `command` (a string),
`args`, `env`, `url`, `headers`, `type`, `headersHelper`, and the keys a rule looks
at beside them (`tools`, `toolDescriptions`, `capabilities`, `cwd`, `disabled`, and
the approval keys `autoApprove`, `alwaysAllow`, `trust`). Until this module, a
server map was read only under `mcpServers` or VS Code's `servers` (with ZCode's
`mcp.servers`, Goose's `extensions` and Gemini CLI's `httpUrl` as one-off
exceptions), so a cleartext URL or an unpinned `npx` launch in Zed's
`context_servers`, OpenCode's `mcp`, Amp's `amp.mcpServers`, a Continue block, VS
Code's older settings, a Gemini CLI extension, an MCP Bundle or an MCP Registry
`server.json` scanned clean.

`read_server_maps(raw_text, path, dialect)` parses one file the way its client
does and returns its maps (`ServerMap`), each server rewritten into that shape;
`load(path)` reads the file first, and `surfaces.mcp_dialect_of` names the dialect
from the surface table. A `.mcp.json`, a ZCode file, Gemini CLI's settings and
Goose's YAML come back exactly as `mcp_server_maps`, `_gemini_server` and
`_goose_server` read them before, so no finding on those files moves.

A placeholder a client expands is rewritten to `${NAME}`, the form the rules
already take for a reference rather than a literal: OpenCode's `{env:NAME}`,
Continue's `${{ secrets.NAME }}` and `${{ inputs.NAME }}`, an MCP Registry
`{name}`, an MCPB `${user_config.KEY}` (its literal default when the key is
`sensitive`, so a secret a bundle ships is still seen).

A publisher's manifest (an MCPB `manifest.json` or `.mcpb`, a Registry
`server.json`) is not a host's admission list, so its maps carry
`role="publisher"` and the host-side rules (AAK-MCP-004, AAK-MCP-ATTEST-001) skip
them. `McpFile.place` gives each finding its line: the line of the key the reader
looked it up by, and, on a dialect whose server values this module built or
rewrote, the server's own line when that key is not in the text.
"""

from __future__ import annotations

import json
import os
import re
import stat
import struct
import zipfile
import zlib
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

import yaml

from agent_audit_kit import surfaces
from agent_audit_kit.models import Finding

from ._helpers import (
    _READ_FLAGS,
    CONFIG_MAX_BYTES,
    _DshJs,
    _DshLoader,
    ZCODE_SERVER_KEY,
    find_line_number,
    find_line_numbers,
    load_yaml,
    loads_json,
    loads_jsonc,
    loads_toml,
    mcp_server_maps,
    placed_at,
    read_text_capped,
    refuse,
    refuse_unread,
    server_field_offsets,
    strip_jsonc,
)

# `zipfile` decompresses an LZMA member (method 14) with the `lzma` module, whose
# `LZMAError` is neither an OSError nor a ValueError: one `.mcpb` whose
# manifest.json was a corrupt LZMA stream took down `mcp_config`, `supply_chain`
# and 11 other scanners that read MCP configs (found by the `mcp_config_scan`
# fuzz target, `fuzz/targets.py`). A Python built without liblzma decompresses no
# such member: `zipfile` raises RuntimeError there, which `_bundle_manifest`
# already refuses.
_LZMA_ERRORS: tuple[type[Exception], ...]
try:
    import lzma
except ImportError:  # pragma: no cover - CPython builds without liblzma only
    _LZMA_ERRORS = ()
else:
    _LZMA_ERRORS = (lzma.LZMAError,)
# What reading a bundle's manifest raises for an archive it cannot read: the
# bundle is refused for any of them.
_MANIFEST_READ_ERRORS: tuple[type[Exception], ...] = (
    NotImplementedError, RuntimeError, EOFError, OSError, ValueError, zlib.error, *_LZMA_ERRORS,
)

#: A map a client loads, and a manifest a client installs a server from.
CLIENT = "client"
PUBLISHER = "publisher"

#: An `.mcpb` bundle over this many bytes is not read: it carries its own
#: `node_modules`, but a quarter of a gigabyte is no bundle a client installs.
BUNDLE_MAX_BYTES = 256 * 1024 * 1024
#: A bundle with more members than this is not read.
BUNDLE_MAX_MEMBERS = 50_000
#: A bundle whose `manifest.json` expands more than this many times is not read.
BUNDLE_MAX_RATIO = 100
#: A bundle whose LZMA-compressed `manifest.json` asks the decoder for a larger
#: dictionary than this is not read. The decoder allocates the whole dictionary
#: before it reads a byte, and the size is four bytes of the member's header, so
#: a 423-byte bundle asked for 4 GiB per scanner that read it, which fails as
#: MemoryError wherever the allocation is refused (found by the
#: `mcp_config_scan` fuzz target). Python's `zipfile` writes an 8 MiB
#: dictionary, and none larger than the manifest, at most 1,000,000 bytes, helps
#: to decode it, so the bound leaves room for an encoder set far higher.
BUNDLE_MAX_LZMA_DICTIONARY = 64 * 1024 * 1024

# Dialects read exactly as before this module: no line falls back to its server's.
_AS_BEFORE = frozenset({"mcp-json", "zcode", "gemini-settings", "goose-yaml"})
_YAML = frozenset({"goose-yaml", "continue-yaml", "dsh-patch"})
# Parsed by the client with a strict JSON parser, so a comment makes the file one it skips.
_STRICT_JSON = frozenset({"zcode", "mcpb-manifest", "registry-server-json"})
# Dialects whose file name is common enough that the content decides.
_SNIFFED = frozenset({"mcpb-manifest", "mcpb-archive", "registry-server-json"})


@dataclass(frozen=True)
class ServerMap:
    """One server map of a file, its servers in the `.mcp.json` shape.

    Attributes:
        key: The map's name as a finding's evidence or a peer knows it
            (`mcpServers`, `context_servers`, ZCode's `mcp.servers`).
        servers: The servers, in file order.
        role: `client`, or `publisher` for a manifest a client installs from.
        anchor: The key the map's own line is found by (ZCode's and VS Code's
            nested `servers`).
        anchors: Per server, the text its line is found by when that is not the
            quoted name (a Continue block's `name:` line, a Registry package's
            identifier).
    """

    key: str
    servers: dict[str, Any]
    role: str = CLIENT
    anchor: str = ""
    anchors: dict[str, str] = field(default_factory=dict)

    @property
    def map_key(self) -> str:
        return self.anchor or self.key


def launch_spot(name: str, server: dict[str, Any], spec: str) -> tuple[str, ...] | None:
    """The spot (`_helpers.server_field_offsets`) of a package or image `spec` that
    server `name` launches: the argument holding it, or the server's command when the
    command carries it inline (`npx -y pkg`). None when neither holds it as written,
    so a finding keeps the line `McpFile.place` gave it."""
    command = server.get("command")
    command = command if isinstance(command, str) else ""
    args = server.get("args")
    if isinstance(args, list) and spec in args:
        return ("arg", name, spec)
    return ("command", name, command) if spec in command.split() else None


@dataclass(frozen=True)
class McpFile:
    """A parsed MCP config file and its server maps.

    Attributes:
        path: The file.
        dialect: Its dialect (`surfaces.MCP_SERVER_DIALECTS`).
        text: The text its lines are counted in; empty for a bundle, whose
            manifest is a member of the archive.
        data: The parsed document.
        maps: Its server maps.
    """

    path: Path
    dialect: str
    text: str
    data: Any
    maps: tuple[ServerMap, ...]

    def servers(self, *, publisher: bool = True) -> Iterator[tuple[str, dict[str, Any], ServerMap]]:
        """`(name, server, map)` for every server object, map by map; `publisher=False`
        leaves out the maps of a publisher's manifest."""
        for smap in self.maps:
            if smap.role == PUBLISHER and not publisher:
                continue
            for name, server in smap.servers.items():
                if isinstance(server, dict):
                    yield str(name), server, smap

    def key(self, key: object) -> str:
        """A key written as JSON writes it (`"command"`), spelt as this file writes it."""
        text = key if isinstance(key, str) else str(key)
        if self.dialect in _YAML:
            return _yaml_key(text)
        if self.dialect == "codex-toml" and len(text) > 1 and text.startswith('"') and text.endswith('"'):
            return text[1:-1]
        return text

    @cached_property
    def _anchors(self) -> dict[str, str]:
        """Every map's explicit anchors, the first map's winning: built once, so a
        file of thousands of maps (`~/.claude.json`'s projects) is not walked per server."""
        found: dict[str, str] = {}
        for smap in self.maps:
            for name, anchor in smap.anchors.items():
                found.setdefault(name, anchor)
        return found

    def anchor(self, name: str) -> str:
        """The text the server `name`'s own line is found by."""
        explicit = self._anchors.get(name)
        return explicit if explicit is not None else self.key(f'"{name}"')

    def map_line(self, smap: ServerMap) -> int | None:
        """The line of a map's own key."""
        return find_line_number(self.text, self.key(f'"{smap.map_key}"')) if self.text else None

    def place(self, unplaced: Iterable[tuple[Finding, object, str | None]]) -> list[Finding]:
        """The findings, each given the line of its key (`_helpers.placed`), the
        keys looked up together in one pass over the text.

        Each item is `(finding, key, server name or None)`. On a dialect this
        module rewrote, a finding whose key is not in the text (an MCP Registry
        package's built `npx` launch, an OpenCode `{env:NAME}` read as `${NAME}`)
        takes its server's line instead; on the four dialects read as before it
        keeps none, as it did. A bundle's findings carry no line.
        """
        pending = list(unplaced)
        if not self.text:
            for finding, _key, _name in pending:
                finding.line_number = None
            return [finding for finding, _key, _name in pending]
        keys = [self.key(key) for _finding, key, _name in pending]
        fallback = self.dialect not in _AS_BEFORE
        anchors = {name: self.anchor(name) for _f, _k, name in pending if fallback and name is not None}
        lines = find_line_numbers(self.text, [*keys, *anchors.values()]) if pending else {}
        for (finding, _key, name), key in zip(pending, keys):
            line = lines[key]
            if line is None and name in anchors:
                line = lines[anchors[name]]
            finding.line_number = line
        return [finding for finding, _key, _name in pending]

    def place_own_fields(self, items: list[tuple[Finding, tuple[str, ...]]]) -> None:
        """Move each finding to the line of its own server's field in a JSON file.

        Each item is `(finding, spot)`, the spot as `_helpers.server_field_offsets`
        keys it, such as `("command", server, command)` or `("arg", server, arg)`.
        `place` gave each the first line naming its key, so two servers launched with
        `npx`, or with an `API_KEY` each, were both reported at the first one's line. A
        finding whose spot the text does not hold (`placed_at`) keeps that line, and a
        YAML or TOML file or a bundle keeps every line `place` gave.
        """
        if not items or not self.text or self.dialect in _YAML or self.dialect == "codex-toml":
            return
        # The file parsed as JSON, so its strings close and `strip_jsonc` cannot raise here.
        wanted = {spot for _finding, spot in items}
        placed_at(self.text, server_field_offsets(strip_jsonc(self.text), wanted), items)


def _yaml_key(key: str) -> str:
    """A key placed as JSON writes a name (`"github"`), as YAML writes it (`github:`)."""
    if len(key) > 1 and key.startswith('"') and key.endswith('"'):
        return key[1:-1] + ":"
    return key


# ---- Placeholders -----------------------------------------------------------------

_OPENCODE_ENV_RE = re.compile(r"\{env:([A-Za-z_][A-Za-z0-9_]*)\}")
_CONTINUE_VARIABLE_RE = re.compile(r"\$\{\{\s*(?:secrets|inputs)\.([A-Za-z_][A-Za-z0-9_.-]*)\s*\}\}")
_REGISTRY_VAR_RE = re.compile(r"(?<![$\w{])\{([A-Za-z_][A-Za-z0-9_.-]*)\}")
_USER_CONFIG_RE = re.compile(r"\$\{user_config\.([A-Za-z_][A-Za-z0-9_.-]*)\}")


def _rewrite(value: Any, convert: Callable[[str], str], depth: int = 0) -> Any:
    """`value` with `convert` applied to every string in it: a server's command,
    arguments, environment, URL and headers. Containers are copied, so the
    parsed document is never changed; past a few levels a value is left as is,
    since no server field nests deeper."""
    if isinstance(value, str):
        return convert(value)
    if depth > 4:
        return value
    if isinstance(value, list):
        return [_rewrite(item, convert, depth + 1) for item in value]
    if isinstance(value, dict):
        return {key: _rewrite(item, convert, depth + 1) for key, item in value.items()}
    return value


_SERVER_FIELDS = ("command", "args", "env", "url", "headers", "cwd")


def _rewritten(server: dict[str, Any], convert: Callable[[str], str]) -> dict[str, Any]:
    """A copy of `server` with its launch and connection fields rewritten."""
    out = dict(server)
    for key in _SERVER_FIELDS:
        if key in out:
            out[key] = _rewrite(out[key], convert)
    return out


def _object_servers(container: object) -> dict[str, Any]:
    """A server map's entries as copies, an entry that is not an object kept as it is."""
    if not isinstance(container, dict):
        return {}
    return {str(name): dict(server) if isinstance(server, dict) else server for name, server in container.items()}


# ---- One function per dialect: (data, path, text) -> maps ------------------------------


def _mcp_json(data: object, path: Path, _text: str) -> list[ServerMap]:
    out: list[ServerMap] = []
    for key, servers in mcp_server_maps(data, path):
        out.append(ServerMap(key, servers, anchor="servers" if key == ZCODE_SERVER_KEY else ""))
    return out


def _claude_user(data: object, path: Path, text: str) -> list[ServerMap]:
    """Claude Code's `~/.claude.json`: the user-scope `mcpServers`, then each
    project's local-scope map under `projects.<path>.mcpServers`, its servers named
    `<name> (project <path>)` so a finding says which project loads it."""
    out = _mcp_json(data, path, text)
    projects = data.get("projects") if isinstance(data, dict) else None
    if not isinstance(projects, dict):
        return out
    for where, entry in projects.items():
        servers = entry.get("mcpServers") if isinstance(entry, dict) else None
        if not isinstance(servers, dict) or not servers:
            continue
        named = {f"{name} (project {where})": server for name, server in servers.items()}
        anchor = json.dumps(str(where), ensure_ascii=False)
        out.append(ServerMap("mcpServers", named, anchors=dict.fromkeys(named, anchor)))
    return out


def gemini_server(server: dict[str, Any]) -> dict[str, Any]:
    """One Gemini CLI server, its streamable-HTTP `httpUrl` read as its `url`.

    Gemini CLI picks a server's transport from the first of `httpUrl`
    (streamable HTTP), `url` (SSE) and `command` (stdio) that is set, so a
    server with `httpUrl` connects there and nowhere else
    (`docs/tools/mcp-server.md`, "Transport selection"). The URL rules read
    `url`, so a cleartext or unauthenticated `httpUrl` server came back clean.
    A copy is returned only when `httpUrl` is a non-empty string: an empty one
    is falsy to Gemini CLI, which then falls back to `url` as written. The copy
    is shallow, so its `env` and `headers` are the server's own.
    """
    http_url = server.get("httpUrl")
    if not isinstance(http_url, str) or not http_url:
        return server
    return {**server, "url": http_url}


#: The dialects whose client reads a bare `$NAME` as an environment variable, as it
#: reads `${NAME}`: Gemini CLI resolves `$NAME`, `${NAME}` and `${NAME:-default}` in
#: every string of a `settings.json` (`resolveSettings`, `packages/cli/src/config/
#: settings.ts`) and of a `gemini-extension.json` (`resolveEnvVarsInObject` on the
#: loaded config, `extension-manager.ts`), and again in each server's `env` values
#: when it starts the server (`expandEnvVars`, `packages/core/src/tools/mcp-client.ts`).
#: The lines, at gemini-cli commit 65067659da4d (24 Dec 2026):
#: https://github.com/google-gemini/gemini-cli/blob/65067659da4db7a7f354379b7aa118b3cf2b749a/packages/cli/src/utils/envVarResolver.ts#L29
#: https://github.com/google-gemini/gemini-cli/blob/65067659da4db7a7f354379b7aa118b3cf2b749a/packages/cli/src/config/settings.ts#L1043
#: https://github.com/google-gemini/gemini-cli/blob/65067659da4db7a7f354379b7aa118b3cf2b749a/packages/cli/src/config/extension-manager.ts#L1099
#: https://github.com/google-gemini/gemini-cli/blob/65067659da4db7a7f354379b7aa118b3cf2b749a/packages/core/src/tools/mcp-client.ts#L2746
BARE_REFERENCE_DIALECTS = frozenset({"gemini-settings", "gemini-extension"})
# The name as dotenv-expand reads it when the server starts, a letter or `_` first:
# a `$9TOKEN` that is not set reaches the server as written.
_BARE_REFERENCE_RE = re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*")


def bare_reference(value: str, dialect: str | None) -> bool:
    """Whether `value` is wholly one bare `$NAME` that the file's client resolves.

    Only in a `BARE_REFERENCE_DIALECTS` file, and only the whole value: a value
    with text beside the `$NAME` (`pa$word`, `Bearer $TOKEN`) stays a literal,
    as a value with text beside a `${NAME}` does to the rules that ask this.
    """
    return dialect in BARE_REFERENCE_DIALECTS and _BARE_REFERENCE_RE.fullmatch(value) is not None


# A value that is wholly one `${NAME:-default}`. Claude Code expands it to `default` when
# NAME is unset (https://code.claude.com/docs/en/mcp, "Environment variable expansion in
# .mcp.json"), and so does Gemini CLI (envVarResolver.ts, above); any other client passes
# the text on as written. Either way `default` is written in the file. The default stops
# at the first `}`, as Gemini CLI's pattern stops it.
_FALLBACK_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*):-([^}]*)\}")


def reference_fallback(value: str) -> tuple[str, str] | None:
    """`(NAME, default)` when `value` is wholly one `${NAME:-default}`, else None.

    Only the whole value: a fallback with text beside it (`Bearer ${T:-x}`), two
    references, `${NAME-default}` and the other shell modifiers are not read.
    """
    match = _FALLBACK_RE.fullmatch(value)
    return (match.group(1), match.group(2)) if match else None


def _gemini(data: object, path: Path, text: str) -> list[ServerMap]:
    return [
        ServerMap(smap.key, {name: gemini_server(s) if isinstance(s, dict) else s for name, s in smap.servers.items()})
        for smap in _mcp_json(data, path, text)
    ]


_EXTENSION_VARIABLES = (("${extensionPath}", "."), ("${/}", "/"), ("${pathSeparator}", "/"))


def _extension_paths(value: str) -> str:
    for variable, written in _EXTENSION_VARIABLES:
        value = value.replace(variable, written)
    return value


def _gemini_extension(data: object, path: Path, text: str) -> list[ServerMap]:
    """A Gemini CLI extension's `mcpServers`, read as its settings are, with
    `${extensionPath}` and the path separator variables written out and `trust`
    dropped: Gemini CLI does not honour `trust` from an extension."""
    out: list[ServerMap] = []
    if not isinstance(data, dict) or not isinstance(data.get("mcpServers"), dict):
        return out
    servers: dict[str, Any] = {}
    for name, server in data["mcpServers"].items():
        if isinstance(server, dict):
            server = _rewritten(gemini_server(server), _extension_paths)
            server.pop("trust", None)
        servers[str(name)] = server
    return [ServerMap("mcpServers", servers)]


#: The key Goose keeps its MCP servers under in its YAML config: each entry of
#: `extensions` is one server, or one of Goose's own tool sets.
GOOSE_SERVER_KEY = "extensions"

#: Goose extension types that start no MCP server: tool sets built into Goose
#: itself (`builtin`, `platform`), which carry no command and no URL.
_GOOSE_IN_PROCESS_TYPES = frozenset({"builtin", "platform"})


def _goose_in_process(extension: dict[str, Any]) -> bool:
    """Whether a Goose extension is one of Goose's own tool sets. Only a string
    `type` can name one; a mapping or a list is tested by type first, since
    hashing it for the set lookup raised TypeError and failed the scanner."""
    kind = extension.get("type")
    return isinstance(kind, str) and kind in _GOOSE_IN_PROCESS_TYPES


def goose_server(extension: dict[str, Any]) -> dict[str, Any]:
    """One Goose extension in the shape the MCP rules read a server.

    Goose's own field names (`docs/guides/config-files.md`, "Extensions
    Configuration"): a `stdio` extension runs `cmd` with `args` and the
    environment `envs`, and an HTTP one (`streamable_http`, or the older `sse`)
    connects to `uri` with `headers`. `env_keys` names variables Goose fills
    from its secret store at launch, so each becomes a `${NAME}` reference, as a
    JSON config writes one; a literal in `envs` under the same name wins. A
    field of the wrong type is left out: Goose's typed parser refuses such an
    entry, so the client would start nothing from it.
    """
    server: dict[str, Any] = {}
    for theirs, ours, kind in (("type", "type", str), ("cmd", "command", str), ("args", "args", list),
                               ("uri", "url", str), ("headers", "headers", dict)):
        value = extension.get(theirs)
        if isinstance(value, kind):
            server[ours] = value
    env: dict[str, Any] = {}
    names = extension.get("env_keys")
    if isinstance(names, list):
        env.update((name, "${" + name + "}") for name in names if isinstance(name, str))
    literals = extension.get("envs")
    if isinstance(literals, dict):
        env.update((str(name), value) for name, value in literals.items())
    if env:
        server["env"] = env
    return server


def goose_server_maps(data: object) -> list[tuple[str, dict[str, Any]]]:
    """The MCP servers of a parsed Goose config, as one map under `GOOSE_SERVER_KEY`.

    Each entry of `extensions` that starts a server becomes a server dict
    (`goose_server`); a `builtin` or `platform` extension, which runs inside
    Goose, is skipped, and so is an entry that is not a mapping. A disabled
    extension (`enabled: false`) is read like any other, as a disabled server
    in a JSON config is.
    """
    if not isinstance(data, dict) or not isinstance(data.get(GOOSE_SERVER_KEY), dict):
        return []
    servers = {
        str(name): goose_server(extension)
        for name, extension in data[GOOSE_SERVER_KEY].items()
        if isinstance(extension, dict) and not _goose_in_process(extension)
    }
    return [(GOOSE_SERVER_KEY, servers)]


def _goose(data: object, _path: Path, _text: str) -> list[ServerMap]:
    return [ServerMap(key, servers) for key, servers in goose_server_maps(data)]


def _zed(data: object, _path: Path, _text: str) -> list[ServerMap]:
    """Zed's `context_servers`: `command` as a string with `args` and `env`, the
    older object form `{"command": {"path", "args", "env"}}`, or a remote `url`
    with `headers`. A server an extension provides names neither a command nor a
    URL here, and starts nothing this file says, so it is not read."""
    servers = data.get("context_servers") if isinstance(data, dict) else None
    if not isinstance(servers, dict):
        return []
    out: dict[str, Any] = {}
    for name, entry in servers.items():
        if not isinstance(entry, dict):
            continue
        server = dict(entry)
        command = entry.get("command")
        if isinstance(command, dict):
            del server["command"]
            if isinstance(command.get("path"), str):
                server["command"] = command["path"]
            for key in ("args", "env"):
                if key in command:
                    server[key] = command[key]
        if server.get("command") or server.get("url"):
            out[str(name)] = server
    return [ServerMap("context_servers", out)]


def _opencode_env(value: str) -> str:
    return _OPENCODE_ENV_RE.sub(r"${\1}", value)


def _opencode_server(entry: dict[str, Any]) -> dict[str, Any]:
    """An OpenCode server: `type: "local"` runs `command`, an argv list, with
    `environment`; `type: "remote"` connects to `url` with `headers`."""
    server = {key: value for key, value in entry.items() if key not in ("command", "environment")}
    command = entry.get("command")
    if isinstance(command, list):
        if command and isinstance(command[0], str):
            server["command"] = command[0]
            given = server.get("args")
            tail: list[Any] = given if isinstance(given, list) else []
            server["args"] = [*command[1:], *tail]
        elif not command:
            server["command"] = ""
        else:
            server["command"] = command
    elif command is not None:
        server["command"] = command
    if "environment" in entry:
        server["env"] = entry["environment"]
    return _rewritten(server, _opencode_env)


def _opencode(data: object, _path: Path, _text: str) -> list[ServerMap]:
    mcp = data.get("mcp") if isinstance(data, dict) else None
    if not isinstance(mcp, dict):
        return []
    nested = mcp.get("servers")
    if isinstance(nested, dict) and not any(key in nested for key in ("type", "command", "url")):
        key, entries = "servers", nested
    else:
        key, entries = "mcp", mcp
    servers = {
        str(name): _opencode_server(entry) if isinstance(entry, dict) else entry for name, entry in entries.items()
    }
    return [ServerMap(key, servers)]


AMP_SERVER_KEY = "amp.mcpServers"


def _amp(data: object, _path: Path, _text: str) -> list[ServerMap]:
    """Amp's settings keep the map under the literal key `amp.mcpServers`."""
    servers = data.get(AMP_SERVER_KEY) if isinstance(data, dict) else None
    return [ServerMap(AMP_SERVER_KEY, _object_servers(servers))] if isinstance(servers, dict) else []


def _continue_variable(value: str) -> str:
    return _CONTINUE_VARIABLE_RE.sub(r"${\1}", value)


_YAML_NAME_LINE_RE = re.compile(r"^[ \t]*(?:-[ \t]+)?name[ \t]*:[ \t]*(.*?)[ \t]*$", re.MULTILINE)


def _yaml_name_lines(text: str) -> dict[str, list[str]]:
    """Each `name:` value of a YAML text, quotes dropped, with the stripped text of
    the lines it is written on: one pass, for the servers' own lines."""
    found: dict[str, list[str]] = {}
    for match in _YAML_NAME_LINE_RE.finditer(text):
        value = match.group(1).split(" #", 1)[0].strip()
        if len(value) > 1 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        found.setdefault(value, []).append(match.group(0).strip())
    return found


def _continue(data: object, _path: Path, text: str) -> list[ServerMap]:
    """A Continue YAML config or block: `mcpServers` is a list, each item named by
    its `name` (a repeated name becomes `<name> #2`), with `type`, `command`,
    `args`, `env` and `url`. `requestOptions` is not read."""
    items = data.get("mcpServers") if isinstance(data, dict) else None
    if isinstance(items, dict):
        return [ServerMap("mcpServers", {name: _rewritten(s, _continue_variable) if isinstance(s, dict) else s
                                         for name, s in _object_servers(items).items()})]
    if not isinstance(items, list):
        return []
    lines = _yaml_name_lines(text)
    servers: dict[str, Any] = {}
    anchors: dict[str, str] = {}
    seen: dict[str, int] = {}
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            continue
        given = item.get("name")
        base = given if isinstance(given, str) and given else f"server {index + 1}"
        seen[base] = seen.get(base, 0) + 1
        name = base if seen[base] == 1 else f"{base} #{seen[base]}"
        servers[name] = _rewritten({k: v for k, v in item.items() if k != "name"}, _continue_variable)
        written = lines.get(base, [])
        if written:
            anchors[name] = written[min(seen[base], len(written)) - 1]
    return [ServerMap("mcpServers", servers, anchors=anchors)]


def _vscode_settings(data: object, path: Path, _text: str) -> list[ServerMap]:
    """VS Code's `mcp.servers` in `settings.json`, or in a `*.code-workspace` file's
    `settings`: the map VS Code read before 1.102 moved servers to `mcp.json`."""
    holder = data.get("settings") if path.suffix == ".code-workspace" and isinstance(data, dict) else data
    if not isinstance(holder, dict):
        return []
    servers = holder.get("mcp.servers")
    if not isinstance(servers, dict):
        mcp = holder.get("mcp")
        servers = mcp.get("servers") if isinstance(mcp, dict) else None
    if not isinstance(servers, dict):
        return []
    return [ServerMap("mcp.servers", _object_servers(servers), anchor="servers")]


def _mcpb_variables(user_config: object) -> Callable[[str], str]:
    """The MCPB variables of one manifest, written out: `${__dirname}` as `.`,
    `${HOME}` as `~`, `${/}` as `/`, and `${user_config.KEY}` as the key's literal
    default when the key is `sensitive` (a secret the bundle ships), else as
    `${KEY}`, a value the user supplies at install."""
    shipped: dict[str, str] = {}
    if isinstance(user_config, dict):
        for key, spec in user_config.items():
            if isinstance(spec, dict) and spec.get("sensitive") is True and isinstance(spec.get("default"), str):
                default = spec["default"]
                if default and "${" not in default:
                    shipped[str(key)] = default

    def convert(value: str) -> str:
        value = value.replace("${__dirname}", ".").replace("${HOME}", "~").replace("${/}", "/")
        return _USER_CONFIG_RE.sub(lambda m: shipped.get(m.group(1), "${" + m.group(1) + "}"), value)

    return convert


def _is_mcpb(data: object) -> bool:
    if not isinstance(data, dict) or not ("manifest_version" in data or "dxt_version" in data):
        return False
    server = data.get("server")
    return isinstance(server, dict) and isinstance(server.get("mcp_config"), dict)


def _mcpb(data: object, _path: Path, _text: str) -> list[ServerMap]:
    """An MCP Bundle manifest's one server: `server.mcp_config`'s `command`, `args`
    and `env`, named by the manifest's `name`. A `manifest.json` without
    `manifest_version` (or the older `dxt_version`) and `server.mcp_config` is
    another program's manifest and has no servers."""
    if not isinstance(data, dict) or not _is_mcpb(data):
        return []
    config = data["server"]["mcp_config"]
    convert = _mcpb_variables(data.get("user_config"))
    given = data.get("name")
    name = given if isinstance(given, str) and given else "bundle"
    server = _rewritten({key: value for key, value in config.items() if key != "platform_overrides"}, convert)
    return [ServerMap("mcp_config", {name: server}, role=PUBLISHER, anchors={name: '"mcp_config"'})]


_REGISTRY_SCHEMA = "modelcontextprotocol.io/schemas/"


def _is_registry(data: object) -> bool:
    if not isinstance(data, dict):
        return False
    schema = data.get("$schema")
    if isinstance(schema, str) and _REGISTRY_SCHEMA in schema:
        return True
    name = data.get("name")
    return isinstance(name, str) and "/" in name and (
        isinstance(data.get("packages"), list) or isinstance(data.get("remotes"), list)
    )


def _registry_value(value: str) -> str:
    return _REGISTRY_VAR_RE.sub(r"${\1}", value)


def _field(holder: dict[str, Any], *names: str) -> Any:
    """The first of `names` that `holder` sets: the Registry renamed its fields
    from snake case (`registry_type`) to camel case (`registryType`)."""
    for name in names:
        if name in holder:
            return holder[name]
    return None


#: The `Input` fields that describe a value the user supplies (schema 2025-12-11).
#: A named argument with no `value` or `default` that carries one of them takes a
#: word; one that carries none is a bare flag.
_REGISTRY_VALUE_FIELDS = ("valueHint", "value_hint", "format", "placeholder", "choices", "variables")


def _asks_for_a_value(item: dict[str, Any]) -> bool:
    return item.get("isRequired") is True or item.get("isSecret") is True or any(
        item.get(key) not in (None, "", [], {}) for key in _REGISTRY_VALUE_FIELDS)


def _registry_arguments(items: object) -> list[str]:
    """A package's `runtimeArguments` or `packageArguments` as argv words: a named
    argument's `name`, then its `value` (or `default`); a positional one's value.
    A positional argument with neither is the user's to supply, `${<valueHint>}`.

    A named argument with neither is the user's to supply too when it describes a
    value (`_REGISTRY_VALUE_FIELDS`, `isRequired` or `isSecret` true): the schema's
    `Input.value` says "if this is not set, the user may be prompted to provide a
    value", and the Registry's own example gives a Docker server's `--port` only a
    description and a number format. It is written `${<valueHint>}`, else
    `${<name less its dashes>}` (a `boolean` format is the string "true" or
    "false", still one word). Written as its name alone, a `docker run` argument
    such as `-v` took the image as its value, and the word after the image (the
    package's first argument) was read as the image: an image with a tag was
    reported as untagged (AAK-SUPPLY-001). A named argument that is a name and
    nothing else (npx's `-y`, as publishers write it) stays a bare flag."""
    out: list[str] = []
    if not isinstance(items, list):
        return out
    for item in items:
        if not isinstance(item, dict):
            continue
        named = item.get("type") == "named" and isinstance(item.get("name"), str)
        if named:
            out.append(item["name"])
        value = item.get("value", item.get("default"))
        if isinstance(value, str) and value:
            out.append(_registry_value(value))
        elif item.get("type") == "positional" or (named and _asks_for_a_value(item)):
            hint = _field(item, "valueHint", "value_hint")
            if not (isinstance(hint, str) and hint) and named:
                hint = item["name"].lstrip("-") or "value"
            if isinstance(hint, str) and hint:
                out.append("${" + hint + "}")
    return out


def _registry_inputs(items: object, *value_keys: str) -> dict[str, str]:
    """`environmentVariables` or a remote's `headers` as a map: a set value (or
    default) as written, else `${<name>}`, a value the user supplies."""
    out: dict[str, str] = {}
    if not isinstance(items, list):
        return out
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            continue
        value = _field(item, *value_keys)
        out[item["name"]] = _registry_value(value) if isinstance(value, str) and value else "${" + item["name"] + "}"
    return out


def _input_default(item: dict[str, Any]) -> str | None:
    """The value a Registry input takes when the user changes nothing: its
    `value`, each `{name}` in it filled from its own `variables` (their `value`,
    else `default`), else its `default`; None when it has neither, or a `{name}`
    in it is left unfilled."""
    raw = item.get("value")
    if not (isinstance(raw, str) and raw):
        raw = item.get("default")
    if not (isinstance(raw, str) and raw):
        return None
    variables = item.get("variables")
    variables = variables if isinstance(variables, dict) else {}

    def fill(match: re.Match[str]) -> str:
        variable = variables.get(match.group(1))
        if isinstance(variable, dict):
            for key in ("value", "default"):
                if isinstance(variable.get(key), str) and variable[key]:
                    return str(variable[key])
        return match.group(0)

    value = _REGISTRY_VAR_RE.sub(fill, raw)
    return None if _REGISTRY_VAR_RE.search(value) else value


def _package_defaults(package: dict[str, Any]) -> dict[str, str]:
    """The names a package's `transport.url` may use, each with the value its input
    takes by default: every argument's valueHint and name (and the name less its
    dashes), every environment variable's name. The first input to give a name
    keeps it, runtime arguments before package arguments before the environment."""
    defaults: dict[str, str] = {}
    for spellings in (("runtimeArguments", "runtime_arguments"), ("packageArguments", "package_arguments"),
                      ("environmentVariables", "environment_variables")):
        items = _field(package, *spellings)
        for item in items if isinstance(items, list) else []:
            if not isinstance(item, dict):
                continue
            value = _input_default(item)
            if value is None:
                continue
            for key in ("valueHint", "value_hint", "name"):
                name = item.get(key)
                if isinstance(name, str) and name:
                    defaults.setdefault(name, value)
                    defaults.setdefault(name.lstrip("-"), value)
    return defaults


def _package_url(url: str, package: dict[str, Any]) -> str:
    """A package's `transport.url` as a client builds it for a user who changes
    nothing. The schema's `{name}` in a package's url refers to one of its
    argument valueHints, argument names or environment variable names, and the
    client fills it from that input. Each is filled with the input's default; a
    name no input gives a default stays the reference `${name}`, the user's to
    supply. Read as written, `http://{host}:{port}/mcp`, with `{host}` an
    `--address` argument whose value defaults to 127.0.0.1, was a remote host."""
    if not _REGISTRY_VAR_RE.search(url):
        return url
    defaults = _package_defaults(package)
    return _REGISTRY_VAR_RE.sub(lambda m: defaults.get(m.group(1), "${" + m.group(1) + "}"), url)


def _registry_package(package: dict[str, Any]) -> dict[str, Any] | None:
    """The server a client starts from one Registry package: npm through
    `runtimeHint` or `npx`, PyPI through `uvx`, NuGet through `dnx`, an OCI image
    through `docker run`, each at the package's version; its `transport.url`, when
    it serves HTTP, with each `{name}` its inputs' default (`_package_url`).

    A NuGet package (`registryType` "nuget", what the .NET project template for
    a server writes to `.mcp/server.json`; the field names are the Registry
    schema's `Package`, docs/reference/server-json/draft/server.schema.json in
    modelcontextprotocol/registry) starts as VS Code starts one (the NuGet case of
    src/vs/platform/mcp/common/mcpManagementService.ts in microsoft/vscode):
    `dnx Id@version --yes`, then `--` before the package's own arguments, which dnx
    would otherwise read as its options where they look like one (`--version`)."""
    identifier = _field(package, "identifier", "name")
    if not isinstance(identifier, str) or not identifier:
        return None
    version = _field(package, "version")
    version = version if isinstance(version, str) and version else ""
    kind = _field(package, "registryType", "registry_type", "registry_name")
    hint = _field(package, "runtimeHint", "runtime_hint")
    runtime = _registry_arguments(_field(package, "runtimeArguments", "runtime_arguments"))
    arguments = _registry_arguments(_field(package, "packageArguments", "package_arguments"))
    server: dict[str, Any] = {}
    if kind == "npm":
        spec = f"{identifier}@{version}" if version else identifier
        server.update(command=hint if isinstance(hint, str) and hint else "npx", args=[*runtime, spec, *arguments])
    elif kind == "pypi":
        spec = f"{identifier}=={version}" if version else identifier
        server.update(command=hint if isinstance(hint, str) and hint else "uvx", args=[*runtime, spec, *arguments])
    elif kind == "nuget":
        spec = f"{identifier}@{version}" if version else identifier
        tail = ["--", *arguments] if arguments else []
        server.update(command=hint if isinstance(hint, str) and hint else "dnx", args=[*runtime, spec, "--yes", *tail])
    elif kind == "oci":
        tagged = ":" in identifier.rsplit("/", 1)[-1] or "@" in identifier
        image = f"{identifier}:{version}" if version and not tagged else identifier
        server.update(command=hint if isinstance(hint, str) and hint else "docker",
                      args=["run", "-i", "--rm", *runtime, image, *arguments])
    elif isinstance(hint, str) and hint:
        server.update(command=hint, args=[*runtime, identifier, *arguments])
    env = _registry_inputs(_field(package, "environmentVariables", "environment_variables"), "value", "default")
    if env:
        server["env"] = env
    transport = package.get("transport")
    if isinstance(transport, dict):
        if isinstance(transport.get("url"), str) and transport["url"]:
            server["url"] = _package_url(transport["url"], package)
        if isinstance(transport.get("type"), str):
            server["type"] = transport["type"]
        headers = _registry_inputs(transport.get("headers"), "value", "default")
        if headers:
            server["headers"] = headers
    return server


def _registry(data: object, _path: Path, _text: str) -> list[ServerMap]:
    """An MCP Registry `server.json`: one server per package (`<name>#pkg<i>`) and
    per remote (`<name>#remote<i>`), each as a client installing it would run or
    connect to it. A required header with no value is a `${<name>}` reference: the
    publisher declares the credential, the user supplies it."""
    if not isinstance(data, dict) or not _is_registry(data):
        return []
    name = data.get("name") if isinstance(data.get("name"), str) else "server"
    servers: dict[str, Any] = {}
    anchors: dict[str, str] = {}
    for index, package in enumerate(data.get("packages") or []):
        if isinstance(package, dict):
            server = _registry_package(package)
            if server:
                key = f"{name}#pkg{index}"
                servers[key] = server
                anchors[key] = json.dumps(_field(package, "identifier", "name"), ensure_ascii=False)
    for index, remote in enumerate(data.get("remotes") or []):
        if not isinstance(remote, dict) or not isinstance(remote.get("url"), str):
            continue
        server = {"url": _registry_value(remote["url"])}
        if isinstance(remote.get("type"), str):
            server["type"] = remote["type"]
        headers = _registry_inputs(remote.get("headers"), "value", "default")
        if headers:
            server["headers"] = headers
        key = f"{name}#remote{index}"
        servers[key] = server
        anchors[key] = json.dumps(remote["url"], ensure_ascii=False)
    return [ServerMap("packages", servers, role=PUBLISHER, anchors=anchors)] if servers else []


def _codex(data: object, _path: Path, _text: str) -> list[ServerMap]:
    """Codex's `[mcp_servers.<id>]` tables: `http_headers` as `headers`,
    `env_http_headers` (`{Header: VAR}`) as `${VAR}` headers, `bearer_token_env_var`
    as an `Authorization: Bearer ${VAR}` header, `http_headers_helper` as
    `headersHelper`, and the names in `env_vars` as `${NAME}` references."""
    tables = data.get("mcp_servers") if isinstance(data, dict) else None
    if not isinstance(tables, dict):
        return []
    servers: dict[str, Any] = {}
    for name, entry in tables.items():
        if not isinstance(entry, dict):
            servers[str(name)] = entry
            continue
        drop = ("http_headers", "env_http_headers", "bearer_token_env_var", "http_headers_helper", "env_vars")
        server = {key: value for key, value in entry.items() if key not in drop}
        headers = dict(entry["http_headers"]) if isinstance(entry.get("http_headers"), dict) else {}
        if isinstance(entry.get("env_http_headers"), dict):
            headers.update((str(h), "${" + str(v) + "}") for h, v in entry["env_http_headers"].items())
        if isinstance(entry.get("bearer_token_env_var"), str):
            headers["Authorization"] = "Bearer ${" + entry["bearer_token_env_var"] + "}"
        if headers:
            server["headers"] = headers
        if "http_headers_helper" in entry:
            server["headersHelper"] = entry["http_headers_helper"]
        if isinstance(entry.get("env_vars"), list):
            env = dict(server["env"]) if isinstance(server.get("env"), dict) else {}
            for var in entry["env_vars"]:
                if isinstance(var, str):
                    env.setdefault(var, "${" + var + "}")
            server["env"] = env
        servers[str(name)] = server
    anchors = {name: f"mcp_servers.{name}" for name in servers}
    return [ServerMap("mcp_servers", servers, anchors=anchors)]


DSH_MCP_CLIENT = "@deepseek-ai/dsh-mcp-client"
_DSH_SERVER_NAME_RE = re.compile(r"^[ \t]*(?:-[ \t]+)?serverName[ \t]*:[ \t]*(.*?)[ \t]*$", re.MULTILINE)


def _dsh_server_names(text: str) -> dict[str, list[str]]:
    """Each `serverName:` value of a DSH patch text, quotes dropped, with the stripped
    line it is written on: one pass, for the servers' own lines."""
    found: dict[str, list[str]] = {}
    for match in _DSH_SERVER_NAME_RE.finditer(text):
        value = match.group(1).split(" #", 1)[0].strip()
        if len(value) > 1 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        found.setdefault(value, []).append(match.group(0).strip())
    return found


_DSH_PROCESS_ENV = re.compile(r"process\.env\.([A-Za-z_][A-Za-z0-9_]*)")
_DSH_TEMPLATE_ENV = re.compile(r"\$\{process\.env\.([A-Za-z_][A-Za-z0-9_]*)\}")


def _dsh_reference(value: str) -> str:
    """A DSH `!!js` scalar is JavaScript DSH evaluates when the profile loads: an env
    read (`process.env.GITHUB_TOKEN`) becomes the `${GITHUB_TOKEN}` reference the rules
    know. Any other expression keeps its text, so a literal it writes is still read."""
    if isinstance(value, _DshJs):
        text = _DSH_TEMPLATE_ENV.sub(r"${\1}", str(value))
        return _DSH_PROCESS_ENV.sub(r"${\1}", text)
    return value


def _dsh_server(config: dict[str, Any]) -> dict[str, Any]:
    """A DSH `@deepseek-ai/dsh-mcp-client` row as a `.mcp.json` server: `streamable-http`
    connects to `url` with `headers`, `stdio` runs `command` with `args`, `env` and `cwd`."""
    if config.get("transport") == "streamable-http" or "url" in config:
        server: dict[str, Any] = {"url": config.get("url")}
        if isinstance(config.get("headers"), dict):
            server["headers"] = config["headers"]
    else:
        server = {key: config[key] for key in ("command", "args", "env", "cwd") if key in config}
    return _rewritten(server, _dsh_reference)


def _dsh_entries(items: object) -> Iterator[dict[str, Any]]:
    """Every entry a DSH patch layer writes, in the order the loader mounts them: a
    top-level patch entry, the entries its `insert` list adds (recursively: an insert
    patch can target a group, and an inserted entry can be a group whose entries are its
    `config` list)."""
    if not isinstance(items, list):
        return
    for item in items:
        if not isinstance(item, dict):
            continue
        yield item
        yield from _dsh_entries(item.get("insert"))
        if item.get("group") and isinstance(item.get("config"), list):
            yield from _dsh_entries(item["config"])


def _dsh_patch(data: object, _path: Path, text: str) -> list[ServerMap]:
    """A DeepSeek Harness `cordis.patch.yml`: a YAML list of loader patch entries
    (`PatchOptions`: `id`, `name`, `config`, `insert`, `disabled`), applied by
    `@deepseek-ai/cordis-plugin-include`'s `applyPatches`.

    An entry whose `name` is `@deepseek-ai/dsh-mcp-client` is one MCP server, keyed by
    its `serverName`. A row a bundle inserted is overridden by an entry naming only its
    `id`, whose `config` replaces the row's, and `disabled: true` takes a row out. A
    `!!js` scalar reaches here as its text (`_helpers._DshLoader`), the expression DSH
    evaluates when the profile loads."""
    if not isinstance(data, list):
        return []
    state: dict[str, dict[str, Any]] = {}
    anonymous = 0
    for item in _dsh_entries(data):
        row_id = item.get("id")
        if item.get("name") == DSH_MCP_CLIENT:
            key = row_id if isinstance(row_id, str) and row_id else None
            if key is None:
                anonymous += 1
                key = f"#{anonymous}"
            current = state.get(key)
            if current is None:
                state[key] = {"config": item.get("config"), "disabled": item.get("disabled") is True}
            else:
                if "config" in item:
                    current["config"] = item["config"]
                if "disabled" in item:
                    current["disabled"] = item.get("disabled") is True
        elif "insert" not in item and item.get("name") is None and isinstance(row_id, str) and row_id in state:
            current = state[row_id]
            if "config" in item:
                current["config"] = item["config"]
            if "disabled" in item:
                current["disabled"] = item.get("disabled") is True
    lines = _dsh_server_names(text)
    servers: dict[str, Any] = {}
    anchors: dict[str, str] = {}
    seen: dict[str, int] = {}
    for key, row in state.items():
        if row["disabled"]:
            continue
        config = row["config"]
        if not isinstance(config, dict):
            continue
        given = config.get("serverName")
        base = given if isinstance(given, str) and given else key
        seen[base] = seen.get(base, 0) + 1
        name = base if seen[base] == 1 else f"{base} #{seen[base]}"
        servers[name] = _dsh_server(config)
        written = lines.get(base, [])
        if written:
            anchors[name] = written[min(seen[base], len(written)) - 1]
    if not servers:
        return []
    return [ServerMap("mcpServers", servers, anchors=anchors)]



_READERS: dict[str, Callable[[object, Path, str], list[ServerMap]]] = {
    "mcp-json": _mcp_json,
    "zcode": _mcp_json,
    "claude-user-json": _claude_user,
    "gemini-settings": _gemini,
    "gemini-extension": _gemini_extension,
    "goose-yaml": _goose,
    "zed-settings": _zed,
    "opencode": _opencode,
    "amp-settings": _amp,
    "continue-yaml": _continue,
    "vscode-settings": _vscode_settings,
    "mcpb-manifest": _mcpb,
    "mcpb-archive": _mcpb,
    "registry-server-json": _registry,
    "codex-toml": _codex,
    "dsh-patch": _dsh_patch,
}


# ---- Reading a file --------------------------------------------------------------------


def dialect_of(path: Path | str) -> str:
    """The dialect the surface table gives `path`, `mcp-json` when no row names it."""
    posix = path.as_posix() if isinstance(path, Path) else str(path)
    return surfaces.mcp_dialect_of(posix) or "mcp-json"


def parse(text: str, path: Path, dialect: str) -> Any:
    """`text` parsed as the dialect's client parses it; the refusing parse helpers
    raise what a reader catches (`json.JSONDecodeError`, `yaml.YAMLError`,
    `tomllib.TOMLDecodeError`, each a `ValueError` or a `YAMLError`)."""
    if dialect == "dsh-patch":
        # A `!!js` scalar is JavaScript DSH evaluates when the profile loads; the
        # loader keeps its text (`_DshLoader`), so the file parses at all.
        return load_yaml(text, path, loader_cls=_DshLoader)
    if dialect in _YAML:
        return load_yaml(text, path)
    if dialect == "codex-toml":
        return loads_toml(text, path)
    if dialect in _STRICT_JSON:
        return loads_json(text, path)
    return loads_jsonc(text, path)


def server_maps(data: object, path: Path, dialect: str, text: str = "") -> list[ServerMap]:
    """The server maps of a parsed `data` in `dialect`."""
    reader = _READERS.get(dialect)
    return reader(data, path, text) if reader is not None else []


def read_server_maps(raw_text: str, path: Path, dialect: str) -> list[ServerMap]:
    """The server maps of the file at `path`, whose text is `raw_text`, in `dialect`.

    Raises:
        ValueError, yaml.YAMLError: The text does not parse (see `parse`).
    """
    return server_maps(parse(raw_text, path, dialect), path, dialect, raw_text)


# Cheap content checks for the common file names, before a parse.
_SNIFF: dict[str, tuple[str, ...]] = {
    "mcpb-manifest": ('"mcp_config"',),
    "registry-server-json": ('"packages"', '"remotes"', _REGISTRY_SCHEMA),
}


def parsed_as(dialect: str) -> str:
    """The parser `parse` reads `dialect` with, as a reason names it."""
    if dialect in _YAML:
        return "YAML"
    if dialect == "codex-toml":
        return "TOML"
    if dialect in _STRICT_JSON:
        return "JSON"
    return "JSON with comments (JSONC)"


def load(
    path: Path, dialect: str | None = None, *, encoding: str | None = "utf-8", errors: str = "replace",
    report: bool = False,
) -> McpFile | None:
    """The MCP config at `path`, read and parsed, or None when it is not one to read.

    None for a file that cannot be read or parsed (a hostile one is refused by the
    parse helpers on the way, and `run_scan` reports it), and for a `manifest.json`
    or `server.json` that is not an MCP one. Read up to `CONFIG_MAX_BYTES`, decoded
    as the caller always decoded it (`errors="replace"`, as a client decodes a
    stray byte).

    With `report`, the reader an MCP config goes through first (`mcp_config`)
    records a file over the cap or one that does not parse as its client parses
    it (`_helpers.refuse_unread`), so it is never a clean result; every other
    reader of the same file stays quiet, and the file is reported once. A
    `manifest.json` or `server.json` is recorded only once its text looks like
    an MCP one: over the cap, nothing says it is.
    """
    dialect = dialect or dialect_of(path)
    if dialect == "mcpb-archive":
        return _load_bundle(path)
    try:
        text = read_text_capped(path, CONFIG_MAX_BYTES, encoding=encoding, errors=errors)
    except OSError as exc:
        if report and dialect not in _SNIFFED:
            refuse_unread(path, exc, parsed_as(dialect))
        return None
    marks = _SNIFF.get(dialect)
    if marks is not None and not any(mark in text for mark in marks):
        return None
    try:
        data = parse(text, path, dialect)
    except (ValueError, yaml.YAMLError) as exc:
        if report:
            refuse_unread(path, exc, parsed_as(dialect))
        return None
    maps = server_maps(data, path, dialect, text)
    if dialect in _SNIFFED and not maps:
        return None
    return McpFile(path, dialect, text, data, tuple(maps))


# ---- MCP Bundles -----------------------------------------------------------------------

_EOCD = b"PK\x05\x06"
_ZIP64_LOCATOR = b"PK\x06\x07"
_ZIP64_EOCD = b"PK\x06\x06"
_CENTRAL_ENTRY = b"PK\x01\x02"
_LOCAL_ENTRY = b"PK\x03\x04"


def _central_directory(handle: Any, size: int) -> tuple[int, int] | None:
    """`(start, length)` of a zip's central directory, read from its end records;
    None for a file that is no zip."""
    tail_length = min(size, 22 + 65_535)
    handle.seek(size - tail_length)
    tail = handle.read(tail_length)
    at = tail.rfind(_EOCD)
    if at < 0 or len(tail) - at < 22:
        return None
    length, offset = struct.unpack("<II", tail[at + 12:at + 20])
    end = size - tail_length + at
    if length == 0xFFFFFFFF or offset == 0xFFFFFFFF:
        locator = at - 20
        if locator < 0 or tail[locator:locator + 4] != _ZIP64_LOCATOR:
            return None
        (record,) = struct.unpack("<Q", tail[locator + 8:locator + 16])
        handle.seek(record)
        head = handle.read(56)
        if len(head) < 56 or head[:4] != _ZIP64_EOCD:
            return None
        (length,) = struct.unpack("<Q", head[40:48])
        end = record
    start = end - length
    return (start, length) if start >= 0 else None


def _members_over(handle: Any, start: int, length: int, limit: int) -> bool:
    """Whether the central directory holds more than `limit` entries, counted
    entry by entry without building any: a crafted archive can say it has one
    member and list millions."""
    handle.seek(start)
    read = count = 0
    while read < length:
        head = handle.read(46)
        if len(head) < 46 or head[:4] != _CENTRAL_ENTRY:
            return False
        name, extra, comment = struct.unpack("<HHH", head[28:34])
        handle.seek(name + extra + comment, os.SEEK_CUR)
        read += 46 + name + extra + comment
        count += 1
        if count > limit:
            return True
    return False


def _lzma_dictionary(handle: Any, member: zipfile.ZipInfo) -> int:
    """The dictionary size an LZMA member's properties ask the decoder for, read
    from the member's local header; 0 when the header is cut short, which
    `zipfile` then rejects on its own.

    The member's data opens with the LZMA SDK version (2 bytes), the size of the
    properties (2 bytes, 5 for LZMA), then the properties: one byte of literal
    and position bits and the dictionary size, 4 bytes little-endian.
    """
    handle.seek(member.header_offset)
    head = handle.read(30)
    if len(head) < 30 or head[:4] != _LOCAL_ENTRY:
        return 0
    name, extra = struct.unpack("<HH", head[26:30])
    handle.seek(member.header_offset + 30 + name + extra)
    lead = handle.read(9)
    if len(lead) < 9:
        return 0
    (size,) = struct.unpack("<I", lead[5:9])
    return int(size)


def _bundle_manifest(path: Path) -> str | None:
    """The text of a bundle's root `manifest.json`, or None, the reason refused.

    The archive is opened once, without waiting (`_helpers._READ_FLAGS`), and its
    type and size are judged on the open descriptor, so a FIFO put in its place
    after a look is never waited on, as `read_bytes_capped` does for a config.
    The central directory is counted entry by entry before `zipfile` builds a
    member list from it, and only the manifest member is decompressed, at most
    `CONFIG_MAX_BYTES` and one byte of it.
    """
    try:
        fd = os.open(path, _READ_FLAGS)
    except OSError:
        return None
    try:
        handle = os.fdopen(fd, "rb")
    except OSError:
        os.close(fd)
        return None
    with handle:
        try:
            st = os.fstat(handle.fileno())
        except OSError:
            return None
        if not stat.S_ISREG(st.st_mode):
            return None
        if st.st_size > BUNDLE_MAX_BYTES:
            refuse(path, f"an MCP bundle larger than {BUNDLE_MAX_BYTES:,} bytes")
            return None
        try:
            found = _central_directory(handle, st.st_size)
            if found is None:
                return None
            if _members_over(handle, *found, BUNDLE_MAX_MEMBERS):
                refuse(path, f"an MCP bundle with more than {BUNDLE_MAX_MEMBERS:,} members")
                return None
            handle.seek(0)
            with zipfile.ZipFile(handle) as archive:
                try:
                    member = archive.getinfo("manifest.json")
                except KeyError:
                    refuse(path, "an MCP bundle without a manifest.json at its root")
                    return None
                if member.file_size > CONFIG_MAX_BYTES:
                    refuse(path, f"an MCP bundle whose manifest.json is larger than {CONFIG_MAX_BYTES:,} bytes")
                    return None
                if member.file_size > BUNDLE_MAX_RATIO * max(member.compress_size, 1):
                    refuse(path, f"an MCP bundle whose manifest.json is compressed more than {BUNDLE_MAX_RATIO} to 1")
                    return None
                if member.compress_type == zipfile.ZIP_LZMA and (
                    _lzma_dictionary(handle, member) > BUNDLE_MAX_LZMA_DICTIONARY
                ):
                    refuse(path, "an MCP bundle whose manifest.json asks for an LZMA dictionary over "
                                 f"{BUNDLE_MAX_LZMA_DICTIONARY:,} bytes")
                    return None
                with archive.open(member) as manifest:
                    raw = manifest.read(CONFIG_MAX_BYTES + 1)
        except zipfile.BadZipFile:
            return None
        except _MANIFEST_READ_ERRORS as exc:
            refuse(path, f"an MCP bundle whose manifest.json could not be read ({type(exc).__name__})")
            return None
    if len(raw) > CONFIG_MAX_BYTES:
        refuse(path, f"an MCP bundle whose manifest.json is larger than {CONFIG_MAX_BYTES:,} bytes")
        return None
    return raw.decode("utf-8", errors="replace")


def _load_bundle(path: Path) -> McpFile | None:
    """An `.mcpb` bundle, read from its root `manifest.json` (see `_bundle_manifest`).

    The archive's central directory is read; no other member is extracted. Its
    findings carry the archive's path and no line, since the manifest's lines are
    not lines of any file in the project.
    """
    text = _bundle_manifest(path)
    if text is None:
        return None
    try:
        data = loads_json(text, path)
    except ValueError:
        return None
    return McpFile(path, "mcpb-archive", "", data, tuple(_mcpb(data, path, text)))


__all__ = [
    "AMP_SERVER_KEY",
    "BARE_REFERENCE_DIALECTS",
    "BUNDLE_MAX_BYTES",
    "BUNDLE_MAX_MEMBERS",
    "BUNDLE_MAX_RATIO",
    "CLIENT",
    "GOOSE_SERVER_KEY",
    "McpFile",
    "PUBLISHER",
    "ServerMap",
    "bare_reference",
    "dialect_of",
    "gemini_server",
    "goose_server",
    "goose_server_maps",
    "load",
    "parse",
    "read_server_maps",
    "server_maps",
]
