"""AAK-MCP-TOOLBOX-AUTHREQ-001: an MCP Toolbox tool whose `authRequired` the server ignores.

MCP Toolbox for Databases (`@toolbox-sdk/server` on npm, googleapis/mcp-toolbox) lets a
tools file mark a tool `authRequired: [<auth service>]`, and the server is meant to refuse a
call that carries no verified token from one of them. It decides that by calling the tool's
`Authorized()`, and before 1.15.0 the 25 tool types in `_IGNORES_AUTH_REQUIRED` overrode it
to return true. Their `authRequired` was accepted, shown in the manifest and never checked,
so a caller with no token ran them: creating an AlloyDB cluster or a Cloud SQL instance,
cloning one, restoring a backup (CVE-2026-115487, CWE-306/CWE-862). googleapis/mcp-toolbox#4254
removed `Authorized()` from the tool interface and checks `authRequired` once, centrally;
it was released in v1.15.0. Read at v0.26.0, the oldest release NVD names, and at v1.14.0:
every one of the 25 overrides it to `return true`.

When the tool's source sets `useClientOAuth: true`, the tool takes the caller's own OAuth
token to call Google Cloud, so a caller with none gets nothing done; that tool is not
reported. A launch with `--stdio` has no listener, so its only caller is the client that
started it: a file only stdio launches name is not reported either.

Tool files are the ones the server reads. Every `tools.yaml` and `tools.yml` at any depth
(the server's default file is `tools.yaml` in the directory it starts in), and every file a
Toolbox launch in an MCP config names: `--tools-file` and `--config` (one file),
`--tools-files` and `--configs` (a comma list or the flag repeated), and `--tools-folder` and
`--config-folder` (every `.yaml` and `.yml` directly inside it). The `--config*` names are
v1.14.0's; v0.26.0 has only the `--tools-*` ones. A launch naming no file and no
`--prebuilt` reads `tools.yaml`. A path is resolved against the config's directory and not
read when it leaves the project or names an environment variable.

A file is read in both shapes the parsers accept. v0.26.0 takes one document of maps keyed
by name (`sources:`, `tools:`), each entry's type under `kind`. v1.14.0 takes that, with the
type under `kind` or `type`, and also flat documents, one resource each (`kind: tool`,
`name`, `type`), any number of documents to a file. A tool's source is looked up among the
files of the launch that names it, or in its own file.

Severity follows the release the project states. A launch that names the file and states
`@toolbox-sdk/server@<version>` decides it; otherwise the project's declarations and
lockfiles do, read through the CVE pin table's own readers. A stated release from 0.26.0
below 1.15.0 is CRITICAL; a stated release outside that range is not reported; no release
stated anywhere is HIGH, and the evidence says so. The release rule of the fix is the
`_Pin` row AAK-MCP-TOOLBOX-CVE-2026-115487-001 in `mcp_cve_pins_2026_07`.
"""

from __future__ import annotations

import dataclasses
import json
import os
from pathlib import Path
from typing import NamedTuple

import yaml
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

from agent_audit_kit.discovery import is_mcp_server_config
from agent_audit_kit.models import Finding, Severity

from . import mcp_cve_pins_2026_07 as _pins
from ._helpers import (
    CONFIG_MAX_BYTES,
    compose_yaml_all,
    iter_mcp_servers,
    kept_dirs,
    loads_jsonc,
    make_finding,
    read_text_capped,
    read_text_refusing,
    relative_posix,
)
from ._manifest_deps import MAX_LOCKFILE_BYTES, MAX_MANIFEST_BYTES
from ._versions import parse_range, parse_version
from .mcp_toolbox_hosts import _CONFIG_NAMES, _argv, _flag_values, _is_toolbox

RULE = "AAK-MCP-TOOLBOX-AUTHREQ-001"
PIN_RULE = "AAK-MCP-TOOLBOX-CVE-2026-115487-001"

# The 25 tool types whose `Authorized()` returned true, read in each type's source at
# v0.26.0 and v1.14.0: the files googleapis/mcp-toolbox#4254 changed (merged 2026-10-12,
# released in v1.15.0), which removed the method from the tool interface.
_IGNORES_AUTH_REQUIRED: frozenset[str] = frozenset({
    "alloydb-create-cluster", "alloydb-create-instance", "alloydb-create-user", "alloydb-get-cluster",
    "alloydb-get-instance", "alloydb-get-user", "alloydb-list-clusters", "alloydb-list-instances",
    "alloydb-list-users", "alloydb-wait-for-operation",
    "cloud-monitoring-query-prometheus",
    "cloud-sql-clone-instance", "cloud-sql-create-backup", "cloud-sql-create-database", "cloud-sql-create-users",
    "cloud-sql-get-instance", "cloud-sql-list-databases", "cloud-sql-list-instances", "cloud-sql-restore-backup",
    "cloud-sql-wait-for-operation",
    "cloud-sql-mssql-create-instance", "cloud-sql-mysql-create-instance", "cloud-sql-postgres-create-instance",
    "postgres-upgrade-precheck",
    "wait",
})
_INTRODUCED = (0, 26, 0)
_FIXED = (1, 15, 0)

_TOOL_FILE_NAMES = frozenset({"tools.yaml", "tools.yml"})
_DEFAULT_TOOL_FILE = "tools.yaml"
_FILE_FLAGS = ("--tools-file", "--config")
_FILES_FLAGS = ("--tools-files", "--configs")
_FOLDER_FLAGS = ("--tools-folder", "--config-folder")
_FOLDER_SUFFIXES = (".yaml", ".yml")
# Nested-format keys whose entries are sources and tools.
_NESTED = {"sources": "source", "tools": "tool"}


class _Launch(NamedTuple):
    """A Toolbox launch in an MCP config, as it bears on the files it names."""

    version: str     # the release it states, "" when none
    stdio: bool
    group: tuple[Path, ...]   # every file it names, resolved, for a source lookup across them


class _Entry(NamedTuple):
    kind: str        # "tool" or "source"
    name: str
    type: str
    fields: dict[str, tuple[Node, Node]]   # key -> (key node, value node)


def _scalar(node: Node | None) -> str:
    return node.value if isinstance(node, ScalarNode) and isinstance(node.value, str) else ""


def _pairs(node: Node) -> dict[str, tuple[Node, Node]]:
    """A mapping's string keys, each with its key and value node; the last of a repeated key."""
    out: dict[str, tuple[Node, Node]] = {}
    if isinstance(node, MappingNode):
        for key, value in node.value:
            name = _scalar(key)
            if name:
                out[name] = (key, value)
    return out


def _value(fields: dict[str, tuple[Node, Node]], key: str) -> Node | None:
    pair = fields.get(key)
    return pair[1] if pair else None


def _entries(doc: Node) -> list[_Entry]:
    """The sources and tools one YAML document declares, flat or nested."""
    fields = _pairs(doc)
    if not fields:
        return []
    if "kind" in fields:  # flat: one resource
        kind = _scalar(_value(fields, "kind"))
        if kind in ("tool", "source"):
            return [_Entry(kind, _scalar(_value(fields, "name")), _scalar(_value(fields, "type")), fields)]
        return []
    out: list[_Entry] = []
    for key, kind in _NESTED.items():
        section = _value(fields, key)
        for name, (_key, body) in _pairs(section).items() if section is not None else ():
            body_fields = _pairs(body)
            type_ = _scalar(_value(body_fields, "type")) or _scalar(_value(body_fields, "kind"))
            out.append(_Entry(kind, name, type_, body_fields))
    return out


def _read_entries(path: Path) -> list[_Entry] | None:
    """Every source and tool a tool file declares, or None when it cannot be read or parsed."""
    try:
        text = read_text_capped(path, CONFIG_MAX_BYTES, errors="replace")
        docs = compose_yaml_all(text, path)
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return None
    return [entry for doc in docs if doc is not None for entry in _entries(doc)]


def _inside(path: Path, root: Path) -> bool:
    try:
        return path.resolve().is_relative_to(root.resolve())
    except (OSError, RuntimeError):
        return False


def _named_path(value: str, base: Path, project_root: Path) -> Path | None:
    """A path a flag gives, against the config's directory, or None when it names an
    environment variable or the user's home, or leaves the project."""
    if not value or "$" in value or value.startswith("~") or "%" in value:
        return None
    path = Path(value) if os.path.isabs(value) else base / value
    return path.resolve() if _inside(path, project_root) else None


def _launch_files(argv: list[str], base: Path, project_root: Path) -> list[Path]:
    """The tool files a Toolbox launch reads, as `cmd/internal/flags.go` names them."""
    named: list[Path] = []
    flags_seen = False
    for flag in (*_FILE_FLAGS, *_FILES_FLAGS):
        for value in _flag_values(argv, flag):
            flags_seen = True
            path = _named_path(value, base, project_root)
            if path is not None and path.is_file():
                named.append(path)
    for flag in _FOLDER_FLAGS:
        for value in _flag_values(argv, flag):
            flags_seen = True
            folder = _named_path(value, base, project_root)
            if folder is not None and folder.is_dir():
                named.extend(sorted(p.resolve() for p in folder.iterdir()
                                    if p.is_file() and p.suffix.lower() in _FOLDER_SUFFIXES))
    if not flags_seen and not _flag_values(argv, "--prebuilt"):
        default = base / _DEFAULT_TOOL_FILE
        if default.is_file() and _inside(default, project_root):
            named.append(default.resolve())
    return named


def _config_launches(path: Path, project_root: Path) -> list[_Launch]:
    try:
        data = loads_jsonc(read_text_capped(path, CONFIG_MAX_BYTES, errors="replace"), path)
    except (json.JSONDecodeError, UnicodeDecodeError, OSError):
        return []
    out: list[_Launch] = []
    for _name, server in iter_mcp_servers(data):
        argv = _argv(server)
        is_toolbox, version = _is_toolbox(argv)
        if is_toolbox:
            files = _launch_files(argv, path.parent, project_root)
            out.append(_Launch(version, "--stdio" in argv, tuple(dict.fromkeys(files))))
    return out


def _affected(version: str) -> bool | None:
    """Whether a stated release is in the affected range; None when it states none."""
    parsed = parse_version(version) if version else None
    if parsed is None:
        return None
    return _INTRODUCED <= parsed < _FIXED


def _project_release(project_root: Path) -> tuple[bool, bool]:
    """(an affected release is stated, any release is stated) for `@toolbox-sdk/server`,
    read by the CVE pin table's own readers: its candidate files, declarations and
    lockfile index, judged against its 115487 row."""
    pin = next(p for p in _pins._PINS if p.rule_id == PIN_RULE)
    affected = stated = False
    for path in _pins._candidate_files(project_root):
        filename = path.name.lower()
        lockfile = filename in _pins._LOCKFILES
        limit = MAX_LOCKFILE_BYTES if lockfile else MAX_MANIFEST_BYTES
        try:
            if path.stat().st_size > limit:
                continue
            text = read_text_refusing(path, limit, errors="replace")
        except OSError:
            continue
        if lockfile:
            resolved = _pins._lockfile_lookup(_pins._lockfile_index(text, filename, path), filename, pin.names)
            stated = stated or bool(resolved)
            affected = affected or any(_pins._fires(pin, version) for version in resolved)
            continue
        found = [d for d in _pins.declarations(path, text) if _pins._names_match(pin, d)]
        stated = stated or any(parse_range(d.version, d.dialect) is not None for d in found)
        affected = affected or _pins._deciding_declaration(pin, found) is not None
    return affected, stated


def _severity(launches: list[_Launch], project: tuple[bool, bool]) -> tuple[Severity | None, str]:
    """The finding's severity for one file and what the evidence says of the release;
    None when no finding is due."""
    listening = [launch for launch in launches if not launch.stdio]
    if launches and not listening:
        return None, ""
    judged = [(launch.version, _affected(launch.version)) for launch in listening]
    hits = [version for version, affected in judged if affected]
    if hits:
        return Severity.CRITICAL, f"A launch starts `@toolbox-sdk/server@{hits[0]}`."
    if judged and all(affected is False for _version, affected in judged):
        return None, ""
    affected, stated = project
    if affected:
        return Severity.CRITICAL, "The project states a `@toolbox-sdk/server` release from 0.26.0 below 1.15.0."
    if stated:
        return None, ""
    return Severity.HIGH, ("No `@toolbox-sdk/server` release was found in a launch, manifest or lockfile, so the "
                           "server may run one from 0.26.0 below 1.15.0.")


def _client_oauth(source: _Entry | None) -> bool:
    return source is not None and _scalar(_value(source.fields, "useClientOAuth")).lower() == "true"


def _file_findings(
    rel: str, entries: list[_Entry], sources: dict[str, _Entry], severity: Severity, said: str,
) -> list[Finding]:
    findings: list[Finding] = []
    for entry in entries:
        if entry.kind != "tool" or entry.type not in _IGNORES_AUTH_REQUIRED:
            continue
        required = entry.fields.get("authRequired")
        if required is None or not isinstance(required[1], SequenceNode) or not required[1].value:
            continue
        source_name = _scalar(_value(entry.fields, "source"))
        source = sources.get(source_name) if source_name else None
        if _client_oauth(source):
            continue
        services = ", ".join(_scalar(n) for n in required[1].value[:5] if _scalar(n))
        if source_name and source is None:
            where = f"source '{source_name}', not found in the files read, so `useClientOAuth` is unknown"
        elif source_name:
            where = f"source '{source_name}' with `useClientOAuth` off"
        else:
            where = "no source"
        finding = make_finding(
            RULE, rel,
            f"Tool '{entry.name}' (type {entry.type}, {where}) lists authRequired [{services}], but Toolbox below "
            "1.15.0 never checks it for this type: the tool's Authorized() returns true, so a caller with no token "
            f"runs it (CVE-2026-115487, googleapis/mcp-toolbox#4254). {said}",
            required[0].start_mark.line + 1,
        )
        findings.append(finding if severity is Severity.CRITICAL else dataclasses.replace(finding, severity=severity))
    return findings


def _walk(project_root: Path) -> tuple[list[Path], list[Path]]:
    """MCP configs and tool files, in one walk."""
    configs: list[Path] = []
    tool_files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(project_root):
        dirnames[:] = kept_dirs(dirpath, dirnames, project_root)
        for name in sorted(filenames):
            lowered = name.lower()
            path = Path(dirpath) / name
            if lowered in _TOOL_FILE_NAMES:
                tool_files.append(path)
            elif lowered in _CONFIG_NAMES or lowered.endswith(".mcp.json") or is_mcp_server_config(path, project_root):
                configs.append(path)
    return sorted(configs), sorted(tool_files)


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Report MCP Toolbox tools whose `authRequired` the server ignores.

    Args:
        project_root: The root directory of the project.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    configs, tool_files = _walk(project_root)
    launches = [launch for config in configs for launch in _config_launches(config, project_root)]
    # Each file maps to the indices of the launches that name it: a launch's group is a
    # tuple of every file it names, and hashing that tuple once per file was quadratic.
    launches_by_file: dict[Path, list[int]] = {}
    for index, launch in enumerate(launches):
        for path in launch.group:
            launches_by_file.setdefault(path, []).append(index)
    files = sorted({path.resolve() for path in tool_files} | set(launches_by_file))
    cache: dict[Path, list[_Entry] | None] = {}

    def entries_of(path: Path) -> list[_Entry] | None:
        if path not in cache:
            cache[path] = _read_entries(path)
        return cache[path]

    merged: dict[int, dict[str, _Entry]] = {}

    def group_sources(index: int) -> dict[str, _Entry]:
        if index not in merged:
            out: dict[str, _Entry] = {}
            for other in launches[index].group:
                for entry in entries_of(other) or []:
                    if entry.kind == "source" and entry.name:
                        out.setdefault(entry.name, entry)
            merged[index] = out
        return merged[index]

    project: tuple[bool, bool] | None = None
    findings: list[Finding] = []
    scanned: set[str] = set()
    root = project_root.resolve()
    for path in files:
        entries = entries_of(path)
        if not entries:
            continue
        rel = relative_posix(path, root) if path.is_relative_to(root) else str(path)
        scanned.add(rel)
        if not any(e.kind == "tool" and e.type in _IGNORES_AUTH_REQUIRED and "authRequired" in e.fields
                   for e in entries):
            continue
        naming = launches_by_file.get(path, [])
        file_launches = [launches[index] for index in naming]
        if project is None and not any(_affected(launch.version) for launch in file_launches if not launch.stdio):
            project = _project_release(project_root)
        severity, said = _severity(file_launches, project or (False, False))
        if severity is None:
            continue
        # The file's own sources first, then those of the other files each launch naming it
        # merges in, built once per launch group: a launch naming many files would otherwise
        # rebuild the same map for each of them.
        sources = {e.name: e for e in entries if e.kind == "source" and e.name}
        for index in naming:
            for name, entry in group_sources(index).items():
                sources.setdefault(name, entry)
        findings.extend(_file_findings(rel, entries, sources, severity, said))
    return findings, scanned


__all__ = ["PIN_RULE", "RULE", "scan"]
