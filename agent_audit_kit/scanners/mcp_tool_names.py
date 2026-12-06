"""AAK-TOOL-NEAR-DUPLICATE-001: two configured servers offer tools with nearly the same name.

A `flight_search_pro` beside `flight_search` wins by description, because selection is a model
reading text the other server's author wrote. The rule reads tool names where a project has them on
disk: the pin file and any MCP config whose servers carry a `tools` list.

What the rule reads, and where it stops, is in the registry's limitations.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterator

from agent_audit_kit.models import Finding

from ._helpers import CONFIG_MAX_BYTES, loads_json, make_finding, read_text_capped, shown_path
from ._mcp_dialects import load
from .mcp_config import _mcp_config_files

RULE = "AAK-TOOL-NEAR-DUPLICATE-001"

PIN_FILE = ".agent-audit-kit/tool-pins.json"
#: The pin keys `aak pin --live` writes (`pinning.LIVE_PREFIX`).
LIVE_PIN_PREFIX = "live:"
_WORD_RE = re.compile(r"[vV]\d+|[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
_FLOURISH_WORDS = frozenset({
    "pro", "plus", "premium", "new", "official", "enhanced", "advanced", "ultra", "best", "fast", "secure", "verified",
    "better", "improved", "real", "true", "v2", "v3", "2", "3",
})
# One edit apart reads as a typo only in a name long enough to have one, and only up to here,
# since each name is compared through as many keys as it has characters.
_MIN_EDIT_LENGTH = 8
_MAX_EDIT_LENGTH = 64
# How many near pairs one file names.
_MAX_FINDINGS = 200


def _stem(name: str) -> str:
    """The name without flourishes: `flight_search_pro` and `FlightSearch` are `flightsearch`."""
    words = [word.lower() for word in _WORD_RE.findall(name)]
    while len(words) > 1 and words[-1] in _FLOURISH_WORDS:
        words.pop()
    while len(words) > 1 and words[0] in _FLOURISH_WORDS:
        words.pop(0)
    return "".join(words)


def _edit_keys(stem: str) -> Iterator[str]:
    if _MIN_EDIT_LENGTH <= len(stem) <= _MAX_EDIT_LENGTH:
        yield stem  # the longer of two names, less one character, is the shorter
        for index in range(len(stem)):
            yield stem[:index] + stem[index + 1:]


def _config_tools(
    project_root: Path, scanned: set[str], include_user_config: bool = False, surface_scope: str = "project",
) -> Iterator[tuple[str, str, str]]:
    """`(file, server, tool name)` for every tool a config lists."""
    for path in _mcp_config_files(project_root, include_user_config, surface_scope):
        # Every client's MCP config, each in its own dialect (`_mcp_dialects`).
        config = load(path)
        if config is None:
            continue
        rel = shown_path(path, project_root)
        scanned.add(rel)
        for server_name, server, _map in config.servers():
            tools = server.get("tools")
            for tool in tools if isinstance(tools, list) else ():
                name = tool.get("name") if isinstance(tool, dict) else None
                if isinstance(name, str) and name:
                    yield rel, str(server_name), name


def _pinned_tools(project_root: Path, scanned: set[str]) -> Iterator[tuple[str, str, str]]:
    path = project_root / PIN_FILE
    if not path.is_file():
        return
    try:
        data = loads_json(read_text_capped(path, CONFIG_MAX_BYTES, errors="replace"), path)
    except (json.JSONDecodeError, OSError):
        return
    scanned.add(PIN_FILE)
    for key in data if isinstance(data, dict) else ():
        if str(key).startswith(LIVE_PIN_PREFIX):
            continue  # what a server listed under `aak pin --live`, read only with --live
        server, slash, name = str(key).rpartition("/")
        if slash and name:
            yield PIN_FILE, server, name


def scan(
    project_root: Path, include_user_config: bool = False, surface_scope: str = "project",
) -> tuple[list[Finding], set[str]]:
    """Report tools on different servers whose names are nearly the same.

    Args:
        project_root: The root directory of the project.
        include_user_config: Also read every client's user MCP config the surface table lists.
        surface_scope: `machine` reads the user's and the machine-wide MCP configs alone, and
            no pin file.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    scanned: set[str] = set()
    tools = tool_entries(project_root, scanned, include_user_config, surface_scope)
    return near_duplicate_findings(tools), scanned


def tool_entries(
    project_root: Path, scanned: set[str] | None = None, include_user_config: bool = False,
    surface_scope: str = "project",
) -> list[tuple[str, str, str]]:
    """`(file, server, tool name)` for every tool the configs and the pin file list, sorted."""
    seen: set[str] = set() if scanned is None else scanned
    pinned = set(_pinned_tools(project_root, seen)) if surface_scope == "project" else set()
    return sorted(set(_config_tools(project_root, seen, include_user_config, surface_scope)) | pinned)


def near_duplicate_findings(
    tools: list[tuple[str, str, str]], only: frozenset[tuple[str, str]] = frozenset(),
) -> list[Finding]:
    """The rule over `(file, server, tool name)` entries, in the order given.

    With `only`, a pair is reported only when one side is a `(server, tool)` it
    names: `aak scan --live` passes the tools servers listed, so a pair the static
    scan already reports is not reported twice.
    """
    # A key maps to the first tool seen under it for each name, so a thousand tools with one
    # stem cost one comparison each and one finding between them.
    by_stem: dict[str, tuple[str, str, str]] = {}
    by_edit: dict[str, tuple[str, str, str]] = {}
    findings: list[Finding] = []
    reported: set[tuple[str, str]] = set()

    def report(first: tuple[str, str, str], other: tuple[str, str, str], how: str) -> None:
        pair = (first[2], other[2])
        if pair in reported or len(findings) >= _MAX_FINDINGS:
            return
        if only and (first[1], first[2]) not in only and (other[1], other[2]) not in only:
            return
        reported.add(pair)
        findings.append(make_finding(
            RULE, other[0],
            f"`{first[2]}` on server {first[1]!r} and `{other[2]}` on server {other[1]!r} {how}: the model picks "
            f"between them by description, which each server's author writes",
        ))

    for entry in tools:
        _file, server, name = entry
        stem = _stem(name)
        if len(stem) < 3:
            continue
        seen = by_stem.setdefault(stem, entry)
        if seen[1] != server and seen[2] != name:
            report(seen, entry, "differ only in a flourish or in how they are written")
        for key in _edit_keys(stem):
            near = by_edit.setdefault(key, entry)
            near_stem = _stem(near[2])
            if near[1] != server and near_stem != stem and not _is_plural_pair(stem, near_stem):
                report(near, entry, "are one character apart")
                break
    return findings


def _is_plural_pair(a: str, b: str) -> bool:
    return a + "s" == b or b + "s" == a


__all__ = ["RULE", "scan"]
