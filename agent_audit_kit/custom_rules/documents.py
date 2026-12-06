"""The documents a custom rule judges: one per MCP server, hook handler, skill or instruction file.

Each target reads the files AAK's own readers read, from the surface table, so a
rule written against `command` sees a server in Zed's, OpenCode's or a Registry
`server.json` dialect as it sees one in `.mcp.json`:

- `mcp-server`: every MCP config `surfaces.mcp_config_files(reach="any")` lists,
  through `_mcp_dialects.load`, each server in the `.mcp.json` shape; under
  `--include-user-config` (or `aak scan --machine`) the user's configs too;
- `hook`: each hook handler of the hook files the table's rows name and
  `hook_injection` reads, Claude Code's settings and plugin `hooks/hooks.json`
  read with each handler's matcher group, the other clients' files through
  `_hook_dialects.load`;
- `skill`: each `SKILL.md` the table's skill rows name, its frontmatter, body and
  the files beside it;
- `instruction`: each instruction, rule, command or subagent file in Markdown the
  table's rows name.

The non-MCP targets share one walk of the tree (`surfaces.project_files`), taken
only when a rule needs one of them, and read only a project: a user's own hook,
skill and instruction files are not read.
"""

from __future__ import annotations

import errno
import json
import os
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agent_audit_kit import filekinds, surfaces
from agent_audit_kit.scanners import _hook_dialects, _mcp_dialects
from agent_audit_kit.scanners._helpers import (
    CONFIG_MAX_BYTES,
    SOURCE_MAX_BYTES,
    FileNotRead,
    hook_command,
    kept_dirs,
    loads_jsonc,
    read_text_capped,
    refuse,
    shown_path,
)

__all__ = ["BUNDLE_MAX_DEPTH", "BUNDLE_MAX_FILES", "TEXT_MAX_BYTES", "Document", "documents"]

#: An instruction or skill file over this many bytes is not read, and is reported as not read.
TEXT_MAX_BYTES = SOURCE_MAX_BYTES
#: A skill's `bundle_files` lists at most this many files, at most this many folders down.
BUNDLE_MAX_FILES = 200
BUNDLE_MAX_DEPTH = 3

_CLAUDE_HOOK_DIALECTS = frozenset({"claude-settings", "claude-plugin-hooks"})
_INSTRUCTION_KINDS = ("instructions", "subagents", "commands")


@dataclass
class Document:
    """One thing a rule judges.

    Attributes:
        target: Its target.
        fields: The document a selector reads.
        path: The file it is in.
        display: How findings name that file.
        text: The file's text, where a finding's line is looked up; empty when none is.
        anchors: Texts whose first line places a finding on the whole document,
            tried in order.
        first_line: The line the target's text field starts on (a skill's body
            starts below its frontmatter).
        line: Where a finding on the whole document goes when it has no anchors:
            a skill's `name:` line, else line 1 of a skill or instruction file.
    """

    target: str
    fields: dict[str, Any]
    path: Path
    display: str
    text: str = ""
    anchors: tuple[str, ...] = ()
    first_line: int = 1
    line: int | None = None


def _transport(server: dict[str, Any]) -> str:
    kind = server.get("type")
    if isinstance(kind, str) and kind:
        return kind
    if isinstance(server.get("command"), str):
        return "stdio"
    return "http" if isinstance(server.get("url"), str) else ""


def _mcp_documents(root: Path, include_user_config: bool, surface_scope: str) -> list[Document]:
    project, user, system = surfaces.scope_reach(include_user_config, surface_scope)
    host_clients: dict[Path, str] = {}
    if user or system:
        host_clients = {loc.path: loc.surface.client for loc in surfaces.host_mcp_files(user=user, system=system)}
    out: list[Document] = []
    paths = surfaces.scoped_mcp_config_files(
        root, reach="any", include_user_config=include_user_config, surface_scope=surface_scope,
    )
    for path in paths:
        loaded = _mcp_dialects.load(path)
        if loaded is None:
            continue
        shown = shown_path(path, root)
        client = host_clients.get(path) or filekinds.classify(shown).client or ""
        for name, server, _smap in loaded.servers():
            fields: dict[str, Any] = {
                "name": name, "client": client, "file": shown, "transport": _transport(server), "raw": server,
            }
            for key in ("command", "args", "env", "url", "headers", "cwd"):
                if key in server:
                    fields[key] = server[key]
            anchors = (loaded.anchor(name),) if loaded.text else ()
            out.append(Document("mcp-server", fields, path, shown, loaded.text, anchors))
    return out


def _claude_handlers(data: object) -> list[tuple[str, str, dict[str, Any]]]:
    """`(event, matcher, handler)` for Claude Code's settings and plugin hook files,
    each handler with the matcher of its group (`_helpers.iter_hook_handlers` reads
    the same shapes without the matcher)."""
    hooks = data.get("hooks") if isinstance(data, dict) else None
    out: list[tuple[str, str, dict[str, Any]]] = []
    if not isinstance(hooks, dict):
        return out
    for event, entries in hooks.items():
        if isinstance(entries, dict):
            entries = [entries]
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            matcher = entry.get("matcher")
            group = str(matcher) if isinstance(matcher, (str, int, float)) else ""
            nested = entry.get("hooks")
            if isinstance(nested, list):
                out.extend((str(event), group, h) for h in nested if isinstance(h, dict))
                if "command" in entry:
                    out.append((str(event), group, entry))
            else:
                out.append((str(event), group, entry))
    return out


def _hook_document(
    located: surfaces.Located, text: str, event: str, matcher: str, handler: dict[str, Any], command: str,
) -> Document:
    fields: dict[str, Any] = {
        "client": located.surface.client, "file": located.display, "event": event, "raw": handler,
        "type": handler.get("type") if isinstance(handler.get("type"), str) else ("command" if command else ""),
    }
    own = handler.get("matcher")
    if isinstance(own, (str, int, float)) and str(own):
        fields["matcher"] = str(own)
    elif matcher:
        fields["matcher"] = matcher
    if command:
        fields["command"] = command
    if "timeout" in handler:
        fields["timeout"] = handler["timeout"]
    anchors: list[str] = []
    if command:
        anchors += [json.dumps(command, ensure_ascii=False)[1:-1], command]
    anchors += [json.dumps(event), event]
    return Document("hook", fields, located.path, located.display, text, tuple(a for a in anchors if a))


def _hook_documents(found: list[surfaces.Located]) -> list[Document]:
    out: list[Document] = []
    for located in found:
        dialect = located.surface.dialect
        if dialect in _CLAUDE_HOOK_DIALECTS:
            try:
                text = read_text_capped(located.path, CONFIG_MAX_BYTES, errors="replace")
                data = loads_jsonc(text, located.path)
            except (OSError, ValueError):
                continue
            for event, matcher, handler in _claude_handlers(data):
                out.append(_hook_document(located, text, event, matcher, handler, hook_command(handler)))
            continue
        loaded = _hook_dialects.load(located.path, dialect, located.display)
        if loaded is None:
            continue
        if loaded.lines:
            # A Cline hook script: the whole script is the hook, its commands its lines.
            script = "\n".join(line for _n, line in loaded.lines)
            event = loaded.handlers[0][0] if loaded.handlers else located.path.name
            doc = _hook_document(located, "", event, "", {"type": "command", "script": located.display}, script)
            out.append(doc)
            continue
        fields = _hook_dialects.command_fields(dialect)
        for event, handler in loaded.handlers:
            commands = _hook_dialects.hook_commands(handler, fields)
            command = hook_command(handler) or (commands[0][1] if commands else "")
            out.append(_hook_document(located, loaded.text, event, "", handler, command))
    return out


def _read_text(path: Path) -> str | None:
    """A text file up to `TEXT_MAX_BYTES`; a larger one is refused (reported as not read)."""
    try:
        return read_text_capped(path, TEXT_MAX_BYTES, errors="replace")
    except FileNotRead as exc:
        if exc.errno == errno.EFBIG:
            refuse(path, f"larger than {TEXT_MAX_BYTES:,} bytes, so no custom rule read it")
        return None
    except OSError:
        return None


def _bundle_files(skill_dir: Path, root: Path) -> list[str]:
    """The files beside a SKILL.md and below its folder, POSIX paths relative to it."""
    out: list[str] = []
    base = os.fspath(skill_dir)
    for dirpath, dirnames, filenames in os.walk(base):
        rel_dir = os.path.relpath(dirpath, base)
        depth = 0 if rel_dir == os.curdir else rel_dir.count(os.sep) + 1
        dirnames[:] = kept_dirs(dirpath, dirnames, root) if depth < BUNDLE_MAX_DEPTH else []
        prefix = "" if depth == 0 else rel_dir.replace(os.sep, "/") + "/"
        for name in sorted(filenames):
            if not (depth == 0 and name == "SKILL.md"):
                out.append(prefix + name)
            if len(out) >= BUNDLE_MAX_FILES:
                return out
    return out


def _skill_document(located: surfaces.Located, root: Path) -> Document | None:
    from agent_audit_kit.scanners.skill_composition import _FRONTMATTER_CLOSE_RE, _as_list, _parse_frontmatter

    text = _read_text(located.path)
    if text is None:
        return None
    frontmatter = _parse_frontmatter(text, located.path)
    body, first_line, name_line = text, 1, 1
    if text.startswith("---"):
        close = _FRONTMATTER_CLOSE_RE.search(text, 3)
        if close is not None:
            body_start = text.find("\n", close.end())
            body_start = len(text) if body_start < 0 else body_start + 1
            body = text[body_start:]
            first_line = text.count("\n", 0, body_start) + 1
            for number, line in enumerate(text[: close.start()].split("\n"), start=1):
                if line.startswith("name:"):
                    name_line = number
                    break
    name = frontmatter.get("name")
    fields: dict[str, Any] = {
        "file": located.display,
        "name": name if isinstance(name, str) and name else located.path.parent.name,
        "frontmatter": frontmatter,
        "allowed_tools": _as_list(frontmatter.get("allowed-tools")),
        "body": body,
        "bundle_files": _bundle_files(located.path.parent, root),
    }
    return Document("skill", fields, located.path, located.display, text, (), first_line, name_line)


def _instruction_document(located: surfaces.Located) -> Document | None:
    text = _read_text(located.path)
    if text is None:
        return None
    fields = {"file": located.display, "client": located.surface.client, "kind": located.surface.kind, "text": text}
    return Document("instruction", fields, located.path, located.display, text)


def _first_per_file(found: Iterable[surfaces.Located]) -> list[surfaces.Located]:
    seen: dict[str, surfaces.Located] = {}
    for located in found:
        seen.setdefault(located.display, located)
    return list(seen.values())


def documents(
    root: Path,
    targets: Iterable[str],
    *,
    include_user_config: bool = False,
    surface_scope: str = "project",
) -> dict[str, list[Document]]:
    """The documents of each target asked for, in file order."""
    wanted = set(targets)
    out: dict[str, list[Document]] = {target: [] for target in wanted}
    if "mcp-server" in wanted:
        out["mcp-server"] = _mcp_documents(root, include_user_config, surface_scope)
    others = wanted - {"mcp-server"}
    if not others or surface_scope != "project":
        return out
    kinds: list[str] = []
    if "hook" in others:
        kinds.append("hooks")
    if "skill" in others:
        kinds.append("skills")
    if "instruction" in others:
        kinds.extend(_INSTRUCTION_KINDS)
    found = surfaces.project_files(root, kinds=kinds)
    if "hook" in others:
        hooks = [loc for loc in found if loc.surface.kind == "hooks" and loc.surface.readers]
        out["hook"] = _hook_documents(_first_per_file(hooks))
    if "skill" in others:
        skills = _first_per_file(loc for loc in found if loc.surface.kind == "skills")
        out["skill"] = [d for d in (_skill_document(loc, root) for loc in skills) if d is not None]
    if "instruction" in others:
        notes = _first_per_file(
            loc for loc in found if loc.surface.kind in _INSTRUCTION_KINDS and loc.surface.dialect == "markdown"
        )
        out["instruction"] = [d for d in (_instruction_document(loc) for loc in notes) if d is not None]
    return out
