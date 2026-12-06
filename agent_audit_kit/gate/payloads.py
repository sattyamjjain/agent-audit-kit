"""Each host's hook JSON as one `GateRequest`: which files an edit touches, and how.

A host hands its pre-tool hook the tool's name and arguments. Most of them say
only part of how the arguments are spelt, so every key is read defensively: a
path from `file_path`, `path`, `filePath` or `target_file`; whole new content
from `content`, `contents` or `file_text`; a replacement from `old_string` /
`new_string` or `old_str` / `new_str` (all occurrences with `replace_all`,
Gemini's `allow_multiple`, or Copilot's spelling); a list of replacements from
`edits`. A path the payload names without saying what is written there is kept
with `unknown=True`: on a gated path the gate cannot judge it and fails closed.

- Claude Code (and any host sending its shape, Copilot's PascalCase events
  included): `tool_name` with `tool_input`. `Write` carries `content`; `Edit`
  `old_string`, `new_string` and `replace_all`; `MultiEdit` an `edits` list; `Bash`
  a `command`.
- Codex: `apply_patch` with the patch text in `tool_input.command`
  (`codex_patch`); `Bash` with a `command`, a string or an argv list.
- Copilot: `toolName` (`create`, `edit`, `bash`, `powershell`) with `toolArgs`, a
  JSON string or an object.
- Cursor: `tool_name` `Write` (and the others its matcher lets through) with
  `tool_input`; `beforeShellExecution` sends a top-level `command`.
- Gemini CLI: `write_file` (`file_path`, `content`), `replace` (`file_path`,
  `old_string`, `new_string`, `allow_multiple`), `run_shell_command` (`command`).
- Kiro and Antigravity: no payload is documented beyond the event, so the keys
  above are tried in turn (`tool_name` / `toolName`, `tool_input` / `toolInput` /
  `toolArgs`).

The payload is read capped (`PAYLOAD_MAX_BYTES`) and parsed with the refusing
JSON reader. Nothing it names is run, fetched or started; the files it names are
read later, through the capped reader, and only when their kind is gated.
"""

from __future__ import annotations

import os
import shlex
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

__all__ = [
    "GateFile",
    "GateRequest",
    "PAYLOAD_MAX_BYTES",
    "PayloadError",
    "Replace",
    "apply_replacements",
    "parse",
    "parse_bytes",
]

#: The most bytes of hook input read from stdin.
PAYLOAD_MAX_BYTES = 8 * 1024 * 1024

_PATH_KEYS = ("file_path", "path", "filePath", "target_file", "absolute_path", "file")
_CONTENT_KEYS = ("content", "contents", "file_text", "fileText", "new_content", "text")
_OLD_KEYS = ("old_string", "old_str", "oldString", "oldStr")
_NEW_KEYS = ("new_string", "new_str", "newString", "newStr")
_ALL_KEYS = ("replace_all", "allow_multiple", "replaceAll", "allowMultiple")
_TOOL_KEYS = ("tool_name", "toolName", "tool")
_ARGS_KEYS = ("tool_input", "toolInput", "toolArgs", "tool_args", "input", "args", "arguments")

#: Tool names that run a shell command, in every host's spelling.
SHELL_TOOLS = frozenset({
    "bash", "shell", "powershell", "run_shell_command", "execute_bash", "exec_command", "local_shell",
    "run_terminal_cmd", "terminal", "execute_command", "shell_command",
})
#: Tool names Codex sends a patch under.
PATCH_TOOLS = frozenset({"apply_patch", "applypatch"})


class PayloadError(ValueError):
    """Hook input the gate cannot read: over its cap, not JSON, or not an object."""


@dataclass(frozen=True)
class Replace:
    """One string replacement an edit makes."""

    old: str
    new: str
    replace_all: bool = False


@dataclass(frozen=True)
class GateFile:
    """One file an edit touches.

    Attributes:
        path: The file, absolute (a relative path is read against the payload's `cwd`).
        proposed: The whole new content, for a write; None otherwise.
        deleted: The edit removes the file.
        edits: Replacements to apply, in order, to the file's current text.
        patch: A Codex Update File (`codex_patch.FileOp`) to apply to it.
        unknown: The payload names the path but not what is written there.
        origin: For a Codex move, the file whose text the patch is applied to.
    """

    path: Path
    proposed: bytes | None = None
    deleted: bool = False
    edits: tuple[Replace, ...] = ()
    patch: Any = None
    unknown: bool = False
    origin: Path | None = None


@dataclass(frozen=True)
class GateRequest:
    """What one hook call asks about."""

    host: str
    event: str
    tool: str = ""
    paths: tuple[GateFile, ...] = ()
    command: str | None = None
    cwd: Path = field(default_factory=Path.cwd)
    source: str = ""
    config_path: Path | None = None


def parse_bytes(raw: bytes) -> dict[str, Any]:
    """The hook input as a JSON object, read with the refusing JSON reader.

    Raises:
        PayloadError: over `PAYLOAD_MAX_BYTES`, not JSON, nested past the reader's
            limit, or not an object.
    """
    import json

    from agent_audit_kit.scanners._helpers import loads_json

    if len(raw) > PAYLOAD_MAX_BYTES:
        raise PayloadError(f"the hook input is larger than {PAYLOAD_MAX_BYTES:,} bytes")
    if not raw.strip():
        return {}
    try:
        doc = loads_json(raw, "<hook input>")
    except (json.JSONDecodeError, UnicodeDecodeError, RecursionError) as exc:
        raise PayloadError(f"the hook input is not JSON ({type(exc).__name__})") from None
    if not isinstance(doc, dict):
        raise PayloadError("the hook input is not a JSON object")
    return doc


def _first(doc: Mapping[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        if key in doc:
            return doc[key]
    return None


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _command(value: Any) -> str | None:
    """A shell command, given as a string or an argv list."""
    if isinstance(value, str):
        return value
    if isinstance(value, list) and value and all(isinstance(v, str) for v in value):
        return shlex.join(value)
    return None


def _cwd(doc: Mapping[str, Any], default: Path) -> Path:
    value = doc.get("cwd")
    if not isinstance(value, str):
        roots = doc.get("workspace_roots") or doc.get("workspaceRoots")
        value = roots[0] if isinstance(roots, list) and roots and isinstance(roots[0], str) else None
    if isinstance(value, str) and value and os.path.isabs(value):
        return Path(os.path.normpath(value))
    return default


def _resolve(value: str, cwd: Path) -> Path:
    if "\x00" in value:
        raise PayloadError("a path in the hook input holds a NUL byte")
    path = Path(value)
    return Path(os.path.normpath(path if path.is_absolute() else cwd / path))


def _args(doc: Mapping[str, Any]) -> dict[str, Any]:
    """The tool's arguments: an object, or a JSON string holding one (Copilot's `toolArgs`)."""
    value = _first(doc, _ARGS_KEYS)
    if isinstance(value, str):
        value = parse_bytes(value.encode("utf-8", "surrogatepass"))
    return value if isinstance(value, dict) else {}


def _replacements(args: Mapping[str, Any]) -> tuple[Replace, ...] | None:
    """The replacements an edit's arguments make, or None when it names none."""
    listed = args.get("edits")
    if isinstance(listed, list) and listed:
        out: list[Replace] = []
        for item in listed:
            one = _replacements(item) if isinstance(item, dict) else None
            if not one:
                raise PayloadError("an entry of `edits` names no old and new text")
            out.extend(one)
        return tuple(out)
    old, new = _text(_first(args, _OLD_KEYS)), _text(_first(args, _NEW_KEYS))
    if old is None or new is None:
        return None
    return (Replace(old, new, bool(_first(args, _ALL_KEYS))),)


def file_change(args: Mapping[str, Any], cwd: Path) -> GateFile | None:
    """The file a write or edit tool's arguments touch, or None when they name no path."""
    raw = _text(_first(args, _PATH_KEYS))
    if not raw:
        return None
    path = _resolve(raw, cwd)
    content = _text(_first(args, _CONTENT_KEYS))
    if content is not None and _first(args, _OLD_KEYS) is None:
        return GateFile(path, proposed=content.encode("utf-8", "surrogatepass"))
    edits = _replacements(args)
    if edits is not None:
        return GateFile(path, edits=edits)
    return GateFile(path, unknown=True)


def _codex_patch(args: Mapping[str, Any], cwd: Path) -> tuple[GateFile, ...]:
    from agent_audit_kit.gate import codex_patch

    text = _command(_first(args, ("command", "input", "patch")))
    if text is None:
        raise PayloadError("the apply_patch input holds no patch text")
    if isinstance(_first(args, ("command",)), list):
        # An argv list: `["apply_patch", "<patch>"]`; the patch is the argument naming it.
        text = next((a for a in args["command"] if "*** Begin Patch" in a), text)
    out: list[GateFile] = []
    for op in codex_patch.parse(text):
        path = _resolve(op.path, cwd)
        if op.kind == "add":
            out.append(GateFile(path, proposed=op.content.encode("utf-8", "surrogatepass")))
        elif op.kind == "delete":
            out.append(GateFile(path, deleted=True))
        else:
            out.append(GateFile(path, patch=op))
            if op.move_to:
                # The text moves: the old path goes away and the new one holds the result.
                out[-1] = GateFile(path, deleted=True)
                out.append(GateFile(_resolve(op.move_to, cwd), patch=op, origin=path))
    return tuple(out)


def _tool_request(host: str, event: str, doc: Mapping[str, Any], cwd: Path) -> GateRequest:
    tool = _text(_first(doc, _TOOL_KEYS)) or ""
    args = _args(doc)
    name = tool.lower()
    if name in PATCH_TOOLS:
        return GateRequest(host, event, tool, paths=_codex_patch(args, cwd), cwd=cwd)
    if name in SHELL_TOOLS:
        return GateRequest(host, event, tool, command=_command(_first(args, ("command", "cmd", "script"))), cwd=cwd)
    one = file_change(args, cwd)
    return GateRequest(host, event, tool, paths=(one,) if one else (), cwd=cwd)


def parse(host: str, event: str, doc: Mapping[str, Any], default_cwd: Path | None = None) -> GateRequest:
    """`doc`, a hook's JSON input, as a `GateRequest`.

    Raises:
        PayloadError: a part the gate needs is malformed (a `toolArgs` string that
            is not a JSON object, a patch that does not parse, a path with a NUL).
    """
    from agent_audit_kit.gate import codex_patch

    cwd = _cwd(doc, default_cwd or Path.cwd())
    source = _text(doc.get("source")) or _text(doc.get("matcher")) or ""
    if event == "session-start":
        return GateRequest(host, event, cwd=cwd, source=source)
    if event == "config-change":
        raw = _text(doc.get("file_path"))
        return GateRequest(host, event, cwd=cwd, source=source, config_path=_resolve(raw, cwd) if raw else None)
    if event == "before-shell" or (host == "cursor" and "command" in doc and not _first(doc, _TOOL_KEYS)):
        return GateRequest(host, event, "shell", command=_command(doc.get("command")), cwd=cwd)
    try:
        return _tool_request(host, event, doc, cwd)
    except codex_patch.PatchError as exc:
        raise PayloadError(f"the patch cannot be read: {exc}") from None


# ---- Applying replacements ----------------------------------------------------------


def apply_replacements(current: str | None, edits: tuple[Replace, ...]) -> str | None:
    """The text `edits` leave, applied in order to `current` (None: no such file).

    None when an edit would fail on its own (its old text is missing, or appears
    more than once without `replace_all`): the host refuses that edit itself, so
    the gate has nothing to decide. An empty old text on a missing file creates
    it, as Claude Code's and Gemini CLI's edit tools do.
    """
    text = current
    for edit in edits:
        if text is None:
            if edit.old != "":
                return None
            text = edit.new
            continue
        if edit.old == "" or len(edit.old) > len(text):
            return None
        text = _replace(text, edit)
        if text is None:
            return None
    return text


def _replace(text: str, edit: Replace) -> str | None:
    """`text` with `edit` applied, None when the host would refuse it. Searched with
    `_helpers.linear_find`, linear in the text on Python 3.9 too for an old text of
    up to 4,096 characters (`str.find` there has no linear worst case)."""
    from agent_audit_kit.scanners._helpers import linear_find

    size = len(edit.old)
    first = linear_find(text, edit.old)
    if first < 0:
        return None
    if not edit.replace_all:
        if linear_find(text, edit.old, first + size) >= 0:
            return None
        return text[:first] + edit.new + text[first + size:]
    pieces, at, found = [], 0, first
    while found >= 0:
        pieces.append(text[at:found])
        pieces.append(edit.new)
        at = found + size
        found = linear_find(text, edit.old, at)
    pieces.append(text[at:])
    return "".join(pieces)
