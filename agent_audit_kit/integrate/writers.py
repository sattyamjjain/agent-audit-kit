"""The edits `aak integrate` makes to one file's text, each read back before it is kept.

Four shapes of entry, each with its inverse:

- **JSON** (`json_set`, `json_append`; `json_unset`, `json_unappend`): a key put at a
  path, or items appended to an array at a path, through `jsontext`, which edits the
  text in place. The result must parse to the old data plus exactly the entry, and a
  removal to the old data minus it; anything else is refused. A file that parses only
  as JSONC (comments, trailing commas) is never edited: the entry to add by hand is
  printed instead, unless it is already there.
- **Codex TOML** (`toml_place`, `toml_remove`): a managed block appended at the end,
  between `TOML_BEGIN` and `TOML_END`, holding one `[mcp_servers.agent-audit-kit]`
  table. The result must parse to the old data plus that one key, so an inline
  `mcp_servers = {...}` (which a later table cannot extend) is refused, as is a key
  of that name outside the block.
- **Markdown pointer** (`md_place`, `md_remove`): the block between `MD_BEGIN` and
  `MD_END`, appended after a blank line. The separator it added is recorded
  (`Placed.lead`), so removal gives the file back as it was.
- **Whole files** (`file_place`, `file_remove`): a file AAK writes alone, never one
  that is already there with other content.

Every entry is recorded with a hash of what was written (`Placed.sha256`), and a
removal refuses an entry whose content no longer hashes to it.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any

from agent_audit_kit.integrate import jsontext
from agent_audit_kit.integrate.hosts import SERVER_NAME
from agent_audit_kit.scanners._helpers import loads_json, loads_jsonc, loads_toml

__all__ = [
    "MD_BEGIN",
    "MD_END",
    "POINTER_TEXT",
    "Placed",
    "Refusal",
    "TOML_BEGIN",
    "TOML_END",
    "file_place",
    "file_remove",
    "json_append",
    "json_set",
    "json_unappend",
    "json_unset",
    "md_block",
    "md_place",
    "md_remove",
    "text_sha256",
    "toml_place",
    "toml_remove",
]

#: The pointer's one sentence: no command, no URL, nothing that grants anything.
POINTER_TEXT = (
    "Before adding or changing an MCP server, hook, skill or plugin configuration in this "
    "repository, check it with the agent-audit-kit skill aak-vet-before-install or the "
    "aak_check_config tool."
)
MD_BEGIN = "<!-- agent-audit-kit:begin -->"
MD_END = "<!-- agent-audit-kit:end -->"
TOML_BEGIN = "# agent-audit-kit: begin (aak integrate codex)"
TOML_END = "# agent-audit-kit: end"

_MISSING = object()


class Refusal(Exception):
    """The file cannot take (or give back) the entry; the message says why and what to do."""


@dataclass(frozen=True)
class Placed:
    """An entry `aak integrate` put in a file, or found there already.

    Attributes:
        kind: `json-key`, `hook-handler`, `toml-block`, `md-block` or `file`.
        pointer: The JSON Pointer of a key, or of the array a handler is in; ""
            for a block or a file.
        sha256: The hash of what was written (`jsontext.canonical_sha256` for JSON,
            `text_sha256` of the text otherwise).
        added: False when an equal entry was there already and nothing was written.
        lead: The line breaks put before a block to separate it.
        made: The JSON objects and arrays the entry's insertion created above it,
            which its removal also takes out once they are empty.
    """

    kind: str
    pointer: str
    sha256: str
    added: bool
    lead: str = ""
    made: tuple[str, ...] = ()


def text_sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ---- JSON --------------------------------------------------------------------------


def _load(text: str, rel: str) -> tuple[Any, bool]:
    """`text` parsed, and whether it is strict JSON (False: it parsed only as JSONC)."""
    try:
        data, strict = loads_json(text, rel), True
    except json.JSONDecodeError:
        try:
            data, strict = loads_jsonc(text, rel), False
        except json.JSONDecodeError as exc:
            raise Refusal(f"{rel} does not parse as JSON ({exc.msg} on line {exc.lineno}); it is left as it is") from exc
    if not isinstance(data, dict):
        raise Refusal(f"{rel} is not a JSON object; it is left as it is")
    return data, strict


def _get(data: Any, path: tuple[str, ...], rel: str) -> Any:
    node = data
    for depth, key in enumerate(path):
        if not isinstance(node, dict):
            raise Refusal(f"{rel}: {jsontext.pointer(path[:depth])} is not an object, so nothing can go under it")
        if key not in node:
            return _MISSING
        node = node[key]
    return node


def _jsonc(rel: str, snippet: str) -> Refusal:
    return Refusal(
        f"{rel} has comments or trailing commas, which aak integrate does not edit; "
        f"it is left as it is. Add this by hand:\n{snippet}"
    )


def _descend(text: str, rel: str, path: tuple[str, ...]) -> int:
    """Where the value at `path` starts in `text`; a key written twice on the way is refused."""
    at = jsontext.top_object(text)
    for key in path:
        found = [part for part in jsontext.container(text, at).parts if part.key == key]
        if len(found) != 1:
            raise Refusal(f"{rel} writes the key {key!r} {len(found)} times; it is left as it is")
        at = found[0].value
    return at


def _confirm(new_text: str, expected: Any, rel: str) -> str:
    try:
        if json.loads(new_text) == expected:
            return new_text
    except ValueError:
        pass
    raise Refusal(f"{rel} would change beyond the agent-audit-kit entry; it is left as it is")


def _insert_missing(text: str, rel: str, data: Any, path: tuple[str, ...], value: Any) -> tuple[str, tuple[str, ...]]:
    """`text` with `value` at `path`: the first key missing on the way is inserted with
    everything below it, in one edit. Returns the new text and the pointers of the
    objects that edit created above the value, outermost first."""
    depth = next(i for i in range(len(path)) if _get(data, path[:i + 1], rel) is _MISSING)
    built: Any = value
    for key in reversed(path[depth + 1:]):
        built = {key: built}
    at = _descend(text, rel, path[:depth])
    new = jsontext.insert_member(text, at, path[depth], built, jsontext.indent_unit(text), jsontext.newline_of(text))
    _get(data, path[:depth], rel)[path[depth]] = built
    made = tuple(jsontext.pointer(path[:i + 1]) for i in range(depth, len(path) - 1))
    return _confirm(new, data, rel), made


def json_set(text: str, rel: str, path: tuple[str, ...], value: Any, snippet: str) -> tuple[str, Placed]:
    """`text` with `value` at `path`, missing objects on the way created (`Placed.made`).

    Raises:
        Refusal: a different value is there, the file does not parse or is JSONC, or
            the result would read as more than the entry.
    """
    data, strict = _load(text, rel)
    current = _get(data, path, rel)
    sha, ptr = jsontext.canonical_sha256(value), jsontext.pointer(path)
    if current is not _MISSING:
        if jsontext.canonical_sha256(current) == sha:
            return text, Placed("json-key", ptr, sha, added=False)
        raise Refusal(f"{rel} already sets {ptr}, and not as aak integrate writes it; it is left as it is")
    if not strict:
        raise _jsonc(rel, snippet)
    new, made = _insert_missing(text, rel, data, path, value)
    return new, Placed("json-key", ptr, sha, added=True, made=made)


def json_append(text: str, rel: str, path: tuple[str, ...], items: list[Any], snippet: str) -> tuple[str, list[Placed]]:
    """`text` with each of `items` not already in the array at `path` appended to it;
    a missing array is created holding all of them, and recorded in each `Placed.made`."""
    data, strict = _load(text, rel)
    current = _get(data, path, rel)
    ptr = jsontext.pointer(path)
    if current is _MISSING:
        if not strict:
            raise _jsonc(rel, snippet)
        new, made = _insert_missing(text, rel, data, path, list(items))
        return new, [Placed("hook-handler", ptr, jsontext.canonical_sha256(item), added=True, made=(*made, ptr))
                     for item in items]
    if not isinstance(current, list):
        raise Refusal(f"{rel}: {ptr} is not a list, so no handler can be added to it; it is left as it is")
    have = {jsontext.canonical_sha256(item) for item in current}
    out: list[Placed] = []
    for item in items:
        sha = jsontext.canonical_sha256(item)
        if sha in have:
            out.append(Placed("hook-handler", ptr, sha, added=False))
            continue
        if not strict:
            raise _jsonc(rel, snippet)
        at = _descend(text, rel, path)
        text = jsontext.append_item(text, at, item, jsontext.indent_unit(text), jsontext.newline_of(text))
        current.append(item)
        text = _confirm(text, data, rel)
        have.add(sha)
        out.append(Placed("hook-handler", ptr, sha, added=True))
    return text, out


def _drop(text: str, rel: str, data: Any, path: tuple[str, ...], index: int | None = None) -> str:
    """`text` without the key at `path` (`index` None) or item `index` of the array there."""
    if index is None:
        holder = jsontext.container(text, _descend(text, rel, path[:-1]))
        at = next(i for i, part in enumerate(holder.parts) if part.key == path[-1])
        del _get(data, path[:-1], rel)[path[-1]]
    else:
        holder = jsontext.container(text, _descend(text, rel, path))
        at = index
        _get(data, path, rel).pop(index)
    return _confirm(jsontext.remove_part(text, holder, at), data, rel)


def _prune(text: str, rel: str, made: tuple[str, ...]) -> str:
    """`text` without each object or array in `made` that is empty now, deepest first."""
    for ptr in sorted(made, key=lambda p: -p.count("/")):
        path = jsontext.keys_of(ptr)
        data, _strict = _load(text, rel)
        try:
            current = _get(data, path, rel)
        except Refusal:
            continue
        if isinstance(current, (dict, list)) and not current:
            text = _drop(text, rel, data, path)
    return text


def _unchanged_or_pruned(text: str, rel: str, made: tuple[str, ...]) -> str | None:
    pruned = _prune(text, rel, made)
    return pruned if pruned != text else None


def json_unset(text: str, rel: str, path: tuple[str, ...], sha: str, made: tuple[str, ...] = ()) -> str | None:
    """`text` without the key at `path` and the emptied objects in `made`, or None when
    nothing changes (the key is gone already).

    Raises:
        Refusal: its value no longer hashes to `sha`, or the file is JSONC.
    """
    data, strict = _load(text, rel)
    try:
        current = _get(data, path, rel)
    except Refusal:
        return None
    if current is _MISSING:
        return _unchanged_or_pruned(text, rel, made) if strict else None
    ptr = jsontext.pointer(path)
    if jsontext.canonical_sha256(current) != sha:
        raise Refusal(f"{rel}: {ptr} changed since aak integrate wrote it; it is left as it is")
    if not strict:
        raise Refusal(f"{rel} has comments or trailing commas, which aak integrate does not edit; remove {ptr} by hand")
    return _prune(_drop(text, rel, data, path), rel, made)


def json_unappend(text: str, rel: str, path: tuple[str, ...], sha: str, made: tuple[str, ...] = ()) -> str | None:
    """`text` without the last item of the array at `path` that hashes to `sha` and the
    emptied containers in `made`, or None when no item does (changed or removed by
    hand: whatever is there is left alone)."""
    data, strict = _load(text, rel)
    try:
        current = _get(data, path, rel)
    except Refusal:
        return None
    matches = [i for i, item in enumerate(current) if jsontext.canonical_sha256(item) == sha] \
        if isinstance(current, list) else []
    if not matches:
        return None
    if not strict:
        raise Refusal(f"{rel} has comments or trailing commas, which aak integrate does not edit; "
                      f"remove the agent-audit-kit handler from {jsontext.pointer(path)} by hand")
    return _prune(_drop(text, rel, data, path, matches[-1]), rel, made)


# ---- Managed blocks ----------------------------------------------------------------


def _find_block(text: str, begin: str, end: str, rel: str) -> tuple[int, int] | None:
    """The span of the one block between `begin` and `end` lines, its last line break
    included, or None; markers that do not pair up are refused."""
    starts = list(re.finditer(rf"^{re.escape(begin)}\r?(?:\n|\Z)", text, re.MULTILINE))
    ends = list(re.finditer(rf"^{re.escape(end)}\r?(?:\n|\Z)", text, re.MULTILINE))
    if not starts and not ends:
        return None
    if len(starts) != 1 or len(ends) != 1 or ends[0].start() < starts[0].end():
        raise Refusal(f"{rel} has agent-audit-kit markers that do not pair up; it is left as it is")
    return starts[0].start(), ends[0].end()


def _lead(text: str, newline: str) -> str:
    """The line breaks that put a blank line between `text` and a block appended to it."""
    if not text or text.endswith(newline * 2) or text.endswith("\n\n"):
        return ""
    return newline if text.endswith("\n") else newline * 2


def _cut(text: str, span: tuple[int, int], lead: str) -> str:
    start, end = span
    if lead and text[max(0, start - len(lead)):start] == lead:
        start -= len(lead)
    return text[:start] + text[end:]


def md_block(newline: str = "\n") -> str:
    """The instruction pointer as written, its last line break included."""
    return newline.join((MD_BEGIN, POINTER_TEXT, MD_END)) + newline


def md_place(text: str | None, rel: str) -> tuple[str, Placed]:
    """`text` with the pointer block appended, or as it is when the block is there."""
    text = text or ""
    newline = jsontext.newline_of(text)
    block = md_block(newline)
    span = _find_block(text, MD_BEGIN, MD_END, rel)
    if span is not None:
        if text[span[0]:span[1]] == block:
            return text, Placed("md-block", "", text_sha256(block), added=False)
        raise Refusal(f"{rel} has an agent-audit-kit block that differs from the one aak integrate writes; "
                      "it is left as it is")
    lead = _lead(text, newline)
    return text + lead + block, Placed("md-block", "", text_sha256(block), added=True, lead=lead)


def md_remove(text: str, rel: str, sha: str, lead: str) -> str | None:
    """`text` without the pointer block and the separator put before it, or None."""
    span = _find_block(text, MD_BEGIN, MD_END, rel)
    if span is None:
        return None
    if text_sha256(text[span[0]:span[1]]) != sha:
        raise Refusal(f"{rel}: the agent-audit-kit block changed since aak integrate wrote it; it is left as it is")
    return _cut(text, span, lead)


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    return json.dumps(str(value))


def _toml_block(table: str, entry: dict[str, Any], newline: str) -> str:
    lines = [TOML_BEGIN, f"[{table}.{SERVER_NAME}]"]
    lines += [f"{key} = {_toml_value(value)}" for key, value in entry.items()]
    return newline.join([*lines, TOML_END]) + newline


def _toml(text: str, rel: str) -> dict[str, Any]:
    try:
        return loads_toml(text, rel)
    except ValueError as exc:  # tomllib.TOMLDecodeError and RefusedTOML are ValueErrors
        raise Refusal(f"{rel} does not parse as TOML ({exc}); it is left as it is") from exc


def toml_place(text: str | None, rel: str, table: str, entry: dict[str, Any]) -> tuple[str, Placed]:
    """`text` with the managed `[table.agent-audit-kit]` block appended."""
    text = text or ""
    old = _toml(text, rel)
    servers = old.get(table)
    newline = jsontext.newline_of(text)
    block = _toml_block(table, entry, newline)
    if servers is not None and not isinstance(servers, dict):
        raise Refusal(f"{rel}: {table} is not a table; it is left as it is")
    if isinstance(servers, dict) and SERVER_NAME in servers:
        if servers[SERVER_NAME] == entry:
            return text, Placed("toml-block", f"/{table}/{SERVER_NAME}", text_sha256(block), added=False)
        raise Refusal(f"{rel} already has [{table}.{SERVER_NAME}], and not as aak integrate writes it; "
                      "it is left as it is")
    if _find_block(text, TOML_BEGIN, TOML_END, rel) is not None:
        raise Refusal(f"{rel} has an agent-audit-kit block without the server in it; it is left as it is")
    lead = _lead(text, newline)
    new = text + lead + block
    try:
        added = loads_toml(new, rel)
    except ValueError as exc:
        raise Refusal(f"{rel} would not parse with the server added (an inline {table} table cannot take "
                      f"one); add [{table}.{SERVER_NAME}] by hand") from exc
    if added.get(table, {}).pop(SERVER_NAME, None) != entry or _without_empty(added, old, table) != old:
        raise Refusal(f"{rel} would change beyond the agent-audit-kit table; it is left as it is")
    return new, Placed("toml-block", f"/{table}/{SERVER_NAME}", text_sha256(block), added=True, lead=lead)


def _without_empty(data: dict[str, Any], old: dict[str, Any], table: str) -> dict[str, Any]:
    """`data` without an empty `table` that `old` did not have."""
    if table not in old and data.get(table) == {}:
        data.pop(table)
    return data


def toml_remove(text: str, rel: str, table: str, sha: str, lead: str) -> str | None:
    """`text` without the managed block and the separator put before it, or None."""
    span = _find_block(text, TOML_BEGIN, TOML_END, rel)
    if span is None:
        return None
    if text_sha256(text[span[0]:span[1]]) != sha:
        raise Refusal(f"{rel}: the agent-audit-kit block changed since aak integrate wrote it; it is left as it is")
    old = _toml(text, rel)
    new = _cut(text, span, lead)
    left = _toml(new, rel)
    servers = old.get(table)
    if isinstance(servers, dict):
        servers.pop(SERVER_NAME, None)
    if _without_empty(old, left, table) != left:
        raise Refusal(f"{rel} would change beyond the agent-audit-kit table; it is left as it is")
    return new


# ---- Whole files ---------------------------------------------------------------------


def file_place(current: str | None, rel: str, content: str) -> Placed:
    """The entry for a file AAK writes whole; one already there with other content is refused."""
    sha = text_sha256(content)
    if current is None:
        return Placed("file", "", sha, added=True)
    if current == content:
        return Placed("file", "", sha, added=False)
    raise Refusal(f"{rel} is already there and is not the file aak integrate writes; it is left as it is")


def file_remove(current: str | None, rel: str, sha: str) -> bool:
    """Whether the file can go: False when it is gone already.

    Raises:
        Refusal: it changed since it was written.
    """
    if current is None:
        return False
    if text_sha256(current) != sha:
        raise Refusal(f"{rel} changed since aak integrate wrote it; it is left as it is")
    return True
