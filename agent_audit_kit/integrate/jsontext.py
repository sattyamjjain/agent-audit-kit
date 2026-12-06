"""Add one key or one array item to a JSON text, or take it out, leaving every other byte.

`aak integrate` writes into files a team keeps: `.mcp.json`, `.claude/settings.json`,
`.gemini/settings.json`. Loading such a file and dumping it again would rewrite its
whitespace, its key spacing and its escapes, and `--uninstall` could then never give
the file back as it was. So the text itself is edited: the place a key or item goes
is found by walking the text with the stdlib decoder (`json.decoder.scanstring` for
keys, `JSONDecoder.raw_decode` for values, each value decoded once per level walked,
so a walk is linear in the file), the entry is inserted after the container's last
member in the container's own layout (one line, or one member per line at the first
member's indent), and removal takes out exactly the text an insertion put in: from
the end of the member before it to the end of the entry. Inserting into an empty
container writes it one member per line, and emptying a container writes `{}` or
`[]`, so `{ }` comes back as `{}`.

The caller has already parsed the text with the refusing reader (`_helpers.loads_json`),
so nothing here meets a text the stdlib cannot decode or one nested too deep for it,
and it parses the result again: an edit is kept only when the new text reads as the
old data plus (or minus) exactly the one entry (`integrate/writers.py`).
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any

__all__ = [
    "Container",
    "JsonEditError",
    "Part",
    "append_item",
    "canonical_sha256",
    "container",
    "indent_unit",
    "insert_member",
    "keys_of",
    "newline_of",
    "pointer",
    "remove_part",
    "top_object",
]

_WS = re.compile(r"[ \t\n\r]*")
_DECODER = json.JSONDecoder()
_INDENTED_LINE = re.compile(r"^([ \t]+)\S", re.MULTILINE)


class JsonEditError(ValueError):
    """The text is not shaped as the edit expects (not an object, a key written twice)."""


@dataclass(frozen=True)
class Part:
    """One member of an object or item of an array.

    Attributes:
        key: The member's key; None for an array item.
        start: Where the member's key (or the item) starts.
        value: Where its value starts.
        end: One past the last character of its value.
    """

    key: str | None
    start: int
    value: int
    end: int


@dataclass(frozen=True)
class Container:
    """An object or array in the text: where it opens and closes, and its parts."""

    open: int
    close: int
    parts: tuple[Part, ...]


def _ws(text: str, i: int) -> int:
    match = _WS.match(text, i)
    return match.end() if match else i


def container(text: str, at: int) -> Container:
    """The object or array whose `{` or `[` is at `at`.

    Raises:
        JsonEditError: `at` is not where a container opens, or the text breaks off.
    """
    try:
        return _container(text, at)
    except (IndexError, ValueError) as exc:
        raise JsonEditError(f"no JSON object or array at offset {at}") from exc


def _container(text: str, at: int) -> Container:
    is_object = text[at] == "{"
    if not is_object and text[at] != "[":
        raise ValueError("not a container")
    closer = "}" if is_object else "]"
    i = _ws(text, at + 1)
    parts: list[Part] = []
    if text[i] == closer:
        return Container(at, i, ())
    while True:
        start, key = i, None
        if is_object:
            if text[i] != '"':
                raise ValueError("expected a key")
            key, i = json.decoder.scanstring(text, i + 1)  # type: ignore[attr-defined]
            i = _ws(text, i)
            if text[i] != ":":
                raise ValueError("expected a colon")
            i = _ws(text, i + 1)
        value = i
        _, i = _DECODER.raw_decode(text, i)
        parts.append(Part(key, start, value, i))
        i = _ws(text, i)
        if text[i] == ",":
            i = _ws(text, i + 1)
            continue
        if text[i] == closer:
            return Container(at, i, tuple(parts))
        raise ValueError("expected a comma")


def top_object(text: str) -> int:
    """Where the text's top-level object opens.

    Raises:
        JsonEditError: the top-level value is not an object.
    """
    at = _ws(text, 0)
    if at >= len(text) or text[at] != "{":
        raise JsonEditError("the file is not a JSON object")
    return at


def newline_of(text: str) -> str:
    """The text's line break: CRLF when its first one is, else LF."""
    first = text.find("\n")
    return "\r\n" if first > 0 and text[first - 1] == "\r" else "\n"


def indent_unit(text: str) -> str:
    """The whitespace that starts the first indented line, else two spaces."""
    match = _INDENTED_LINE.search(text)
    return match.group(1) if match else "  "


def _line_indent(text: str, at: int) -> str:
    """The spaces and tabs that start the line `at` is on."""
    start = text.rfind("\n", 0, at) + 1
    end = start
    while end < at and text[end] in " \t":
        end += 1
    return text[start:end]


def _render(value: Any, unit: str, inner: str, newline: str) -> str:
    """`value` as indented JSON whose lines after the first start at `inner`."""
    return json.dumps(value, indent=unit, ensure_ascii=False).replace("\n", newline + inner)


def _multiline(text: str, holder: Container) -> bool:
    gap = text[holder.open + 1:holder.parts[0].start]
    return "\n" in gap or "\r" in gap


def _insert(text: str, holder: Container, head: str, value: Any, unit: str, newline: str) -> str:
    """`text` with `head` + `value` (a `"key": ` or nothing) after `holder`'s last part."""
    if not holder.parts:
        base = _line_indent(text, holder.open)
        inner = base + unit
        body = head + _render(value, unit, inner, newline)
        opener, closer = text[holder.open], text[holder.close]
        return text[:holder.open] + opener + newline + inner + body + newline + base + closer + text[holder.close + 1:]
    last = holder.parts[-1]
    if _multiline(text, holder):
        inner = _line_indent(text, holder.parts[0].start)
        piece = "," + newline + inner + head + _render(value, unit, inner, newline)
    else:
        piece = ", " + head + json.dumps(value, ensure_ascii=False)
    return text[:last.end] + piece + text[last.end:]


def insert_member(text: str, at: int, key: str, value: Any, unit: str, newline: str) -> str:
    """`text` with `"key": value` added after the last member of the object at `at`."""
    return _insert(text, container(text, at), json.dumps(key, ensure_ascii=False) + ": ", value, unit, newline)


def append_item(text: str, at: int, value: Any, unit: str, newline: str) -> str:
    """`text` with `value` appended to the array at `at`."""
    return _insert(text, container(text, at), "", value, unit, newline)


def remove_part(text: str, holder: Container, index: int) -> str:
    """`text` without part `index` of `holder`: from the end of the part before it, or,
    for the first part, up to the next part's start; the only part leaves `{}` or `[]`."""
    parts = holder.parts
    if len(parts) == 1:
        return text[:holder.open + 1] + text[holder.close:]
    if index > 0:
        return text[:parts[index - 1].end] + text[parts[index].end:]
    return text[:parts[0].start] + text[parts[1].start:]


def pointer(path: tuple[str, ...]) -> str:
    """The JSON Pointer (RFC 6901) of `path`."""
    return "".join("/" + key.replace("~", "~0").replace("/", "~1") for key in path)


def keys_of(ptr: str) -> tuple[str, ...]:
    """The keys of the JSON Pointer `ptr`."""
    return tuple(part.replace("~1", "/").replace("~0", "~") for part in ptr.split("/")[1:])


def canonical_sha256(value: Any) -> str:
    """A hash of `value` that ignores key order and whitespace."""
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()
