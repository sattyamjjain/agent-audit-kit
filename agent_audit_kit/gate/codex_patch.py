"""Codex's `apply_patch` edits: parsed, and applied to a file's text the way Codex applies them.

Codex sends a file edit to a `PreToolUse` hook as `tool_name: "apply_patch"` with
the patch text in `tool_input.command`. The gate needs the text each file would
hold afterwards, so the grammar is read here:

    *** Begin Patch
    *** Add File: <path>          then `+` lines, the new file's text
    *** Delete File: <path>
    *** Update File: <path>
    *** Move to: <path>           optional, right after Update File
    @@ <context line>             optional; a bare `@@` starts a hunk with none
     <context>  -<removed>  +<added>
    *** End of File               optional: the hunk sits at the end of the file
    *** End Patch

A hunk's old lines (context and `-` lines) are looked for from where the last hunk
matched, exactly first and then with trailing whitespace ignored, as Codex does;
a hunk anchored at the end of the file is tried there only. A hunk with no old
lines is added at the end. Each search is Knuth-Morris-Pratt over whole lines, so
it costs the lines it passes plus the hunk's own; a patch that would take more than
`WORK_MAX` steps in all is refused (`PatchError`), as is patch text over
`PATCH_MAX_BYTES`. A hunk that matches nowhere is a `PatchError` too: the gate
cannot say what Codex would write, and on a gated path that fails closed.

Codex also tries whitespace-trimmed and Unicode-punctuation-normalised matches
after these two; a patch that only those would match is refused here, never read
some other way.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

__all__ = ["Chunk", "FileOp", "PATCH_MAX_BYTES", "PatchError", "WORK_MAX", "apply", "extract", "parse"]

#: The largest patch text read, in UTF-8 bytes.
PATCH_MAX_BYTES = 4 * 1024 * 1024
#: The most line comparisons one patch may cost across all its searches.
WORK_MAX = 4_000_000

_BEGIN = "*** Begin Patch"
_END = "*** End Patch"
_ADD = "*** Add File: "
_DELETE = "*** Delete File: "
_UPDATE = "*** Update File: "
_MOVE = "*** Move to: "
_EOF = "*** End of File"


class PatchError(ValueError):
    """A patch the gate cannot apply: malformed, over its caps, or a hunk that matches nowhere."""


@dataclass(frozen=True)
class Chunk:
    """One `@@` hunk of an Update File."""

    context: str | None
    old: tuple[str, ...]
    new: tuple[str, ...]
    end_of_file: bool = False


@dataclass(frozen=True)
class FileOp:
    """One file a patch adds, deletes or updates (and maybe moves)."""

    kind: str
    path: str
    move_to: str | None = None
    content: str = ""
    chunks: tuple[Chunk, ...] = ()


def extract(text: str) -> str:
    """The patch inside `text`, from its Begin Patch line to its End Patch line.

    The command may wrap it (`apply_patch <<'EOF' ... EOF`), so lines before the
    first Begin Patch and after the last End Patch are dropped.

    Raises:
        PatchError: no Begin Patch line, or the text is over `PATCH_MAX_BYTES`.
    """
    if len(text.encode("utf-8", "surrogatepass")) > PATCH_MAX_BYTES:
        raise PatchError(f"the patch is larger than {PATCH_MAX_BYTES:,} bytes")
    lines = text.splitlines()
    starts = [i for i, line in enumerate(lines) if line.strip() == _BEGIN]
    if not starts:
        raise PatchError("no '*** Begin Patch' line")
    ends = [i for i, line in enumerate(lines) if line.strip() == _END and i > starts[0]]
    stop = ends[-1] + 1 if ends else len(lines)
    return "\n".join(lines[starts[0]:stop])


def parse(text: str) -> list[FileOp]:
    """The file operations of a patch, in order.

    Raises:
        PatchError: the patch does not follow the grammar.
    """
    lines = extract(text).split("\n")
    ops: list[FileOp] = []
    i = 1
    while i < len(lines):
        line = lines[i]
        bare = line.strip()
        if bare == _END:
            return ops
        if line.startswith(_ADD):
            i, op = _add(lines, i + 1, line[len(_ADD):].strip())
        elif line.startswith(_DELETE):
            i, op = i + 1, FileOp("delete", line[len(_DELETE):].strip())
        elif line.startswith(_UPDATE):
            i, op = _update(lines, i + 1, line[len(_UPDATE):].strip())
        elif not bare:
            i += 1
            continue
        else:
            raise PatchError(f"line {i + 1} of the patch is not a file header: {line[:80]!r}")
        if not op.path:
            raise PatchError(f"a file header near line {i} names no path")
        ops.append(op)
    raise PatchError("no '*** End Patch' line")


def _add(lines: list[str], i: int, path: str) -> tuple[int, FileOp]:
    body: list[str] = []
    while i < len(lines) and lines[i].startswith("+"):
        body.append(lines[i][1:])
        i += 1
    return i, FileOp("add", path, content="".join(line + "\n" for line in body))


def _update(lines: list[str], i: int, path: str) -> tuple[int, FileOp]:
    move_to = None
    if i < len(lines) and lines[i].startswith(_MOVE):
        move_to = lines[i][len(_MOVE):].strip()
        i += 1
    chunks: list[Chunk] = []
    current: dict[str, object] | None = None
    while i < len(lines):
        line = lines[i]
        if line.strip() == _EOF:
            if current is None:
                raise PatchError(f"'*** End of File' before any hunk of {path}")
            current["eof"] = True
            i += 1
            continue
        if line.startswith("***"):
            break
        if line == "@@" or line.startswith("@@ "):
            if current is not None:
                chunks.append(_chunk(current))
            current = {"context": line[3:] if len(line) > 2 else None, "old": [], "new": [], "eof": False}
            i += 1
            continue
        if current is None:
            if chunks:
                raise PatchError(f"line {i + 1} of the patch is outside a hunk")
            current = {"context": None, "old": [], "new": [], "eof": False}
        _hunk_line(current, line, i)
        i += 1
    if current is not None:
        chunks.append(_chunk(current))
    if not chunks and move_to is None:
        raise PatchError(f"the update of {path} has no hunk")
    return i, FileOp("update", path, move_to=move_to, chunks=tuple(chunks))


def _hunk_line(current: dict[str, object], line: str, i: int) -> None:
    old, new = current["old"], current["new"]
    assert isinstance(old, list) and isinstance(new, list)
    if line == "":
        old.append("")
        new.append("")
    elif line[0] == " ":
        old.append(line[1:])
        new.append(line[1:])
    elif line[0] == "-":
        old.append(line[1:])
    elif line[0] == "+":
        new.append(line[1:])
    else:
        raise PatchError(f"line {i + 1} of the patch is not a hunk line: {line[:80]!r}")


def _chunk(current: dict[str, object]) -> Chunk:
    old, new, context = current["old"], current["new"], current["context"]
    assert isinstance(old, list) and isinstance(new, list)
    return Chunk(context if isinstance(context, str) else None, tuple(old), tuple(new), bool(current["eof"]))


# ---- Applying an update -------------------------------------------------------------


class _Work:
    """Line comparisons spent so far, across every search of one patch."""

    def __init__(self) -> None:
        self.spent = 0

    def spend(self, steps: int) -> None:
        self.spent += steps
        if self.spent > WORK_MAX:
            raise PatchError(f"the patch needs more than {WORK_MAX:,} line comparisons to apply")


def _kmp(lines: Sequence[str], pattern: Sequence[str], begin: int, work: _Work) -> int | None:
    """The first index at or after `begin` where `pattern` occurs in `lines`, in
    time linear in the lines passed plus the pattern."""
    m = len(pattern)
    fail = [0] * m
    k = 0
    for j in range(1, m):
        while k and pattern[j] != pattern[k]:
            k = fail[k - 1]
        if pattern[j] == pattern[k]:
            k += 1
        fail[j] = k
    work.spend(m)
    k = 0
    for idx in range(begin, len(lines)):
        while k and lines[idx] != pattern[k]:
            k = fail[k - 1]
        if lines[idx] == pattern[k]:
            k += 1
            if k == m:
                work.spend(idx - begin + 1)
                return idx - m + 1
    work.spend(len(lines) - begin)
    return None


class _Text:
    """A file's lines, and the same lines without trailing whitespace, built once."""

    def __init__(self, lines: list[str]) -> None:
        self.exact = lines
        self.trimmed = [line.rstrip() for line in lines]


def _seek(text: _Text, pattern: tuple[str, ...], start: int, eof: bool, work: _Work) -> int | None:
    n, m = len(text.exact), len(pattern)
    if m == 0:
        return start
    if m > n:
        return None
    begin = n - m if eof else start
    if begin > n - m:
        return None
    found = _kmp(text.exact, pattern, begin, work)
    if found is not None and (not eof or found == begin):
        return found
    found = _kmp(text.trimmed, [p.rstrip() for p in pattern], begin, work)
    if found is not None and (not eof or found == begin):
        return found
    return None


def apply(op: FileOp, current: str) -> str:
    """The text an Update File leaves, from the file's `current` text.

    Raises:
        PatchError: a hunk's context or old lines match nowhere, or the patch
            costs more than `WORK_MAX` comparisons.
    """
    lines = current.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    text, work = _Text(lines), _Work()
    replacements: list[tuple[int, int, tuple[str, ...]]] = []
    pos = 0
    for chunk in op.chunks:
        if chunk.context is not None:
            at = _seek(text, (chunk.context,), pos, False, work)
            if at is None:
                raise PatchError(f"the hunk context {chunk.context[:80]!r} is not in {op.path}")
            pos = at + 1
        if not chunk.old:
            end = len(lines) - 1 if lines and lines[-1] == "" else len(lines)
            replacements.append((end, 0, chunk.new))
            continue
        old, new = chunk.old, chunk.new
        found = _seek(text, old, pos, chunk.end_of_file, work)
        if found is None and old[-1] == "":
            old = old[:-1]
            new = new[:-1] if new and new[-1] == "" else new
            found = _seek(text, old, pos, chunk.end_of_file, work)
        if found is None:
            raise PatchError(f"a hunk of the patch does not match {op.path}")
        replacements.append((found, len(old), new))
        pos = found + len(old)
    out = _spliced(lines, replacements)
    if not out or out[-1] != "":
        out.append("")
    return "\n".join(out)


def _spliced(lines: list[str], replacements: list[tuple[int, int, tuple[str, ...]]]) -> list[str]:
    """`lines` with each `(start, length, new)` applied, in one pass (Codex applies
    them in order of their start; one at the same start as another goes after it)."""
    out: list[str] = []
    at = 0
    for start, length, new in sorted(replacements, key=lambda r: r[0]):
        if start < at:
            raise PatchError("two hunks of the patch overlap")
        out.extend(lines[at:start])
        out.extend(new)
        at = start + length
    out.extend(lines[at:])
    return out
