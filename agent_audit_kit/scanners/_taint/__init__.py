"""Tree-sitter data flow from a tool handler's parameters to dangerous sinks.

A helper package, not a scanner: the count scripts skip `_`-named modules, so
it adds nothing to `SCANNER_COUNT`. `typescript_pattern_scan` asks it first and
keeps its regex sink patterns for the files it does not decide; the STDIO
check in `_ts_stdio_taint` loads its grammar from here.

Optional, like before: `tree_sitter` and `tree_sitter_typescript` are imported
lazily, and without them `available()` is False and the callers fall back to
pattern matching. `ScanResult.analysis` (`engine.run_scan`) says which path ran.
"""

from __future__ import annotations

import contextlib
from contextvars import ContextVar
from typing import Iterator

from . import _ts
from ._core import (
    MAX_ENTRY_POINTS,
    MAX_FILE_BYTES,
    MAX_HELPER_PARAMS,
    MAX_NODES,
    EntryPoint,
    Flow,
    TooManyNodes,
    walk,
)

__all__ = [
    "MAX_ENTRY_POINTS",
    "MAX_FILE_BYTES",
    "MAX_HELPER_PARAMS",
    "MAX_NODES",
    "EntryPoint",
    "Flow",
    "LANGUAGES",
    "TooManyNodes",
    "analyse",
    "analysis_summary",
    "available",
    "grammar_status",
    "note",
    "recording",
    "walk",
]

#: Languages the engine reads, with the name a report prints for each.
LANGUAGES: dict[str, str] = {"typescript": "TypeScript and JavaScript"}

_COUNTS: ContextVar[dict[str, dict[str, int]] | None] = ContextVar("aak_taint_counts", default=None)


def available(lang: str = "typescript") -> bool:
    """True when the grammar for `lang` loads."""
    return lang == "typescript" and _ts.available()


def grammar_status() -> dict[str, dict[str, str]]:
    """Per language: "data-flow" with the grammar's version, or "pattern-fallback"."""
    status: dict[str, dict[str, str]] = {}
    for lang in LANGUAGES:
        if available(lang):
            status[lang] = {"status": "data-flow", "grammar": _ts.grammar_version()}
        else:
            status[lang] = {"status": "pattern-fallback", "grammar": ""}
    return status


def analyse(text: str, path: str) -> list[Flow] | None:
    """The flows in one TypeScript or JavaScript file, one per rule and line.

    None when the engine did not decide the file: no registration marker, no
    grammar, or no tool handler it recognises (the caller's pattern arm reads
    it then). An empty list means the engine read the file's handlers and
    found nothing. Raises `TooManyNodes` for a file over the engine's caps.
    """
    if not _ts.has_marker(text):
        return None
    parser = _ts.parser(_ts.dialect_for(path))
    if parser is None:
        return None
    src = text.encode("utf-8", errors="replace")
    if len(src) > MAX_FILE_BYTES:
        return None
    try:
        tree = parser.parse(src)
    except Exception:
        return None
    file = _ts._File(src, tree.root_node)
    if not file.entries:
        return None
    flows: dict[tuple[str, int], Flow] = {}
    for flow in sorted(file.flows(), key=lambda f: (f.line, f.rule_id, f.hop or "", f.sink)):
        flows.setdefault((flow.rule_id, flow.line), flow)
    return list(flows.values())


@contextlib.contextmanager
def recording() -> Iterator[dict[str, dict[str, int]]]:
    """Count, while the block runs, the files each language's callers met that
    hold a call named like a tool registration, and how many of them the
    engine decided."""
    counts: dict[str, dict[str, int]] = {}
    token = _COUNTS.set(counts)
    try:
        yield counts
    finally:
        _COUNTS.reset(token)


def note(lang: str, analysed: bool) -> None:
    """One file of `lang` that holds a tool-registration call; `analysed`
    when the engine decided it. Nothing is counted outside `recording()`."""
    counts = _COUNTS.get()
    if counts is None:
        return
    row = counts.setdefault(lang, {"candidateFiles": 0, "analysedFiles": 0})
    row["candidateFiles"] += 1
    if analysed:
        row["analysedFiles"] += 1


def analysis_summary(counts: dict[str, dict[str, int]]) -> dict[str, dict[str, str]]:
    """`ScanResult.analysis`: per language, which path ran and on how many files."""
    summary = grammar_status()
    for lang, row in summary.items():
        seen = counts.get(lang, {})
        row["candidateFiles"] = str(seen.get("candidateFiles", 0))
        row["analysedFiles"] = str(seen.get("analysedFiles", 0))
    return summary
