"""Tree-sitter data flow from a tool handler's parameters to dangerous sinks.

A helper package, not a scanner: the count scripts skip `_`-named modules, so
it adds nothing to `SCANNER_COUNT`. `typescript_pattern_scan` asks it first and
keeps its regex sink patterns for the files it does not decide; the STDIO
check in `_ts_stdio_taint` loads its grammar from here. `jvm_taint` and
`csharp_taint` ask it for Java, Kotlin and C# (`analyse_source`), and keep a
pattern fallback of their own (`_patterns.py`). `go_taint` asks it for Go and
has no fallback; `rust_pattern_scan` asks it for Rust and keeps its sink
patterns for the files it does not decide. `ruby_php_swift_sinks` asks it for
Ruby and PHP, and keeps a pattern fallback of its own
(`_ruby_php_swift_patterns.py`, which is also the only arm that reads Swift).

Optional, like before: `tree_sitter` and each grammar are imported lazily, and
without one `available(lang)` is False and its callers fall back to pattern
matching. `ScanResult.analysis` (`engine.run_scan`) says which path ran.
"""

from __future__ import annotations

import contextlib
from contextvars import ContextVar
from typing import Any, Iterator

from . import _csharp, _go, _jvm, _php, _ruby, _rust, _ts
from ._clike import Family as _Family
from ._clike import File as _ClikeFile
from ._clike import Syntax as _Syntax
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
    "NO_FALLBACK",
    "TooManyNodes",
    "analyse",
    "analyse_source",
    "analysis_summary",
    "available",
    "grammar_status",
    "note",
    "recording",
    "walk",
]

#: Languages the engine reads, with the name a report prints for each.
LANGUAGES: dict[str, str] = {
    "typescript": "TypeScript and JavaScript",
    "java": "Java",
    "kotlin": "Kotlin",
    "csharp": "C#",
    "go": "Go",
    "rust": "Rust",
    "ruby": "Ruby",
    "php": "PHP",
}

#: Languages with no pattern arm: without the grammar their rules do not run.
NO_FALLBACK = frozenset({"go"})

_COUNTS: ContextVar[dict[str, dict[str, int]] | None] = ContextVar("aak_taint_counts", default=None)


def _parser(lang: str) -> Any | None:
    if lang in ("java", "kotlin"):
        return _jvm.parser(lang)
    if lang == "csharp":
        return _csharp.parser("csharp")
    if lang == "go":
        return _go.parser("go")
    if lang == "rust":
        return _rust.parser("rust")
    if lang == "ruby":
        return _ruby.parser("ruby")
    if lang == "php":
        return _php.parser("php")
    return None


def available(lang: str = "typescript") -> bool:
    """True when the grammar for `lang` loads."""
    if lang == "typescript":
        return _ts.available()
    return _parser(lang) is not None


def _grammar_version(lang: str) -> str:
    if lang == "typescript":
        return _ts.grammar_version()
    if lang == "csharp":
        return _csharp.grammar_version()
    if lang == "go":
        return _go.grammar_version()
    if lang == "rust":
        return _rust.grammar_version()
    if lang == "ruby":
        return _ruby.grammar_version()
    if lang == "php":
        return _php.grammar_version()
    return _jvm.grammar_version(lang)


def grammar_status() -> dict[str, dict[str, str]]:
    """Per language: "data-flow" with the grammar's version, or without it
    "pattern-fallback" ("not-analysed" for a language with no pattern arm)."""
    status: dict[str, dict[str, str]] = {}
    for lang in LANGUAGES:
        if available(lang):
            status[lang] = {"status": "data-flow", "grammar": _grammar_version(lang)}
        else:
            status[lang] = {"status": "not-analysed" if lang in NO_FALLBACK else "pattern-fallback", "grammar": ""}
    return status


def analyse_source(text: str, lang: str) -> list[Flow] | None:
    """The flows in one Java, Kotlin, C#, Go, Rust, Ruby or PHP file, one per rule and line.

    None when the engine did not decide the file: no grammar, no marker, or no
    tool handler it recognises (the caller's pattern arm reads it then). An
    empty list means the engine read the file's handlers and found nothing.
    Raises `TooManyNodes` for a file over the engine's caps.
    """
    syntax: type[_Syntax]
    family: _Family
    if lang == "csharp":
        marked, syntax, family = _csharp.has_marker(text), _csharp.SYNTAX, _csharp.FAMILY
    elif lang == "go":
        marked, syntax, family = _go.has_marker(text), _go.SYNTAX, _go.FAMILY
    elif lang == "rust":
        marked, syntax, family = _rust.has_marker(text), _rust.SYNTAX, _rust.FAMILY
    elif lang == "ruby":
        marked, syntax, family = _ruby.has_marker(text), _ruby.SYNTAX, _ruby.FAMILY
    elif lang == "php":
        marked, syntax, family = _php.has_marker(text), _php.SYNTAX, _php.FAMILY
    else:
        marked, syntax, family = _jvm.has_marker(text), _jvm.SYNTAX[lang], _jvm.FAMILY
    if not marked:
        return None
    parser = _parser(lang)
    if parser is None:
        return None
    src = text.encode("utf-8", errors="replace")
    if len(src) > MAX_FILE_BYTES:
        return None
    try:
        tree = parser.parse(src)
    except Exception:
        return None
    file = _ClikeFile(src, tree.root_node, syntax, family)
    if not file.entries:
        return None
    flows: dict[tuple[str, int], Flow] = {}
    for flow in sorted(file.flows(), key=lambda f: (f.line, f.rule_id, f.hop or "", f.sink)):
        flows.setdefault((flow.rule_id, flow.line), flow)
    return list(flows.values())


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
