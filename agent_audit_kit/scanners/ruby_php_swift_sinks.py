"""Ruby, PHP and Swift tool-handler sinks (AAK-TAINT-RUBY-*, -PHP-*, -SWIFT-*).

Ruby and PHP: the data-flow arm (`_taint`, with the `taint` extra's Ruby or
PHP grammar) reads a file that declares tools in a way it recognises (the MCP
Ruby SDK's `MCP::Tool` classes, `MCP::Tool.define` and `define_tool`, fast-mcp's
tool classes; the MCP PHP SDK's `#[McpTool]` methods and `addTool` closures,
Laravel MCP's `Tool::handle`) and reports a sink only when a tool handler's
parameter reaches it, within the handler or one method the file defines. Its
findings end `[data flow]`. Without the grammar, the pattern arm reads the same
handlers with regular expressions (`_taint/_ruby_php_swift_patterns.py`), and
with it, a file whose handlers the engine does not recognise is not
pattern-matched.

Swift: the pattern arm is the only one. No Swift grammar installs for the
py-tree-sitter Python 3.9 gets, so Swift has no data-flow arm, and its findings
say so in their tag.

Every rule here ships held out of gating (`rules/gating.HELD`) until
`benchmarks/taint_polyglot/RESULTS.md` publishes its precision.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

from agent_audit_kit.models import Finding
from agent_audit_kit.scanners import _taint
from agent_audit_kit.scanners._helpers import SKIP_DIRS, kept_dirs, make_finding, read_text_refusing, refuse, relative_posix
from agent_audit_kit.scanners._taint import _php, _ruby
from agent_audit_kit.scanners._taint import _ruby_php_swift_patterns as patterns
from agent_audit_kit.scanners._taint._core import EVAL, HTTP, PATH, SHELL, SQL

FALLBACK_TAG = "[pattern match: install agent-audit-kit[taint] for data-flow analysis]"
SWIFT_TAG = "[pattern match: no data-flow analysis for Swift]"
_MAX_BYTES = 1_000_000

# What Swift Package Manager, CocoaPods, Carthage and Xcode write, besides the
# shared skip set (`vendor/` among it, where Bundler and Composer install).
_SKIP = frozenset(SKIP_DIRS | {".build", "Pods", "Carthage", "DerivedData", ".bundle"})
_SUFFIXES = {".rb": "ruby", ".php": "php", ".swift": "swift"}
SWIFT_MARKER = "withMethodHandler"

SWIFT_RULES = {
    SHELL: "AAK-TAINT-SWIFT-001",
    EVAL: "AAK-TAINT-SWIFT-002",
    PATH: "AAK-TAINT-SWIFT-003",
    HTTP: "AAK-TAINT-SWIFT-004",
    SQL: "AAK-TAINT-SWIFT-005",
}
_ADAPTERS = {"ruby": _ruby, "php": _php}


def _source_files(project_root: Path) -> Iterator[tuple[Path, str]]:
    for dirpath, dirnames, filenames in os.walk(project_root):
        dirnames[:] = kept_dirs(dirpath, dirnames, project_root, _SKIP)
        for name in sorted(filenames):
            lang = _SUFFIXES.get(os.path.splitext(name)[1])
            if lang is not None:
                yield Path(dirpath) / name, lang


def _code(lines: list[str], line: int) -> str:
    return lines[line - 1].strip()[:120] if 0 < line <= len(lines) else ""


def _flow_evidence(flow: _taint.Flow, lang: str, lines: list[str]) -> str:
    entry = flow.entry
    tool = f' tool "{entry.tool}"' if entry.tool else " tool handler"
    names = " -> ".join(flow.via) if flow.via else "its argument"
    hop = f" inside {flow.hop}()" if flow.hop else ""
    return (
        f"{_ADAPTERS[lang].framework_name(entry.framework)} {entry.shape}{tool} (line {entry.line}) "
        f"passes its argument ({names}) to {flow.sink}{hop} (line {flow.line}): {_code(lines, flow.line)} [data flow]"
    )


def _patterns(source: str, lang: str, rel_path: str) -> list[Finding]:
    """The pattern arm: Ruby and PHP without their grammar, Swift always."""
    if lang == "ruby":
        st = patterns.ruby_structure(source)
        handlers = patterns.ruby_handlers(st)
        language, rules, tag = patterns.RUBY, _ruby.FAMILY.rule_of_bit, FALLBACK_TAG
    elif lang == "php":
        st = patterns.php_structure(source)
        handlers = patterns.php_handlers(source, st)
        language, rules, tag = patterns.PHP, _php.FAMILY.rule_of_bit, FALLBACK_TAG
    else:
        st = patterns.swift_structure(source)
        handlers = patterns.swift_handlers(st)
        language, rules, tag = patterns.SWIFT, SWIFT_RULES, SWIFT_TAG
    lines = source.splitlines()
    out = []
    seen: set[tuple[str, int]] = set()
    for bit, line, handler in patterns.matches(st.code, handlers, language):
        rule = rules[bit]
        if (rule, line) in seen:
            continue
        seen.add((rule, line))
        out.append(make_finding(
            rule, rel_path,
            f"{handler.shape} tool handler (line {handler.line}) names a tool argument on a sink line "
            f"(line {line}): {_code(lines, line)} {tag}",
            line,
        ))
    return out


def _scan_file(source: str, lang: str, rel_path: str, path: Path | None = None) -> list[Finding]:
    """One file: data flow when its grammar loads, patterns when it does not."""
    if lang == "swift":
        return _patterns(source, lang, rel_path) if SWIFT_MARKER in source else []
    if not _ADAPTERS[lang].has_marker(source):
        return []
    try:
        flows = _taint.analyse_source(source, lang)
    except _taint.TooManyNodes as exc:
        refuse(path, str(exc))
        _taint.note(lang, False)
        return []
    _taint.note(lang, flows is not None)
    if flows is not None:
        lines = source.splitlines()
        return [make_finding(flow.rule_id, rel_path, _flow_evidence(flow, lang, lines), flow.line) for flow in flows]
    if _taint.available(lang):
        return []
    return _patterns(source, lang, rel_path)


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Scan Ruby, PHP and Swift sources for tool arguments that reach dangerous sinks.

    Args:
        project_root: The root directory of the project to scan.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    findings: list[Finding] = []
    scanned: set[str] = set()
    for path, lang in _source_files(project_root):
        try:
            if not path.is_file() or path.stat().st_size > _MAX_BYTES:
                continue
            source = read_text_refusing(path, _MAX_BYTES, errors="ignore")
        except OSError:
            continue
        rel_path = relative_posix(path, project_root)
        scanned.add(rel_path)
        findings.extend(_scan_file(source, lang, rel_path, path))
    return findings, scanned
