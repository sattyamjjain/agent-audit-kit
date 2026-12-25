"""Java and Kotlin tool-handler data flow (AAK-TAINT-JVM-*, AAK-SPRING-AI-FILTER-EXPR-001).

The data-flow arm (`_taint`, with the `taint` extra's Java and Kotlin
grammars) reads a file that declares tools in a way it recognises (Spring AI
and LangChain4j `@Tool`, Spring AI's `@McpTool`, the MCP Java SDK's tool
specifications, the MCP Kotlin SDK's `addTool`) and reports a sink only when a
tool handler's parameter reaches it, within the handler or one method the file
defines. Its findings end `[data flow]`.

Without the grammar, the pattern arm reads the same handlers with regular
expressions (`_taint/_patterns.py`): a body line that calls a sink and names a
parameter, or a local assigned from one. With the grammar, a file whose
handlers the engine does not recognise is not pattern-matched: the patterns
find handlers the same way, so they would only add the lines the engine
already judged.

The ten new-language rules ship held out of gating (`rules/gating.HELD`) until
`benchmarks/taint_polyglot/RESULTS.md` publishes their precision.
AAK-SPRING-AI-FILTER-EXPR-001 gates: it reads one narrow shape an advisory
(CVE-2026-22738) names.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from pathlib import Path

from agent_audit_kit.models import Finding
from agent_audit_kit.scanners import _taint
from agent_audit_kit.scanners._helpers import kept_dirs, make_finding, read_text_refusing, refuse, relative_posix
from agent_audit_kit.scanners._taint import _jvm, _patterns

FALLBACK_TAG = "[pattern match: install agent-audit-kit[taint] for data-flow analysis]"
_MAX_BYTES = 1_000_000

_INJECTED = frozenset(_jvm._INJECTED)
_BUILT = re.compile(r'"\s*\+|\+\s*"|String\.format|\.formatted\(|"[^"\n]*\$')
_SINKS: list[tuple[re.Pattern[str], str, re.Pattern[str] | None]] = [
    (re.compile(r"\.exec\s*\(|\bProcessBuilder\s*\(|\bCommandLine\s*\.\s*parse\s*\("), "AAK-TAINT-JVM-001", None),
    (re.compile(
        r"\bFiles\s*\.\s*(?:write|writeString|readString|readAllBytes|readAllLines|lines|newInputStream"
        r"|newOutputStream|newBufferedReader|newBufferedWriter|delete|deleteIfExists|copy|move"
        r"|createDirectories|createFile|list|walk)\s*\("
        r"|\b(?:new\s+)?(?:FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile)\s*\("
        r"|\bFile\s*\([^)]*\)\s*\.\s*(?:readText|writeText|appendText|readBytes|writeBytes|readLines|delete)\b"
    ), "AAK-TAINT-JVM-003", None),
    (re.compile(
        r"\.open(?:Connection|Stream)\s*\(|\bHttpRequest\s*\.\s*newBuilder\s*\(|\.uri\s*\("
        r"|\.(?:getForObject|getForEntity|postForObject|postForEntity)\s*\("
    ), "AAK-TAINT-JVM-004", None),
    (re.compile(
        r"\.(?:executeQuery|executeUpdate|execute|prepareStatement|createQuery|createNativeQuery"
        r"|queryForObject|queryForList|queryForMap|query|update)\s*\("
    ), "AAK-TAINT-JVM-005", _BUILT),
    (re.compile(
        r"\bnew\s+ObjectInputStream\s*\(|\bObjectInputStream\s*\(|\.fromXML\s*\(|\bClass\s*\.\s*forName\s*\("
        r"|\.loadClass\s*\(|\.parseExpression\s*\("
    ), "AAK-TAINT-JVM-006", None),
    # AAK-SPRING-AI-FILTER-EXPR-001 gates, so its pattern takes the argument
    # whole: a builder expression or a literal on a line that names a parameter
    # elsewhere is not reported.
    (re.compile(r"\.filterExpression\s*\(\s*(?P<arg>[A-Za-z_]\w*)\s*\)"), "AAK-SPRING-AI-FILTER-EXPR-001", None),
    (re.compile(r"FilterExpressionTextParser\s*\(\s*\)\s*\.\s*parse\s*\("), "AAK-SPRING-AI-FILTER-EXPR-001", None),
]


def _source_files(project_root: Path) -> Iterator[Path]:
    for dirpath, dirnames, filenames in os.walk(project_root):
        dirnames[:] = kept_dirs(dirpath, dirnames, project_root)
        for name in sorted(filenames):
            if name.endswith((".java", ".kt", ".kts")):
                yield Path(dirpath) / name


def _flow_evidence(flow: _taint.Flow, lines: list[str]) -> str:
    entry = flow.entry
    tool = f' tool "{entry.tool}"' if entry.tool else " tool handler"
    names = " -> ".join(flow.via) if flow.via else "its argument"
    hop = f" inside {flow.hop}()" if flow.hop else ""
    code = lines[flow.line - 1].strip()[:120] if 0 < flow.line <= len(lines) else ""
    return (
        f"{_jvm.framework_name(entry.framework)} {entry.shape}{tool} (line {entry.line}) "
        f"passes its argument ({names}) to {flow.sink}{hop} (line {flow.line}): {code} [data flow]"
    )


def _fallback(source: str, rel_path: str, lang: str) -> list[Finding]:
    st = _patterns.structure(source)
    handlers = _patterns.jvm_handlers(source, st, lang == "kotlin", _INJECTED)
    lines = source.splitlines()
    out = []
    seen: set[tuple[str, int]] = set()
    for rule, line, handler in _patterns.matches(st.code, handlers, _SINKS):
        if (rule, line) in seen:
            continue
        seen.add((rule, line))
        code = lines[line - 1].strip()[:120] if 0 < line <= len(lines) else ""
        out.append(make_finding(
            rule, rel_path,
            f"{handler.shape} tool handler (line {handler.line}) names its parameter on a sink line "
            f"(line {line}): {code} {FALLBACK_TAG}",
            line,
        ))
    return out


def _scan_file(source: str, rel_path: str, lang: str, path: Path | None = None) -> list[Finding]:
    """One Java or Kotlin file: data flow when the grammar loads, patterns when it does not."""
    if not _jvm.has_marker(source):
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
        return [make_finding(flow.rule_id, rel_path, _flow_evidence(flow, lines), flow.line) for flow in flows]
    if _taint.available(lang):
        return []
    return _fallback(source, rel_path, lang)


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Scan Java and Kotlin sources for tool arguments that reach dangerous sinks.

    Args:
        project_root: The root directory of the project to scan.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    findings: list[Finding] = []
    scanned: set[str] = set()
    for path in _source_files(project_root):
        try:
            if not path.is_file() or path.stat().st_size > _MAX_BYTES:
                continue
            source = read_text_refusing(path, _MAX_BYTES, errors="ignore")
        except OSError:
            continue
        rel_path = relative_posix(path, project_root)
        scanned.add(rel_path)
        lang = _jvm.SUFFIXES[path.suffix.lower()]
        findings.extend(_scan_file(source, rel_path, lang, path))
    return findings, scanned
