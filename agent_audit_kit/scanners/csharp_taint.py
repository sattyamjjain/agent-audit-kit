"""C# tool-handler data flow (AAK-TAINT-CSHARP-*).

The data-flow arm (`_taint`, with the `taint` extra's C# grammar) reads a file
that declares tools in a way it recognises (the MCP C# SDK's
`[McpServerTool]` methods and `WithCallToolHandler`, Semantic Kernel's
`[KernelFunction]` methods) and reports a sink only when a tool handler's
parameter reaches it, within the handler or one method the file defines. Its
findings end `[data flow]`.

Without the grammar, the pattern arm reads the same handlers with regular
expressions (`_taint/_patterns.py`): a body line that calls a sink and names a
parameter, or a local assigned from one. With the grammar, a file whose
handlers the engine does not recognise is not pattern-matched.

Every rule here ships held out of gating (`rules/gating.HELD`) until
`benchmarks/taint_polyglot/RESULTS.md` publishes its precision.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from pathlib import Path

from agent_audit_kit.models import Finding
from agent_audit_kit.scanners import _taint
from agent_audit_kit.scanners._helpers import SKIP_DIRS, kept_dirs, make_finding, read_text_refusing, refuse, relative_posix
from agent_audit_kit.scanners._taint import _csharp, _patterns

FALLBACK_TAG = "[pattern match: install agent-audit-kit[taint] for data-flow analysis]"
_MAX_BYTES = 1_000_000

_INJECTED = frozenset(_csharp._INJECTED)
# `bin/` and `obj/` are what `dotnet build` writes.
_SKIP = frozenset(SKIP_DIRS | {"bin", "obj"})
_BUILT = re.compile(r'"\s*\+|\+\s*"|\$@?"|string\.Format|String\.Format')
_SINKS: list[tuple[re.Pattern[str], str, re.Pattern[str] | None]] = [
    (re.compile(r"\bProcess\s*\.\s*Start\s*\(|\bProcessStartInfo\b|\.(?:FileName|Arguments)\s*=|\bCli\s*\.\s*Wrap\s*\("), "AAK-TAINT-CSHARP-001", None),
    (re.compile(
        r"\b(?:File|Directory)\s*\.\s*(?:ReadAll\w*|ReadLines|WriteAll\w*|AppendAll\w*|Delete|Open\w*|Create\w*"
        r"|Copy|Move|Replace|GetFiles|GetDirectories|Enumerate\w*)\s*\("
        r"|\bnew\s+(?:FileStream|StreamReader|StreamWriter)\s*\("
    ), "AAK-TAINT-CSHARP-003", None),
    (re.compile(
        r"\.(?:Get|Post|Put|Delete|Patch)(?:String|ByteArray|Stream|FromJson|AsJson)?Async\s*\("
        r"|\bnew\s+HttpRequestMessage\s*\(|\b(?:Http)?WebRequest\s*\.\s*Create\w*\s*\(|\.Download(?:String|Data|File)\w*\s*\("
    ), "AAK-TAINT-CSHARP-004", None),
    (re.compile(r"\.(?:ExecuteSqlRaw|FromSqlRaw|SqlQueryRaw)\w*\s*\("), "AAK-TAINT-CSHARP-005", None),
    (re.compile(
        r"\bnew\s+(?:Sql|Npgsql|MySql|Sqlite|Oracle|OleDb|Odbc)Command\s*\(|\.CommandText\s*="
        r"|\.(?:Query|Execute)(?:First|Single|Multiple|Scalar|Reader)?(?:OrDefault)?(?:Async)?\s*(?:<[^>]*>)?\s*\("
    ), "AAK-TAINT-CSHARP-005", _BUILT),
    (re.compile(
        r"\bType\s*\.\s*GetType\s*\(|\bAssembly\s*\.\s*(?:Load|LoadFrom|LoadFile|UnsafeLoadFrom)\s*\("
        r"|\bCSharpScript\s*\.\s*(?:EvaluateAsync|RunAsync)\s*\(|Formatter\s*\(\s*\)\s*\.\s*Deserialize\s*\("
    ), "AAK-TAINT-CSHARP-006", None),
]


def _source_files(project_root: Path) -> Iterator[Path]:
    for dirpath, dirnames, filenames in os.walk(project_root):
        dirnames[:] = kept_dirs(dirpath, dirnames, project_root, _SKIP)
        for name in sorted(filenames):
            if name.endswith(".cs"):
                yield Path(dirpath) / name


def _flow_evidence(flow: _taint.Flow, lines: list[str]) -> str:
    entry = flow.entry
    tool = f' tool "{entry.tool}"' if entry.tool else " tool handler"
    names = " -> ".join(flow.via) if flow.via else "its argument"
    hop = f" inside {flow.hop}()" if flow.hop else ""
    code = lines[flow.line - 1].strip()[:120] if 0 < flow.line <= len(lines) else ""
    return (
        f"{_csharp.framework_name(entry.framework)} {entry.shape}{tool} (line {entry.line}) "
        f"passes its argument ({names}) to {flow.sink}{hop} (line {flow.line}): {code} [data flow]"
    )


def _fallback(source: str, rel_path: str) -> list[Finding]:
    st = _patterns.structure(source)
    handlers = _patterns.csharp_handlers(source, st, _INJECTED)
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


def _scan_file(source: str, rel_path: str, path: Path | None = None) -> list[Finding]:
    """One C# file: data flow when the grammar loads, patterns when it does not."""
    if not _csharp.has_marker(source):
        return []
    try:
        flows = _taint.analyse_source(source, "csharp")
    except _taint.TooManyNodes as exc:
        refuse(path, str(exc))
        _taint.note("csharp", False)
        return []
    _taint.note("csharp", flows is not None)
    if flows is not None:
        lines = source.splitlines()
        return [make_finding(flow.rule_id, rel_path, _flow_evidence(flow, lines), flow.line) for flow in flows]
    if _taint.available("csharp"):
        return []
    return _fallback(source, rel_path)


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Scan C# sources for tool arguments that reach dangerous sinks.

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
        findings.extend(_scan_file(source, rel_path, path))
    return findings, scanned
