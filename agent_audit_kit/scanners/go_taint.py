"""Go MCP tool-handler data flow (AAK-TAINT-GO-001, -003, -004, -005).

The data-flow arm (`_taint`, with the `taint` extra's Go grammar) reads a file
that registers a tool with mcp-go (`s.AddTool`) or the MCP Go SDK
(`mcp.AddTool`, `server.AddTool`) and reports a sink only when the handler's
arguments reach it, within the handler or one function the file defines. Its
findings end `[data flow]`.

There is no pattern arm: without the grammar a Go handler is not analysed, and
the scan says so (`ScanResult.analysis["go"]["status"] == "not-analysed"`, and
a console NOTE when a file registers tools). The four rules ship held out of
gating (`rules/gating.HELD`) until `benchmarks/taint_polyglot/RESULTS.md`
publishes their precision.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

from agent_audit_kit.models import Finding
from agent_audit_kit.scanners import _taint
from agent_audit_kit.scanners._helpers import kept_dirs, make_finding, read_text_refusing, refuse, relative_posix
from agent_audit_kit.scanners._taint import _go

_MAX_BYTES = 1_000_000


def _source_files(project_root: Path) -> Iterator[Path]:
    for dirpath, dirnames, filenames in os.walk(project_root):
        dirnames[:] = kept_dirs(dirpath, dirnames, project_root)
        for name in sorted(filenames):
            if name.endswith(".go"):
                yield Path(dirpath) / name


def _flow_evidence(flow: _taint.Flow, lines: list[str]) -> str:
    entry = flow.entry
    tool = f' tool "{entry.tool}"' if entry.tool else " tool handler"
    names = " -> ".join(flow.via) if flow.via else "its argument"
    hop = f" inside {flow.hop}()" if flow.hop else ""
    code = lines[flow.line - 1].strip()[:120] if 0 < flow.line <= len(lines) else ""
    return (
        f"{_go.framework_name(entry.framework)} {entry.shape}{tool} (line {entry.line}) "
        f"passes its argument ({names}) to {flow.sink}{hop} (line {flow.line}): {code} [data flow]"
    )


def _scan_file(source: str, rel_path: str, path: Path | None = None) -> list[Finding]:
    """One Go file: data flow when the grammar loads, nothing when it does not."""
    if not _go.has_marker(source):
        return []
    try:
        flows = _taint.analyse_source(source, "go")
    except _taint.TooManyNodes as exc:
        refuse(path, str(exc))
        _taint.note("go", False)
        return []
    _taint.note("go", flows is not None)
    if not flows:
        return []
    lines = source.splitlines()
    return [make_finding(flow.rule_id, rel_path, _flow_evidence(flow, lines), flow.line) for flow in flows]


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Scan Go sources for MCP tool arguments that reach dangerous sinks.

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
