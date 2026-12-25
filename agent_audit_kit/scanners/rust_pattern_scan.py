"""Rust MCP tool-handler data flow (rmcp) and sink patterns.

A `.rs` file is read only when it holds `#[tool`, `tool_router`,
`ServerHandler` or `rmcp::`: the marks of an rmcp server or of a module
written beside one.

The data-flow arm decides it first (`_taint`, with the `taint` extra's Rust
grammar): an rmcp `#[tool]` method's `Parameters` (and the older
`#[tool(param)]` / `#[tool(aggr)]` parameters), or `request.arguments` in an
`impl ServerHandler`'s `call_tool`, followed to a command (AAK-TAINT-001), a
file path (-003), an outbound URL (-004) or SQL built from the argument (-005),
within the handler or one function the file defines. Its findings end
`[data flow]`.

A file it does not decide (no grammar, or no tool handler it recognises) is
pattern-matched line by line: `std::process::Command::new` or `.arg` given a
`format!` string (AAK-TAINT-001), and a `sql!`, `query!` or `query_as!` macro
given a `format!` string or a concatenation (AAK-TAINT-005). The patterns model
no flow from a source; their findings say which of the two reasons sent the
file there.

No `unsafe` block is reported. Every `unsafe {` in a file that said `mcp` or
`tool` used to be reported as the CRITICAL eval/exec rule, yet Rust has no eval
and an `unsafe` block says nothing about where a tool's input goes. A shell
reached through FFI is reported where it is: `libc::system` or `libc::popen`
given a tool argument.
"""

from __future__ import annotations

import copy
import dataclasses
import re
from pathlib import Path

from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.scanners import _taint
from agent_audit_kit.scanners._helpers import in_skip_dir, make_finding, read_text_refusing, refuse, relative_posix
from agent_audit_kit.scanners._taint import _rust

FALLBACK_TAG = "[pattern match: install agent-audit-kit[taint] for data-flow analysis]"
UNRECOGNISED_TAG = "[pattern match: no tool registration the data-flow check recognises]"

# AAK-TAINT-001 says a tool's input reaches a shell. A pattern finding shows a
# command built from a `format!` string in an rmcp file, not where the string's
# values come from, so it reports one level below the data-flow arm's CRITICAL,
# as the TypeScript arm's pattern findings do.
_SHELL_RULE = "AAK-TAINT-001"
_PATTERN_SHELL_SEVERITY = Severity.HIGH

# ---- Dangerous sink patterns mapped to AAK-TAINT rules ----
#
# Each entry: (compiled regex, rule_id, description). A positive finding
# means "a dangerous sink appears in an rmcp Rust file", NOT "user input
# reaches this sink".

_DANGEROUS_SINKS: list[tuple[re.Pattern[str], str, str]] = [
    # AAK-TAINT-001: std::process::Command with format! (shell injection via string interpolation)
    (
        re.compile(
            r"Command\s*::\s*new\s*\(\s*(?:&\s*)?format!\s*\(",
        ),
        "AAK-TAINT-001",
        "std::process::Command with format! string (shell injection risk)",
    ),
    # Also catch .arg(format!(...)) patterns
    (
        re.compile(
            r"\.arg\s*\(\s*(?:&\s*)?format!\s*\(",
        ),
        "AAK-TAINT-001",
        "Command .arg() with format! string (shell injection risk)",
    ),
    # AAK-TAINT-005: sql!/query! macros without parameterized queries
    # Detects sql!(format!(...)) or query!(&format!(...)) patterns
    (
        re.compile(
            r"\b(?:sql|query|query_as)!\s*\(\s*(?:&\s*)?format!\s*\(",
        ),
        "AAK-TAINT-005",
        "SQL macro with format! string (SQL injection risk)",
    ),
    # Also detect string concatenation in sql!/query! macros
    (
        re.compile(
            r"\b(?:sql|query|query_as)!\s*\(\s*(?:&\s*)?\w+\s*\+",
        ),
        "AAK-TAINT-005",
        "SQL macro with string concatenation (SQL injection risk)",
    ),
]


def _flow_evidence(flow: _taint.Flow, lines: list[str]) -> str:
    entry = flow.entry
    tool = f' tool "{entry.tool}"' if entry.tool else " tool handler"
    names = " -> ".join(flow.via) if flow.via else "its argument"
    hop = f" inside {flow.hop}()" if flow.hop else ""
    code = lines[flow.line - 1].strip()[:120] if 0 < flow.line <= len(lines) else ""
    return (
        f"{_rust.framework_name(entry.framework)} {entry.shape}{tool} (line {entry.line}) "
        f"passes its argument ({names}) to {flow.sink}{hop} (line {flow.line}): {code} [data flow]"
    )


def _patterns(source: str, rel_path: str, tag: str) -> list[Finding]:
    findings: list[Finding] = []
    # One lowered AAK-TAINT-001 finding per file, copied for each line (see
    # typescript_pattern_scan's `_PatternShellFindings`).
    lowered: Finding | None = None
    for line_no, line in enumerate(source.splitlines(), 1):
        # Skip comment-only lines
        stripped = line.lstrip()
        if stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
            continue
        for pattern, rule_id, description in _DANGEROUS_SINKS:
            if not pattern.search(line):
                continue
            evidence = f"{description} (line {line_no}): {line.strip()[:120]} {tag}"
            if rule_id == _SHELL_RULE:
                if lowered is None:
                    lowered = dataclasses.replace(make_finding(rule_id, rel_path, ""), severity=_PATTERN_SHELL_SEVERITY)
                finding = copy.copy(lowered)
                finding.evidence = evidence
                finding.line_number = line_no
                finding.related_locations = []
                findings.append(finding)
            else:
                findings.append(make_finding(rule_id, rel_path, evidence, line_no))
    return findings


def _scan_file(source: str, rel_path: str, path: Path | None = None) -> list[Finding]:
    """One Rust file: data flow for the handlers the engine recognises, sink
    patterns for a marked file it does not decide.

    Args:
        source: The raw source text of the file.
        rel_path: The relative file path for reporting.
        path: The file on disk, which a refusal names.

    Returns:
        A list of findings for the file.
    """
    if not _rust.has_marker(source):
        return []
    try:
        flows = _taint.analyse_source(source, "rust")
    except _taint.TooManyNodes as exc:
        refuse(path, str(exc))
        _taint.note("rust", False)
        return []
    _taint.note("rust", flows is not None)
    if flows is not None:
        lines = source.splitlines()
        return [make_finding(flow.rule_id, rel_path, _flow_evidence(flow, lines), flow.line) for flow in flows]
    return _patterns(source, rel_path, UNRECOGNISED_TAG if _taint.available("rust") else FALLBACK_TAG)


def scan(project_root: Path) -> tuple[list[Finding], set[str]]:
    """Scan Rust (.rs) files for tool arguments that reach dangerous sinks.

    Args:
        project_root: The root directory of the project to scan.

    Returns:
        A tuple of (list of findings, set of scanned file relative paths).
    """
    findings: list[Finding] = []
    scanned_files: set[str] = set()

    for rs_path in project_root.rglob("*.rs"):
        # Skip excluded directories
        if in_skip_dir(rs_path, project_root):
            continue
        if not rs_path.is_file():
            continue

        # Skip large files (> 1 MB)
        try:
            if rs_path.stat().st_size > 1_000_000:
                continue
            source = read_text_refusing(rs_path, 1_000_000, errors="ignore")
        except OSError:
            continue

        rel_path = relative_posix(rs_path, project_root)
        scanned_files.add(rel_path)

        findings.extend(_scan_file(source, rel_path, rs_path))

    return findings, scanned_files
