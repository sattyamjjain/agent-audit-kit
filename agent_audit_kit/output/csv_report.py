"""The CSV report (`aak scan --format csv`), one row per finding, for triage in a spreadsheet.

Named `csv_report`, not `csv`, so it never shadows the standard library's module
for a tool that puts this directory on its path.

The columns are fixed (`COLUMNS`); a later column is only ever appended. Open
findings come first, worst first, then the suppressed findings at or above the
floor with `suppressed` set to `true` and what accepted each. Lists (CVEs, OWASP
and framework ids) are joined with `;`. `fingerprint` is the SARIF result's
`primaryLocationLineHash` and the JSON report's `fingerprint`, so a row can be
matched to the alert and to a waiver.

Evidence is text from the scanned repository, and a spreadsheet runs a cell that
starts with `=`, `+`, `-` or `@` as a formula. Every cell whose first character,
or first character after leading spaces, is one of those, a full-width form of
one, a tab, a carriage return or a line feed gets a leading `'`, which a
spreadsheet shows and does not run. A value that really starts with `-`
(`--api-key ***`) therefore shows the quote too.

The table stays rectangular, so the counts a report would print as a note (how
many findings a severity floor or the advisory tier left out) are not in it: the
JSON report's `summary` carries them, and `aak scan` prints the advisory count on
stderr when CSV is the main report.
"""

from __future__ import annotations

import csv
import io
from pathlib import Path

from agent_audit_kit.models import Finding, ScanResult, Severity
from agent_audit_kit.output._common import (
    help_uri,
    original_severity,
    partial_fingerprint,
    reported,
    rule_title,
    suppressed_shown,
    suppression_reason,
)
from agent_audit_kit.sarif.fingerprints import LineCache

__all__ = ["COLUMNS", "FORMULA_TRIGGERS", "format_results", "neutralise"]

#: The header row, in order.
COLUMNS: tuple[str, ...] = (
    "severity", "rule_id", "title", "category", "file_path", "line", "evidence", "remediation", "help_uri",
    "cve_references", "owasp_mcp", "owasp_agentic", "owasp_ast", "fingerprint", "original_severity",
    "suppressed", "suppression_reason", "suppression_expires",
    "atlas", "owasp_llm", "cosai_mcp", "nist_ai_600_1", "maestro",
)

#: A cell starting with one of these is a formula, or starts one, in Excel,
#: LibreOffice Calc or Google Sheets (OWASP's CSV injection list, plus line feed
#: and the full-width forms of the four operators).
FORMULA_TRIGGERS = frozenset("=+-@\t\r\n＝＋－＠")

_OPERATORS = frozenset("=+-@＝＋－＠")


def neutralise(cell: str) -> str:
    """`cell` with a leading `'` when a spreadsheet would read it as a formula."""
    if not cell:
        return cell
    if cell[0] in FORMULA_TRIGGERS or cell.lstrip(" ")[:1] in _OPERATORS:
        return "'" + cell
    return cell


def _row(finding: Finding, line_cache: LineCache) -> list[str]:
    s = finding.suppression
    accepted = s is not None and s.status == "accepted"
    values = [
        finding.severity.value,
        finding.rule_id,
        rule_title(finding),
        finding.category.value,
        finding.file_path,
        str(finding.line_number or ""),
        finding.evidence,
        finding.remediation,
        help_uri(finding.rule_id) or "",
        ";".join(finding.cve_references),
        ";".join(finding.owasp_mcp_references),
        ";".join(finding.owasp_agentic_references),
        ";".join(finding.owasp_ast_references),
        partial_fingerprint(finding, line_cache),
        original_severity(finding),
        "true" if accepted else "false",
        suppression_reason(s) if s is not None else "",
        s.expires if s is not None else "",
        ";".join(finding.atlas_references),
        ";".join(finding.owasp_llm_references),
        ";".join(finding.cosai_mcp_references),
        ";".join(finding.nist_ai_600_1_references),
        ";".join(finding.maestro_references),
    ]
    return [neutralise(v) for v in values]


def format_results(
    result: ScanResult,
    min_severity: Severity = Severity.LOW,
    *,
    project_root: Path | None = None,
    line_cache: LineCache | None = None,
) -> str:
    """`result` as CSV text: the header, the open findings, then the suppressed ones.

    Args:
        result: The scan.
        min_severity: Findings below it are left out (a run's incomplete
            records never are).
        project_root: Where each finding's line is read for its fingerprint.
        line_cache: The run's `LineCache`; one is made from `project_root`
            when None.
    """
    cache = line_cache if line_cache is not None else LineCache(project_root)
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(COLUMNS)
    for finding in reported(result, min_severity) + suppressed_shown(result, min_severity):
        writer.writerow(_row(finding, cache))
    return out.getvalue()
