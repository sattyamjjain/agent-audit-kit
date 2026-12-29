"""PDF compliance report.

When `reportlab` is installed, produces a cleanly-laid-out PDF for one
framework, its findings grouped by control, with a severity summary. When
`reportlab` is not available, falls back to a structured plain-text report with
the same layout (so automation can still pipe it to a PDF converter).

The frameworks and what maps to each control come from `output/frameworks.py`,
the table `aak scan --compliance` reads too, so both commands group a finding
under the same controls.
"""

from __future__ import annotations

import importlib.util
import io
from datetime import datetime, timezone
from pathlib import Path
from typing import IO, Callable, Iterable

from agent_audit_kit._output_file import write_output
from agent_audit_kit import __version__
from agent_audit_kit.models import Finding, ScanResult, Severity
from agent_audit_kit.output.assessment import judged_rules, not_assessed
from agent_audit_kit.output.frameworks import FRAMEWORKS, applicability_lines, group_findings, scope_line


def _group_by_control(result: ScanResult, framework: str) -> dict[str, list[Finding]]:
    """The controls with at least one finding, in table order, `UNMAPPED` last."""
    return {
        control: findings
        for control, findings in group_findings(result.findings, framework).items()
        if findings
    }


def _title(framework: str) -> str:
    entry = FRAMEWORKS.get(framework)
    return entry.title if entry else framework


def _scope(framework: str) -> str:
    """`frameworks.scope_line` for a framework that maps a slice of a control list, else empty."""
    entry = FRAMEWORKS.get(framework)
    return scope_line(entry) if entry else ""


#: Printed above the groups: the per-control counts can add up to more than the
#: findings, because a finding can evidence more than one control.
_MULTI_CONTROL_NOTE = "A finding that evidences more than one control is listed under each."

#: The heading over a framework's `not_evidenced` clauses in the text and the PDF.
_NOT_EVIDENCED_HEADING = "Not evidenced by a scan of files (judge these from the records named)"


#: The heading over the controls the scan could not judge, and the line under it.
_NOT_ASSESSED_HEADING = "Controls not assessed"
_NOT_ASSESSED_NOTE = (
    "No rule mapped to these controls had a file to read in this scan, so the absence of a finding "
    "under one says nothing about it."
)


def _not_assessed(result: ScanResult, framework: str) -> tuple[str, ...]:
    return not_assessed(result, framework, judged_rules(result))


def _not_assessed_text(result: ScanResult, framework: str) -> list[str]:
    controls = _not_assessed(result, framework)
    if not controls:
        return []
    return [_NOT_ASSESSED_HEADING, "-" * 60, _NOT_ASSESSED_NOTE, *(f"- {control}" for control in controls), ""]


def _severity_summary(findings: Iterable) -> str:
    c = {s: 0 for s in Severity}
    for f in findings:
        c[f.severity] = c.get(f.severity, 0) + 1
    return f"CRITICAL={c[Severity.CRITICAL]} HIGH={c[Severity.HIGH]} MEDIUM={c[Severity.MEDIUM]} LOW={c[Severity.LOW]} INFO={c[Severity.INFO]}"


def _applicability(framework: str) -> list[str]:
    entry = FRAMEWORKS.get(framework)
    return applicability_lines(entry) if entry else []


def _text_report(result: ScanResult, framework: str) -> str:
    title = _title(framework)
    lines: list[str] = []
    lines.append(f"agent-audit-kit compliance report — {title}")
    lines.append(f"Generated: {datetime.now(timezone.utc).isoformat()}")
    lines.append(f"Scanner: agent-audit-kit {__version__}")
    lines.append("")
    if _applicability(framework):
        lines.extend([*_applicability(framework), ""])
    if _scope(framework):
        lines.extend([_scope(framework), ""])
    lines.append("Summary")
    lines.append("-" * 60)
    lines.append(_severity_summary(result.findings))
    lines.append(f"Findings: {len(result.findings)} across {result.files_scanned} files")
    lines.append("")
    lines.append("Findings by control")
    lines.append("-" * 60)
    lines.append(_MULTI_CONTROL_NOTE)
    lines.append("")
    for control, fs in _group_by_control(result, framework).items():
        lines.append(f"[{control}]  ({len(fs)} finding{'s' if len(fs) != 1 else ''})")
        for f in fs:
            loc = f.file_path
            if f.line_number:
                loc = f"{f.file_path}:{f.line_number}"
            lines.append(f"  - {f.rule_id} [{f.severity.value.upper()}] {f.title}")
            lines.append(f"    {loc}")
            if f.remediation:
                lines.append(f"    fix: {f.remediation}")
        lines.append("")
    lines.extend(_not_assessed_text(result, framework))
    lines.extend(_not_evidenced_text(framework))
    return "\n".join(lines)


def _not_evidenced(framework: str) -> tuple[tuple[str, str], ...]:
    entry = FRAMEWORKS.get(framework)
    return entry.not_evidenced if entry else ()


def _not_evidenced_text(framework: str) -> list[str]:
    """The clauses no rule judges, after the controls, as `aak scan --compliance` prints them."""
    clauses = _not_evidenced(framework)
    if not clauses:
        return []
    lines = [_NOT_EVIDENCED_HEADING, "-" * 60]
    lines.extend(f"- {clause}: {where}" for clause, where in clauses)
    return lines + [""]


def emit_pdf(result: ScanResult, framework: str, output_path: Path, project_root: Path) -> tuple[bool, str]:
    """Write a PDF report. Returns (ok, message)."""
    buffer = io.BytesIO()
    if not _build_pdf(result, framework, buffer):
        # Fallback: write the text report with a .txt extension and inform caller.
        text_path = output_path.with_suffix(".txt")
        write_output(text_path, _text_report(result, framework), project_root)
        return False, _fallback_message(text_path)
    write_output(output_path, buffer.getvalue(), project_root)
    return True, f"wrote PDF report to {output_path}"


# The install line every message about a missing reportlab gives. The `pdf` extra
# declares it; before that nothing did, and the hint named the bare package.
PDF_EXTRA_INSTALL = "pip install 'agent-audit-kit[pdf]'"


def reportlab_installed() -> bool:
    """Whether reportlab can be imported, found without importing it.

    `aak report --format pdf` asks before it scans, so a run that cannot build the
    PDF it was told to build stops there and writes nothing. A ``None`` entry in
    ``sys.modules``, which is how the tests hide an installed reportlab, reads as
    not installed, as it does for an import.
    """
    try:
        return importlib.util.find_spec("reportlab") is not None
    except (ImportError, ValueError):
        return False


def _fallback_message(text_path: Path) -> str:
    return f"NOTE: wrote the text report to {text_path}; PDF output needs `{PDF_EXTRA_INSTALL}`."


class ReportWriteError(Exception):
    """`emit_pdf_in` did not write its report: ``name`` is the file, and ``reason``,
    the message, says why. A `fix._PartlyWritten` reason means the write failed after
    the open, so the file may hold part of the report; any other left it as it was."""

    def __init__(self, name: str, reason: str) -> None:
        super().__init__(reason)
        self.name = name
        self.reason = reason


def emit_pdf_in(result: ScanResult, framework: str, directory: Path) -> tuple[bool, str]:
    """Write the report `emit_pdf` writes, as ``aak-compliance-<framework>.pdf`` in
    ``directory``, or its text fallback as the same name ending in ``.txt``. Returns
    what `emit_pdf` returns.

    `aak report` writes there when no ``--output`` names a path, so whatever the
    current directory holds under that name decides where the bytes go: reportlab,
    which opens the path itself, and the fallback's `Path.write_text` followed a link
    out of the directory, created the file behind a dangling one, and blocked forever
    on a FIFO. The PDF is built in memory and the text as a string, and each is
    written through `fix._write_inside_project` with ``directory`` as the project.
    The document is the one `emit_pdf` writes at a path; only reportlab's
    CreationDate, ModDate and ID differ from one build to the next.

    Raises:
        ReportWriteError: the file is a link, a FIFO or anything else
            `fix._write_refusal` refuses, or could not be written.
    """
    from agent_audit_kit.fix import _as_written, _write_inside_project

    pdf = Path(f"aak-compliance-{framework}.pdf")
    buffer = io.BytesIO()
    if _build_pdf(result, framework, buffer):
        name, data, written = pdf, buffer.getvalue(), (True, f"wrote PDF report to {pdf}")
    else:
        name = pdf.with_suffix(".txt")
        data, written = _as_written(_text_report(result, framework)), (False, _fallback_message(name))
    refused = _write_inside_project(directory / name, data, directory)
    if refused is not None:
        raise ReportWriteError(str(name), refused)
    return written


def _build_pdf(result: ScanResult, framework: str, target: str | IO[bytes]) -> bool:
    """Build the report into ``target``, a path or a binary file, or return False when
    reportlab is not installed."""
    try:
        from reportlab.lib.pagesizes import letter
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import inch
        from reportlab.platypus import (
            SimpleDocTemplate,
            Paragraph,
            Spacer,
            Table,
            TableStyle,
        )
        from reportlab.lib import colors
    except ImportError:
        return False

    doc = SimpleDocTemplate(target, pagesize=letter, title="AAK Compliance Report")
    story = []
    styles = getSampleStyleSheet()
    body_style = ParagraphStyle(
        "aak-body", parent=styles["BodyText"], fontName="Helvetica", fontSize=9, leading=11
    )
    title = _title(framework)
    story.append(Paragraph("<b>agent-audit-kit compliance report</b>", styles["Title"]))
    story.append(Paragraph(title, styles["Heading2"]))
    story.append(Paragraph(f"Generated: {datetime.now(timezone.utc).isoformat()}", body_style))
    story.append(Paragraph(f"Scanner: agent-audit-kit {__version__}", body_style))
    for line in _applicability(framework):
        from xml.sax.saxutils import escape as _escape_line

        story.append(Paragraph(_escape_line(line), body_style))
    if _scope(framework):
        from xml.sax.saxutils import escape as _escape

        story.append(Spacer(1, 0.1 * inch))
        story.append(Paragraph(_escape(_scope(framework)), body_style))
    story.append(Spacer(1, 0.25 * inch))

    story.append(Paragraph("<b>Severity summary</b>", styles["Heading3"]))
    story.append(Paragraph(_severity_summary(result.findings), body_style))
    story.append(Paragraph(
        f"{len(result.findings)} findings across {result.files_scanned} files.",
        body_style,
    ))
    story.append(Paragraph(_MULTI_CONTROL_NOTE, body_style))
    story.append(Spacer(1, 0.2 * inch))

    for control, fs in _group_by_control(result, framework).items():
        story.append(Paragraph(f"<b>{control}</b> — {len(fs)} finding(s)", styles["Heading3"]))
        rows = [["Rule", "Severity", "Location", "Title"]]
        for f in fs:
            loc = f"{f.file_path}:{f.line_number}" if f.line_number else f.file_path
            rows.append([f.rule_id, f.severity.value.upper(), loc, f.title])
        tbl = Table(rows, colWidths=[1.2 * inch, 0.8 * inch, 2.2 * inch, 2.3 * inch])
        tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
                    ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
                    ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.whitesmoke]),
                ]
            )
        )
        story.append(tbl)
        story.append(Spacer(1, 0.15 * inch))

    unread = _not_assessed(result, framework)
    if unread:
        from xml.sax.saxutils import escape as _esc

        story.append(Paragraph(f"<b>{_NOT_ASSESSED_HEADING}</b>", styles["Heading3"]))
        story.append(Paragraph(_NOT_ASSESSED_NOTE, body_style))
        story.extend(Paragraph(_esc(control), body_style) for control in unread)
        story.append(Spacer(1, 0.15 * inch))

    clauses = _not_evidenced(framework)
    if clauses:
        from xml.sax.saxutils import escape

        story.append(Paragraph(f"<b>{_NOT_EVIDENCED_HEADING}</b>", styles["Heading3"]))
        story.extend(Paragraph(f"<b>{escape(clause)}</b>: {escape(where)}", body_style) for clause, where in clauses)

    doc.build(story)
    return True


# How a source key in `results.json`'s `corpus_sources` is named in the report.
_CORPUS_SOURCE_LABELS = {
    "crawl": "crawled from GitHub",
    "registry": "from the official MCP Registry",
}


def _corpus_sources(results: dict) -> str:
    """`corpus_sources` as prose (`664 crawled from GitHub, 1,639 from the official MCP
    Registry`), never a Python dict; empty when the results carry none."""
    sources = results.get("corpus_sources")
    if not isinstance(sources, dict) or not sources:
        return ""
    return ", ".join(
        f"{count:,} {_CORPUS_SOURCE_LABELS.get(name, name)}" if isinstance(count, int) else f"{count} {name}"
        for name, count in sources.items()
    )


def _report_meta(results: dict, report_version: str | None, scan_date: str | None) -> tuple[str, str]:
    """The subtitle and the corpus line. A field the caller does not know is left out
    rather than printed as `?`; `results.json` holds no scan date, REPORT.md does."""
    n = results["distinct_configs_scanned"]
    subtitle = (f"Report version {report_version} · " if report_version else "") + "AgentAuditKit, offline and deterministic"
    sources = _corpus_sources(results)
    corpus = f"Corpus: {n:,} distinct public MCP server configs" + (f" ({sources})" if sources else "")
    return subtitle, (f"Scan date: {scan_date} · " if scan_date else "") + corpus


def _number(value: object) -> str:
    return f"{value:,}" if isinstance(value, int) else str(value)


def _report_text(results: dict, report_version: str | None = None, scan_date: str | None = None) -> str:
    """Plain-text fallback for the State-of-MCP aggregate report."""
    subtitle, corpus = _report_meta(results, report_version, scan_date)
    lines = [
        "The State of MCP Security, 2026",
        subtitle,
        corpus,
        "",
        "Top findings (% of corpus):",
    ]
    for t in results.get("top_misconfigurations", []):
        lines.append(f"  {t['config_pct']:>5}%  {t['rule_id']} [{t['severity']}] — {t['title']}")
    return "\n".join(lines) + "\n"


def _breakable_rule_id(rule_id: str, fits: Callable[[str], bool]) -> str:
    """A rule id as Paragraph markup that fits its column: whole when `fits` says so, else
    broken after the hyphen nearest its middle (`AAK-MCP-STDIO-<br/>LAUNCHER-INJECT-001`),
    so a long id wraps at a word boundary instead of running into the next column."""
    from xml.sax.saxutils import escape

    hyphens = [i for i, c in enumerate(rule_id) if c == "-"]
    if fits(rule_id) or not hyphens:
        return escape(rule_id)
    cut = min(hyphens, key=lambda i: abs(i + 1 - len(rule_id) / 2)) + 1
    return escape(rule_id[:cut]) + "<br/>" + escape(rule_id[cut:])


def emit_report_pdf(
    results: dict,
    output_path: Path,
    report_version: str | None = None,
    scan_date: str | None = None,
) -> tuple[bool, str]:
    """Render the State-of-MCP aggregate (`results.json`) as a human PDF.

    Reuses the same reportlab primitives as `emit_pdf`; falls back to a .txt when
    reportlab is missing. This is the credibility artifact — the "% of public MCP
    servers fail X" report — not a per-scan compliance pack.

    Args:
        results: The parsed `results.json`.
        output_path: Where the PDF goes.
        report_version: The report's version (REPORT.md's header), printed in the
            subtitle; the tool version at render time says nothing about the numbers.
        scan_date: The corpus scan date (REPORT.md's header); `results.json` has none.
    """
    try:
        from reportlab.lib import colors
        from reportlab.lib.enums import TA_RIGHT
        from reportlab.lib.pagesizes import letter
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import inch
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
        from reportlab.pdfbase.pdfmetrics import stringWidth
    except ImportError:
        text_path = output_path.with_suffix(".txt")
        text_path.write_text(_report_text(results, report_version, scan_date), encoding="utf-8")
        return False, f"reportlab not installed; wrote plain-text fallback to {text_path}."
    from xml.sax.saxutils import escape

    doc = SimpleDocTemplate(str(output_path), pagesize=letter, title="State of MCP Security 2026")
    styles = getSampleStyleSheet()
    body = ParagraphStyle("aak-body", parent=styles["BodyText"], fontName="Helvetica", fontSize=9, leading=12)
    cell = ParagraphStyle("aak-cell", parent=body, fontSize=7, leading=8.5)
    head = ParagraphStyle("aak-head", parent=cell, fontName="Helvetica-Bold")
    cell_num = ParagraphStyle("aak-cell-num", parent=cell, alignment=TA_RIGHT)
    head_num = ParagraphStyle("aak-head-num", parent=head, alignment=TA_RIGHT)
    n = results["distinct_configs_scanned"]
    subtitle, corpus = _report_meta(results, report_version, scan_date)
    story = [
        Paragraph("<b>The State of MCP Security, 2026</b>", styles["Title"]),
        Paragraph(escape(subtitle), styles["Heading3"]),
        Paragraph(escape(corpus), body),
        Spacer(1, 0.2 * inch),
        Paragraph("<b>Headline findings — % of public MCP server configs</b>", styles["Heading2"]),
    ]
    # The frame is 6.5 in wide on letter paper. The rule column fits the longest id now in
    # the report at 7 pt; Finding takes the rest and wraps.
    widths = [2.1 * inch, 0.7 * inch, 0.75 * inch, 0.6 * inch, 2.35 * inch]
    padding = 6  # reportlab's default left and right cell padding, in points

    def fits(text: str) -> bool:
        return stringWidth(text, cell.fontName, cell.fontSize) <= widths[0] - 2 * padding

    rows = [[Paragraph("Rule", head), Paragraph("Severity", head), Paragraph("% of corpus", head_num),
             Paragraph("Configs", head_num), Paragraph("Finding", head)]]
    for t in results.get("top_misconfigurations", []):
        rows.append([
            Paragraph(_breakable_rule_id(t["rule_id"], fits), cell),
            Paragraph(escape(str(t["severity"]).upper()), cell),
            Paragraph(f"{t['config_pct']}%", cell_num),
            Paragraph(_number(t["configs"]), cell_num),
            Paragraph(escape(str(t["title"])), cell),
        ])
    tbl = Table(rows, colWidths=widths, repeatRows=1)
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.whitesmoke]),
    ]))
    story.append(tbl)
    story.append(Spacer(1, 0.2 * inch))

    ap = results.get("auth_profile_2026_07_28", {})
    na = ap.get("no_authentication", {})
    inline = ap.get("remote_inline_credential", {})
    story.append(Paragraph("<b>Authentication posture (2026-07-28 profile)</b>", styles["Heading2"]))
    story.append(Paragraph(
        "No credential or recognised auth header for a remote server, read from the config alone: "
        f"{_number(na.get('n'))} of {n:,} ({na.get('pct')}%). "
        f"RFC 9728 PRM discovery: {_number(ap.get('rfc9728_prm_discovery', {}).get('n'))} of {n:,}. "
        f"Remote configs with a credential field in the config: {_number(inline.get('n'))} of "
        f"{_number(inline.get('denominator'))} ({inline.get('pct')}%), a literal or an env-var "
        "reference alike.",
        body,
    ))
    story.append(Spacer(1, 0.15 * inch))
    story.append(Paragraph(
        "Reproduce (offline, deterministic): <font face='Courier'>make report</font>. "
        "Full narrative and method: research/state-of-mcp-2026/REPORT.md.",
        body,
    ))
    doc.build(story)
    return True, f"wrote State-of-MCP report PDF to {output_path}"
