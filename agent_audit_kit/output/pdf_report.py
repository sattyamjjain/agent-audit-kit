"""Auditor-ready PDF compliance report.

When `reportlab` is installed, produces a cleanly-laid-out PDF grouped by
framework (EU AI Act / SOC 2 / ISO 27001 / HIPAA / NIST AI RMF) with a
findings-to-control mapping and severity summary. When `reportlab` is
not available, falls back to a structured plain-text report with the
same layout (so automation can still pipe it to a PDF converter).

Intended primarily for EU AI Act Article 15 evidence packs. Built-in
framework mappings cover: eu-ai-act, soc2, iso27001, hipaa, nist-ai-rmf.
"""

from __future__ import annotations

import importlib.util
import io
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import IO, Callable, Iterable

from agent_audit_kit import __version__
from agent_audit_kit.models import ScanResult, Severity


_FRAMEWORK_TITLES = {
    "eu-ai-act": "EU AI Act — Article 15 Cybersecurity & Robustness",
    "eu-ai-act-art55": "EU AI Act — Article 55 GPAI Systemic Risk Obligations",
    "soc2": "SOC 2 — Trust Services Criteria (CC6, CC7, CC8)",
    "iso27001": "ISO/IEC 27001:2022 — Information Security Management",
    "iso42001": "ISO/IEC 42001:2023 — AI Management System",
    "hipaa": "HIPAA Security Rule — Technical Safeguards",
    "nist-ai-rmf": "NIST AI RMF 1.0 — GOVERN, MAP, MEASURE, MANAGE",
    "nsa-mcp-csi-2026": "NSA MCP Security CSI — U/OO/6030316-26 (May 2026)",
    "singapore-agentic": "Singapore Agentic AI Governance Framework (Jan 2026)",
    "india-dpdp": "India Digital Personal Data Protection Act 2023",
    "alabama-dppa": "Alabama Personal Data Protection Act (HB 351, 2026)",
    "tennessee-sb1580": "Tennessee SB 1580 — Health Care AI (PRA)",
    "colorado-admt": "Colorado SB 26-189 — Automated Decision-Making Technology (eff. 2027-01-01)",
    "eu-ai-act-art50": "EU AI Act — Article 50 Transparency Obligations (in force 2026-08-02)",
}

# Coarse mapping from AAK categories to framework control families.
_CATEGORY_TO_CONTROL = {
    "eu-ai-act": {
        "mcp-config": "Art. 15(1) Accuracy, Robustness, Cybersecurity",
        "hook-injection": "Art. 15(5) Resilience against unauthorized interference",
        "trust-boundary": "Art. 15(4) Adversarial inputs and data poisoning",
        "secret-exposure": "Art. 15(1) Confidentiality controls",
        "supply-chain": "Art. 15(3) Dependency integrity",
        "agent-config": "Art. 15(2) Appropriate technical solutions",
        "tool-poisoning": "Art. 15(5) Adversarial control",
        "taint-analysis": "Art. 15(2) Input validation",
        "transport-security": "Art. 15(1) Cybersecurity",
        "a2a-protocol": "Art. 15(1) Inter-agent security",
        "legal-compliance": "Art. 15(1) Regulatory mapping",
    },
    "soc2": {
        "mcp-config": "CC6.1 Logical Access",
        "hook-injection": "CC7.2 System Monitoring",
        "trust-boundary": "CC6.1 Logical Access",
        "secret-exposure": "CC6.1 Logical Access",
        "supply-chain": "CC8.1 Change Management",
        "agent-config": "CC6.1 Logical Access",
        "tool-poisoning": "CC7.2 System Monitoring",
        "taint-analysis": "CC8.1 Change Management",
        "transport-security": "CC6.7 Transmission",
        "a2a-protocol": "CC6.6 Logical Access Boundaries",
        "legal-compliance": "CC1.3 Governance",
    },
    "iso27001": {
        "mcp-config": "A.5.15 Access control",
        "hook-injection": "A.8.25 Secure development lifecycle",
        "trust-boundary": "A.5.15 Access control",
        "secret-exposure": "A.5.17 Authentication information",
        "supply-chain": "A.5.21 Supply chain",
        "agent-config": "A.8.9 Configuration management",
        "tool-poisoning": "A.8.26 Application security requirements",
        "taint-analysis": "A.8.28 Secure coding",
        "transport-security": "A.8.20 Networks security",
        "a2a-protocol": "A.8.21 Security of network services",
        "legal-compliance": "ISO 42001 clause 9.2 AI audit",
    },
    "hipaa": {
        "mcp-config": "§164.312(a) Access Control",
        "hook-injection": "§164.308(a)(5) Security Awareness",
        "trust-boundary": "§164.312(a) Access Control",
        "secret-exposure": "§164.312(d) Person / Entity Authentication",
        "supply-chain": "§164.308(b) Business Associate Agreements",
        "agent-config": "§164.308(a)(1) Security Management Process",
        "tool-poisoning": "§164.308(a)(1) Security Management",
        "taint-analysis": "§164.312(c) Integrity",
        "transport-security": "§164.312(e) Transmission Security",
        "a2a-protocol": "§164.312(e) Transmission Security",
        "legal-compliance": "§164.316 Documentation",
    },
    "nist-ai-rmf": {
        "mcp-config": "MEASURE 2.6 Security",
        "hook-injection": "MANAGE 2.2 Incident response",
        "trust-boundary": "MAP 3.4 Trust boundary analysis",
        "secret-exposure": "MEASURE 2.6 Security",
        "supply-chain": "MAP 4.1 Third-party risks",
        "agent-config": "GOVERN 1.3 Roles & responsibilities",
        "tool-poisoning": "MANAGE 2.2 Incident response",
        "taint-analysis": "MEASURE 2.8 Validity & Reliability",
        "transport-security": "MEASURE 2.6 Security",
        "a2a-protocol": "MAP 3.4 Trust boundary analysis",
        "legal-compliance": "GOVERN 6.1 Policy alignment",
    },
    "eu-ai-act-art55": {
        "mcp-config": "Art. 55(1)(a) Model evaluation obligation",
        "hook-injection": "Art. 55(1)(b) Systemic-risk mitigation",
        "trust-boundary": "Art. 55(1)(c) Adversarial testing",
        "secret-exposure": "Art. 55(1)(d) Serious incident reporting",
        "supply-chain": "Art. 55(1)(b) Systemic-risk mitigation (supply chain)",
        "agent-config": "Art. 55(1)(a) Model evaluation obligation",
        "tool-poisoning": "Art. 55(1)(b) Systemic-risk mitigation",
        "taint-analysis": "Art. 55(1)(c) Adversarial testing",
        "transport-security": "Art. 55(1)(d) Cybersecurity protection",
        "a2a-protocol": "Art. 55(1)(d) Cybersecurity protection",
        "legal-compliance": "Art. 55(1)(d) Documentation obligation",
    },
    "iso42001": {
        "mcp-config": "A.6.2.3 AI system operational controls",
        "hook-injection": "A.8.3 Data quality and integrity",
        "trust-boundary": "A.6.2.4 AI system boundaries",
        "secret-exposure": "A.7.4 Data handling",
        "supply-chain": "A.10 Third-party relationships",
        "agent-config": "A.6.2.2 AI system resources",
        "tool-poisoning": "A.8.2 Data for AI",
        "taint-analysis": "A.6.2.6 AI verification",
        "transport-security": "A.6.2.3 AI system operational controls",
        "a2a-protocol": "A.10.1 Supplier AI agreements",
        "legal-compliance": "A.5.1 Leadership & governance",
    },
    # NSA AISC Cybersecurity Information Sheet — U/OO/6030316-26 / PP-26-1834.
    # Category → recommendation section heading (verbatim from the CSI body,
    # pp.10-14). Verified against the source PDF (Wayback snapshot
    # 20260520161722). Used by the PDF / text report's "Findings by control"
    # grouping; the full per-control rule mapping lives in
    # agent_audit_kit/output/compliance.py:FRAMEWORKS["nsa-mcp-csi-2026"].
    "nsa-mcp-csi-2026": {
        "mcp-config": "Scan local network for open or vulnerable MCP servers (p.14)",
        "hook-injection": "Constrain and sandbox tool execution (p.11)",
        "trust-boundary": "Design for boundaries (p.10)",
        "secret-exposure": "Sign and verify MCP messages (p.12)",
        "supply-chain": "Choose supported MCP projects when possible (p.10)",
        "agent-config": "Instrument for logging and detection (p.13)",
        "tool-poisoning": "Filter and monitor output pipelines and chained execution (p.12)",
        "taint-analysis": "Validate parameters (p.11)",
        "transport-security": "Sign and verify MCP messages (p.12)",
        "a2a-protocol": "Design for boundaries (p.10)",
        "legal-compliance": "Track and patch MCP related vulnerabilities (p.13)",
    },
    "singapore-agentic": {
        "mcp-config": "Pillar 3 — Safe & Secure Deployment",
        "hook-injection": "Pillar 3 — Safe & Secure Deployment",
        "trust-boundary": "Pillar 2 — Trustworthy AI Development",
        "secret-exposure": "Pillar 3 — Safe & Secure Deployment",
        "supply-chain": "Pillar 4 — Third-Party Ecosystem",
        "agent-config": "Pillar 1 — Internal Governance",
        "tool-poisoning": "Pillar 3 — Safe & Secure Deployment",
        "taint-analysis": "Pillar 2 — Trustworthy AI Development",
        "transport-security": "Pillar 3 — Safe & Secure Deployment",
        "a2a-protocol": "Pillar 4 — Third-Party Ecosystem",
        "legal-compliance": "Pillar 1 — Internal Governance",
    },
    "india-dpdp": {
        "mcp-config": "s.8(4) Reasonable security safeguards",
        "hook-injection": "s.8(5) Data breach notification",
        "trust-boundary": "s.8(4) Reasonable security safeguards",
        "secret-exposure": "s.8(5) Data breach notification",
        "supply-chain": "s.8(7) Processor obligations",
        "agent-config": "s.6 Notice & consent",
        "tool-poisoning": "s.8(4) Reasonable security safeguards",
        "taint-analysis": "s.8(3) Accuracy of processing",
        "transport-security": "s.8(4) Reasonable security safeguards",
        "a2a-protocol": "s.8(7) Processor obligations",
        "legal-compliance": "s.5 DPDP Rules 2023 alignment",
    },
    # EU AI Act Article 50. Paragraph numbers read from the consolidated article
    # on 2026-09-12: https://artificialintelligenceact.eu/article/50/
    # In force since 2026-08-02 — unlike the Article 15 rows above, which the AI
    # Omnibus deferred to 2027-12-02 (Annex III) and 2028-08-02 (Annex I).
    # Every row is evidence toward a duty. Art. 50(1) exempts what is "obvious
    # from context to a reasonably informed person", and 50(2) and 50(4) exempt
    # assistive editing and artistic or editorially-reviewed work; none of those
    # can be settled by reading a repository.
    "eu-ai-act-art50": {
        "mcp-config": "Art. 50(5) Clear and distinguishable, at first interaction",
        "hook-injection": "Art. 50(1) Disclosure integrity: the notice a hook must not suppress",
        "trust-boundary": "Art. 50(1) Informing the natural person interacting with the system",
        "secret-exposure": "Art. 50(2) Provenance marking integrity (a marking signed with a leaked key proves nothing)",
        "supply-chain": "Art. 50(2) Machine-readable marking across generation dependencies",
        "agent-config": "Art. 50(1) System designed so the person is informed",
        "tool-poisoning": "Art. 50(4) Disclosure that content is artificially generated or manipulated",
        "taint-analysis": "Art. 50(2) Marking survives the transformation path to the output",
        # No paragraph cited. Article 50 governs what is disclosed to a person,
        # not how bytes move; the transport-security findings under it are
        # supporting evidence for the integrity of a disclosure, not evidence of
        # a transparency duty in their own right.
        "transport-security": "Supporting evidence only (no Art. 50 paragraph governs transport)",
        "a2a-protocol": "Art. 50(1) Disclosure obligation is not discharged by an upstream agent",
        "legal-compliance": "Art. 50(1)-(2), (4)-(5) Transparency; 50(3) emotion recognition is not evidenced by this scanner",
    },
    # Colorado SB 26-189, C.R.S. part 17 of article 1 of title 6. Section numbers
    # read from the signed act on 2026-09-12:
    # https://leg.colorado.gov/bill_files/116489/download
    # Every row below is EVIDENCE TOWARD a duty. None of them is a determination
    # that the duty attaches: 6-1-1702 binds the developer of a "covered ADMT",
    # which 6-1-1701(5) defines as an ADMT "USED TO MATERIALLY INFLUENCE A
    # CONSEQUENTIAL DECISION", and an MCP configuration scan does not establish
    # that a project is one. Rows that the scanner cannot evidence at all say so
    # rather than printing a control number.
    "colorado-admt": {
        "mcp-config": "6-1-1702(1)(d) Instructions for appropriate use and monitoring",
        "hook-injection": "6-1-1702(2)(a) Notice of material updates and substantial modifications",
        "trust-boundary": "6-1-1702(1)(c) Known limitations, risks, and circumstances of non-use",
        "secret-exposure": "6-1-1702(1)(b) Categories of data, including personal data, used to train",
        "supply-chain": "6-1-1702(4) Three-year retention: system version identifiers and changelogs",
        "agent-config": "6-1-1702(1)(a) Intended uses and known harmful or inappropriate uses",
        "tool-poisoning": "6-1-1702(2)(a) Notice of changes to intended use, limitations, or risk mitigation",
        "taint-analysis": "6-1-1702(1)(c) Known limitations, risks, and circumstances of non-use",
        "transport-security": "6-1-1702(1)(e) Information the deployer needs to satisfy 6-1-1704",
        # No subsection cited on purpose. 6-1-1703 is the deployer's retention
        # duty and 6-1-1705 the consumer's human-review right; neither binds the
        # developer, and nothing in 6-1-1702 maps onto agent-to-agent transport.
        # A number here would be a citation to a duty this row does not evidence.
        "a2a-protocol": "Developer-to-deployer handoff (no developer subsection in 6-1-1702 governs this)",
        "legal-compliance": "6-1-1702(1)(a)-(d) Developer documentation; 6-1-1702(4) three-year record retention",
    },
    "alabama-dppa": {
        # HB 351 sections. Alabama's structure follows the VCDPA/CCPA lineage.
        "mcp-config": "§3(b) Reasonable data-security practices",
        "hook-injection": "§5 Security incident response",
        "trust-boundary": "§3(b) Reasonable data-security practices",
        "secret-exposure": "§4 Sensitive data additional protections",
        "supply-chain": "§6 Processor contracts",
        "agent-config": "§3(a) Controller obligations",
        "tool-poisoning": "§3(b) Reasonable data-security practices",
        "taint-analysis": "§3(b) Reasonable data-security practices",
        "transport-security": "§3(b) Reasonable data-security practices",
        "a2a-protocol": "§6 Processor contracts",
        "legal-compliance": "§2 Privacy-notice content; §10 45-day cure",
    },
    "tennessee-sb1580": {
        # Very narrow law; mapping reflects that the whole control set folds
        # into "don't represent AI as a mental-health professional".
        "mcp-config": "Prohibition §1 — no mental-health-professional representation",
        "hook-injection": "Prohibition §1 — no mental-health-professional representation",
        "trust-boundary": "Prohibition §1 — no mental-health-professional representation",
        "secret-exposure": "TCPA §47-18-104 unfair-or-deceptive practice",
        "supply-chain": "Prohibition §1 applied to 3rd-party agents",
        "agent-config": "Prohibition §1 — no mental-health-professional representation",
        "tool-poisoning": "Prohibition §1 — no mental-health-professional representation",
        "taint-analysis": "Prohibition §1 — no mental-health-professional representation",
        "transport-security": "TCPA §47-18-104 unfair-or-deceptive practice",
        "a2a-protocol": "Prohibition §1 — no mental-health-professional representation",
        "legal-compliance": "TCPA §47-18-109 private right of action ($5,000/violation)",
    },
}


def _group_by_control(result: ScanResult, framework: str) -> dict[str, list]:
    mapping = _CATEGORY_TO_CONTROL.get(framework, {})
    grouped: dict[str, list] = defaultdict(list)
    for finding in result.findings:
        control = mapping.get(finding.category.value, "Unmapped")
        grouped[control].append(finding)
    return grouped


def _severity_summary(findings: Iterable) -> str:
    c = {s: 0 for s in Severity}
    for f in findings:
        c[f.severity] = c.get(f.severity, 0) + 1
    return f"CRITICAL={c[Severity.CRITICAL]} HIGH={c[Severity.HIGH]} MEDIUM={c[Severity.MEDIUM]} LOW={c[Severity.LOW]} INFO={c[Severity.INFO]}"


def _text_report(result: ScanResult, framework: str) -> str:
    title = _FRAMEWORK_TITLES.get(framework, framework)
    lines: list[str] = []
    lines.append(f"agent-audit-kit compliance report — {title}")
    lines.append(f"Generated: {datetime.now(timezone.utc).isoformat()}")
    lines.append(f"Scanner: agent-audit-kit {__version__}")
    lines.append("")
    lines.append("Summary")
    lines.append("-" * 60)
    lines.append(_severity_summary(result.findings))
    lines.append(f"Findings: {len(result.findings)} across {result.files_scanned} files")
    lines.append("")
    lines.append("Findings by control")
    lines.append("-" * 60)
    for control, fs in sorted(_group_by_control(result, framework).items()):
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
    return "\n".join(lines)


def emit_pdf(result: ScanResult, framework: str, output_path: Path) -> tuple[bool, str]:
    """Write a PDF report. Returns (ok, message)."""
    if not _build_pdf(result, framework, str(output_path)):
        # Fallback: write the text report with a .txt extension and inform caller.
        text_path = output_path.with_suffix(".txt")
        text_path.write_text(_text_report(result, framework), encoding="utf-8")
        return False, _fallback_message(text_path)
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
    title = _FRAMEWORK_TITLES.get(framework, framework)
    story.append(Paragraph("<b>agent-audit-kit compliance report</b>", styles["Title"]))
    story.append(Paragraph(title, styles["Heading2"]))
    story.append(Paragraph(f"Generated: {datetime.now(timezone.utc).isoformat()}", body_style))
    story.append(Paragraph(f"Scanner: agent-audit-kit {__version__}", body_style))
    story.append(Spacer(1, 0.25 * inch))

    story.append(Paragraph("<b>Severity summary</b>", styles["Heading3"]))
    story.append(Paragraph(_severity_summary(result.findings), body_style))
    story.append(Paragraph(
        f"{len(result.findings)} findings across {result.files_scanned} files.",
        body_style,
    ))
    story.append(Spacer(1, 0.2 * inch))

    for control, fs in sorted(_group_by_control(result, framework).items()):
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
        Paragraph("<b>Headline findings — % of public MCP servers</b>", styles["Heading2"]),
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
        f"No authentication: {_number(na.get('n'))} of {n:,} ({na.get('pct')}%). "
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
