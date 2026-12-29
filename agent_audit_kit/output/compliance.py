"""`aak scan --compliance`: a framework's controls, each NO FINDING, FAIL or NOT ASSESSED.

A control is NOT ASSESSED when no rule mapped to it had a file to read
(`output/assessment.py`), and "Controls with no finding" never counts it.

The frameworks, their controls and what maps to each live in
`output/frameworks.py`, which `aak report --framework` reads too, so both
commands put a finding under the same controls.
"""

from __future__ import annotations

import re
from typing import Any

from agent_audit_kit.models import ScanResult
from agent_audit_kit.output import frameworks as _table
from agent_audit_kit.output.assessment import judged_rules, not_assessed
from agent_audit_kit.output.frameworks import UNMAPPED, ControlSpec, applicability_lines, group_findings, rules_for_control, scope_line

#: The table in its pre-0.13.0 shape (``name``, ``controls``, ``source``), kept
#: for one release for code that read it. New code reads `frameworks.FRAMEWORKS`.
FRAMEWORKS: dict[str, dict[str, Any]] = _table.legacy_view()


# ---------------------------------------------------------------------------
# EU AI Act Article 15 evidence subsection
#
# Article 15 of Regulation (EU) 2024/1689 (binding for Annex III high-risk AI
# systems on 2027-12-02; Annex I 2028-08-02, per the AI Omnibus Regulation)
# requires "an appropriate level of accuracy, robustness and
# cybersecurity throughout the lifecycle". The default control row above
# only summarises findings via OWASP-Agentic ASI mapping; this subsection
# adds two lines on multilingual testing. Article 15 does not mention languages;
# this is good practice that may support its robustness duty:
#
#   - multilingual-locale-declared: which locales an agent claims to serve
#   - multilingual-eval-coverage:   whether per-locale eval fixtures exist
#
# Driven directly off `AAK-EU-AI-ACT-ART15-LOCALE-001` findings (advisory /
# INFO severity, no ASI tag) so a single coverage gap does NOT flip the
# Art. 15 control to FAIL through the OWASP-Agentic mapping.
# ---------------------------------------------------------------------------

_ART15_LOCALE_RULE = "AAK-EU-AI-ACT-ART15-LOCALE-001"
_DECLARED_RE = re.compile(r"locales=\[([^\]]*)\]")
_COVERED_RE = re.compile(r"fixtures cover locales=\[([^\]]*)\]")


def _art15_locale_subsection(result: ScanResult, assessed: bool = True) -> list[str]:
    """Emit Article-15 evidence sub-items beneath the Art. 15 control row.

    Two stable line items are emitted on every eu-ai-act report (so the
    evidence shape stays deterministic for auditors), with the values
    derived from `AAK-EU-AI-ACT-ART15-LOCALE-001` findings when present.
    Both say "not assessed" when the scan read nothing for the control.
    """
    findings = [f for f in result.findings if f.rule_id == _ART15_LOCALE_RULE]
    lines: list[str] = []
    lines.append("    Article 15 — Accuracy, Robustness & Cybersecurity (evidence)")

    if findings:
        # Aggregate across every agent config that fired.
        all_declared: set[str] = set()
        all_covered: set[str] = set()
        for f in findings:
            md = _DECLARED_RE.search(f.evidence or "")
            mc = _COVERED_RE.search(f.evidence or "")
            if md:
                all_declared.update(
                    t.strip() for t in md.group(1).split(",") if t.strip()
                )
            if mc:
                covered_raw = mc.group(1).strip()
                if covered_raw and covered_raw != "none":
                    all_covered.update(
                        t.strip() for t in covered_raw.split(",") if t.strip()
                    )
        declared_str = ", ".join(sorted(all_declared)) or "n/a"
        covered_str = ", ".join(sorted(all_covered)) if all_covered else "none"
        # A `multilingual: true` declaration names fewer locales than it
        # claims, so "1 locale(s) (en)" misread it as a single-language agent.
        multilingual = any("multilingual: true" in (f.evidence or "") for f in findings)
        lines.append(
            "      multilingual-locale-declared: "
            + ("multilingual: true, " if multilingual else "")
            + f"{len(all_declared)} {'named ' if multilingual else ''}locale(s) ({declared_str})"
        )
        lines.append(
            f"      multilingual-eval-coverage: not evidenced — "
            f"covered=[{covered_str}], "
            f"{len(findings)} finding(s) ({_ART15_LOCALE_RULE})"
        )
    elif not assessed:
        lines.append("      multilingual-locale-declared: not assessed")
        lines.append("      multilingual-eval-coverage: not assessed")
    else:
        lines.append(
            "      multilingual-locale-declared: n/a "
            "(no multilingual user-facing agent config detected)"
        )
        lines.append(
            "      multilingual-eval-coverage: no finding "
            "(good practice; Article 15 does not mention languages)"
        )
    return lines


def _resolve_control_rules(control_value: ControlSpec | list[str] | dict[str, list[str]]) -> list[str]:
    """The registry rule ids a control covers, sorted.

    Takes a `frameworks.ControlSpec`, or a control from the `FRAMEWORKS` alias
    view: a list of ASI tokens, or a dict with ``rule_ids``, ``also_covers_asi``,
    ``categories`` and ``rule_sets``. A listed id that is not in the registry is
    left out.
    """
    if isinstance(control_value, list):
        spec = ControlSpec(asi=tuple(control_value))
    elif isinstance(control_value, dict):
        spec = ControlSpec(
            asi=tuple(control_value.get("also_covers_asi", [])),
            rule_ids=tuple(control_value.get("rule_ids", [])),
            categories=tuple(control_value.get("categories", [])),
            rule_sets=tuple(control_value.get("rule_sets", [])),
        )
    else:
        spec = control_value
    return rules_for_control(spec)


def _source_header_lines(source: dict[str, str]) -> list[str]:
    """Render the framework source-citation header block.

    The header reproduces the document ID, title, publisher, publication
    date, and source URL verbatim \u2014 these are the primary auditor-facing
    citation handles for the report.
    """
    out: list[str] = ["  Source:"]
    if source.get("doc_id"):
        out.append(f"    Document ID: {source['doc_id']}")
    if source.get("title"):
        out.append(f"    Title:       {source['title']}")
    if source.get("publisher"):
        out.append(f"    Publisher:   {source['publisher']}")
    if source.get("published"):
        out.append(f"    Published:   {source['published']}")
    if source.get("url"):
        out.append(f"    URL:         {source['url']}")
    if source.get("baseline"):
        out.append(f"    Baseline:    {source['baseline']}")
    if source.get("revision"):
        out.append(f"    Revision:    {source['revision']}")
    if source.get("mapping"):
        out.append(f"    Mapping:     {source['mapping']}")
    out.append("")
    return out


def _not_evidenced_lines(rows: tuple[tuple[str, str], ...]) -> list[str]:
    """The framework's clauses no rule judges, apart from the controls: no
    NO FINDING, no FAIL, and not in "Controls with no finding", because a scan of files cannot
    decide them."""
    if not rows:
        return []
    lines = ["  Not evidenced by a scan of files (judge these from the records named)"]
    for clause, where in rows:
        lines.append(f"    {clause}: {where}")
    lines.append("")
    return lines


def _preview(ids: list[str]) -> str:
    return ", ".join(ids[:4]) + ("..." if len(ids) > 4 else "")


def format_results(result: ScanResult, framework_key: str) -> str:
    framework = _table.FRAMEWORKS.get(framework_key)
    if framework is None:
        available = ", ".join(_table.FRAMEWORK_KEYS)
        return f"Unknown compliance framework: {framework_key}\nAvailable: {available}"

    lines: list[str] = []
    lines.append(f"\n\u2501\u2501\u2501 {framework.title} Compliance Report \u2501\u2501\u2501\n")
    if framework.source:
        lines.extend(_source_header_lines(framework.source))
    lines.extend(f"  {line}" for line in applicability_lines(framework))
    lines.append("")
    scope = scope_line(framework)
    if scope:
        # Before the controls, so no row below reads as more than it is.
        lines.extend([f"  {scope}", ""])

    grouped = group_findings(result.findings, framework_key)
    judged = judged_rules(result)
    unread = not_assessed(result, framework_key, judged)
    controls_met = 0
    controls_total = len(framework.controls)
    for control, spec in framework.controls.items():
        mapped_rules = rules_for_control(spec)
        findings = grouped[control]
        if control in unread:
            status = "\u26aa NOT ASSESSED (no rule mapped to it had a file to read)"
        elif not findings:
            status = "\u2705 NO FINDING"
            controls_met += 1
        else:
            sev = max(f.severity for f in findings)
            status = f"\u274c FAIL ({len(findings)} finding(s), highest: {sev.value})"

        lines.append(f"  {control}")
        lines.append(f"    Status: {status}")
        lines.append(f"    Mapped rules: {len(mapped_rules)} ({_preview(mapped_rules)})")
        if judged is not None:
            lines.append(f"    Rules with a file to read: {sum(1 for rule in mapped_rules if rule in judged)}")
        if framework_key == "eu-ai-act" and control.startswith("Art. 15"):
            lines.extend(_art15_locale_subsection(result, control not in unread))
        lines.append("")

    # Not a control of the framework, so not counted in "Controls with no finding": the
    # findings none of its controls covers, listed so none is silently dropped.
    unmapped = grouped[UNMAPPED]
    unmapped_rules = sorted({f.rule_id for f in unmapped})
    lines.append(f"  {UNMAPPED} (findings no control of this framework covers)")
    if unmapped:
        lines.append(f"    Findings: {len(unmapped)} from {len(unmapped_rules)} rule(s) ({_preview(unmapped_rules)})")
    else:
        lines.append("    Findings: 0")
    lines.append("")
    lines.extend(_not_evidenced_lines(framework.not_evidenced))

    pct = 100 * controls_met // controls_total if controls_total else 0
    met = f"Controls with no finding: {controls_met}/{controls_total} ({pct}%)"
    counts = _table.scope_counts(framework)
    if counts is not None:
        # "8/8 (100%)" alone would read as the whole framework.
        mapped, total = counts
        met += f" of the {mapped} mapped; the other {total - mapped} of {total} are not judged"
    if unread:
        met += f"; {len(unread)} not assessed, which are not counted"
    lines.append(met)

    if result.score is not None:
        lines.append(f"Security Score: {result.score}/100  Grade: {result.grade}")

    lines.append("")
    return "\n".join(lines)
