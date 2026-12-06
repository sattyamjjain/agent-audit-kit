from __future__ import annotations

import os
import sys
from pathlib import Path

from agent_audit_kit import __version__
from agent_audit_kit.malicious_feed import stale_feed_warnings
from agent_audit_kit.models import Finding, ScanResult, Severity
from agent_audit_kit.output.notices import no_agent_surface_notice, suppressed_summary, suppression_notice_line
from agent_audit_kit.sarif.fingerprints import LineCache, partial_fingerprint


def _use_color() -> bool:
    """Return True if ANSI color codes should be used."""
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


_COLOR = _use_color()

BOLD = "\033[1m" if _COLOR else ""
RED = "\033[31m" if _COLOR else ""
BOLD_RED = "\033[1;31m" if _COLOR else ""
YELLOW = "\033[33m" if _COLOR else ""
BLUE = "\033[34m" if _COLOR else ""
GRAY = "\033[90m" if _COLOR else ""
GREEN = "\033[32m" if _COLOR else ""
RESET = "\033[0m" if _COLOR else ""
DIM = "\033[2m" if _COLOR else ""

SEVERITY_DISPLAY = {
    Severity.CRITICAL: (f"{BOLD_RED}\u26d4 CRITICAL{RESET}", BOLD_RED),
    Severity.HIGH: (f"{RED}\U0001f534 HIGH{RESET}", RED),
    Severity.MEDIUM: (f"{YELLOW}\U0001f7e1 MEDIUM{RESET}", YELLOW),
    Severity.LOW: (f"{BLUE}\U0001f535 LOW{RESET}", BLUE),
    Severity.INFO: (f"{GRAY}\u2139\ufe0f  INFO{RESET}", GRAY),
}

GRADE_COLORS = {"A": GREEN, "B": GREEN, "C": YELLOW, "D": RED, "F": BOLD_RED}


def _format_finding(finding: Finding, color: str, fingerprints: LineCache | None = None) -> str:
    lines = []
    location = finding.file_path
    if finding.line_number:
        location += f":{finding.line_number}"
    lines.append(f"  {color}{finding.rule_id}{RESET} {BOLD}{finding.title}{RESET}")
    lines.append(f"    {DIM}Location:{RESET} {location}")
    if fingerprints is not None:
        # The first 16 of the 64 hex characters a waiver's `fingerprint` takes a
        # prefix of (12 or more), so a waiver can be written from the console.
        lines.append(f"    {DIM}Fingerprint:{RESET} {partial_fingerprint(finding, fingerprints)[:16]}")
    if finding.suppression is not None and finding.suppression.status == "rejected":
        lines.append(
            f"    {YELLOW}Waiver expired:{RESET} {finding.suppression.source} "
            f"(owner {finding.suppression.owner}, expired {finding.suppression.expires})"
        )
    if finding.evidence:
        lines.append(f"    {DIM}Evidence:{RESET} {finding.evidence}")
    lines.append(f"    {DIM}Fix:{RESET} {finding.remediation}")
    if finding.cve_references:
        lines.append(f"    {DIM}CVEs:{RESET} {', '.join(finding.cve_references)}")
    if finding.owasp_mcp_references:
        lines.append(f"    {DIM}OWASP MCP:{RESET} {', '.join(finding.owasp_mcp_references)}")
    if finding.owasp_agentic_references:
        lines.append(f"    {DIM}OWASP Agentic:{RESET} {', '.join(finding.owasp_agentic_references)}")
    if finding.adversa_references:
        lines.append(f"    {DIM}Adversa:{RESET} {', '.join(finding.adversa_references)}")
    lines.append("")
    return "\n".join(lines)


def format_results(
    result: ScanResult,
    min_severity: Severity = Severity.LOW,
    show_score: bool = False,
    quiet: bool = False,
    *,
    project_root: Path | str | None = None,
    show_suppressed: bool = False,
    fingerprints: bool = False,
    line_cache: LineCache | None = None,
) -> str:
    """Render a console-format report.

    Args:
        result: Completed ScanResult.
        min_severity: Lowest severity to surface.
        show_score: Append the AAK letter-grade score line.
        quiet: When True, suppress the header / summary band / footer
            tips and emit only the findings themselves (nothing at all
            when nothing fired). Closes #13. The no-agent-surface notice
            is not printed here then; the CLI sends it to stderr.
        project_root: The scanned directory, named in the no-agent-surface
            notice that replaces the clean line when the scan read no agent
            configuration (`output.notices`).
        show_suppressed: List the suppressed findings in a section of their
            own; without it the Summary band only counts them.
        fingerprints: Show each finding's fingerprint (`-v`), so a waiver can
            be written from the console.
        line_cache: The lines the fingerprints are read from; one is made
            from `project_root` when None.
    """
    filtered = result.findings_at_or_above(min_severity)
    cache = None
    if fingerprints:
        cache = line_cache if line_cache is not None else LineCache(Path(project_root) if project_root else None)
    failures = result.scanner_failures
    lines: list[str] = []

    if not quiet:
        lines.append(f"\n{BOLD}\u2501\u2501\u2501 AgentAuditKit Scan Results \u2501\u2501\u2501{RESET}\n")

    if failures:
        lines.append(
            f"{RED}{BOLD}\u26a0 INCOMPLETE SCAN: {len(result.failed_scanners)} scanner(s) did not "
            f"finish every file (a crash or a refused file).{RESET}"
        )
        lines.append(
            f"{RED}  The rules they own may be missing findings. "
            f"Absence of findings below does not mean absence of issues.{RESET}\n"
        )
    gaps = result.llm_gaps
    if gaps:
        lines.append(
            f"{RED}{BOLD}\u26a0 INCOMPLETE LLM ANALYSIS: --llm-scan did not analyze "
            f"every tool ({len(gaps)} AAK-LLM-002 finding(s)).{RESET}"
        )
        lines.append(
            f"{RED}  A tool the model did not analyze is not a clean tool.{RESET}\n"
        )

    if not filtered:
        if quiet:
            return ""
        # A scan that read no agent configuration says so in place of the green
        # all-clear, which on an empty directory or a source-only checkout claimed
        # a clean bill for configuration nothing had read.
        notice = no_agent_surface_notice(result, min_severity, project_root)
        clean = f"  \u2705 No findings at or above {min_severity.value} severity.\n"
        if notice:
            lines.append(f"  {YELLOW}{notice}{RESET}\n")
        else:
            lines.append(clean if not result.incomplete else
                         f"  {RED}No findings at or above {min_severity.value} severity, "
                         f"but the scan was incomplete (see above).{RESET}\n")
    else:
        severity_order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
        for severity in severity_order:
            sev_findings = [f for f in filtered if f.severity == severity]
            if not sev_findings:
                continue
            label, color = SEVERITY_DISPLAY[severity]
            lines.append(f"{label} ({len(sev_findings)} finding{'s' if len(sev_findings) != 1 else ''})\n")
            by_file: dict[str, list[Finding]] = {}
            for f in sev_findings:
                by_file.setdefault(f.file_path, []).append(f)
            for file_path, file_findings in by_file.items():
                lines.append(f"  {DIM}{file_path}{RESET}")
                for finding in file_findings:
                    lines.append(_format_finding(finding, color, cache))

    if quiet:
        return "\n".join(lines)

    if show_suppressed and result.suppressed:
        lines.append(f"{BOLD}\u2501\u2501\u2501 Suppressed \u2501\u2501\u2501{RESET}\n")
        lines.extend(_suppressed_line(f) for f in result.suppressed)
        lines.append("")

    lines.append(f"{BOLD}\u2501\u2501\u2501 Summary \u2501\u2501\u2501{RESET}\n")
    summary_parts = []
    if result.critical_count:
        summary_parts.append(f"{BOLD_RED}\u26d4 CRITICAL  {result.critical_count} finding{'s' if result.critical_count != 1 else ''}{RESET}")
    if result.high_count:
        summary_parts.append(f"{RED}\U0001f534 HIGH      {result.high_count} finding{'s' if result.high_count != 1 else ''}{RESET}")
    if result.medium_count:
        summary_parts.append(f"{YELLOW}\U0001f7e1 MEDIUM    {result.medium_count} finding{'s' if result.medium_count != 1 else ''}{RESET}")
    if result.low_count:
        summary_parts.append(f"{BLUE}\U0001f535 LOW       {result.low_count} finding{'s' if result.low_count != 1 else ''}{RESET}")
    if result.info_count:
        summary_parts.append(f"{GRAY}\u2139\ufe0f  INFO      {result.info_count} finding{'s' if result.info_count != 1 else ''}{RESET}")
    if summary_parts:
        lines.extend(summary_parts)
    else:
        lines.append("  No findings.")
    suppressed = suppressed_summary(result)
    if suppressed:
        hint = "" if show_suppressed else "; --show-suppressed lists them"
        lines.append(f"{DIM}Suppressed: {suppressed}{hint}{RESET}")

    if show_score and result.score is not None and result.grade is not None:
        gc = GRADE_COLORS.get(result.grade, RESET)
        lines.append(f"\n{BOLD}Security Score:{RESET} {gc}{result.score}/100  Grade: {result.grade}{RESET}")
        if failures:
            # A 100/100 A on a run where scanners died is the part that does the
            # damage (issue #743). The score is computed from findings that
            # exist; when a scanner crashed, the findings it would have produced
            # are missing, so the number is an upper bound, not a measurement.
            lines.append(
                f"{RED}  ^ UNRELIABLE: {len(result.failed_scanners)} scanner(s) did not finish "
                f"every file, so this is an upper bound, not a measurement.{RESET}"
            )

    lines.append(f"\n{DIM}Files scanned: {result.files_scanned}{RESET}")
    lines.append(f"{DIM}Rules evaluated: {result.rules_evaluated}{RESET}")
    feed = result.data_feeds.get("maliciousReleases")
    if feed:
        shown = (
            f"{feed.get('origin', '?')} copy, generated {feed.get('generatedAt') or 'at an unknown time'}"
            if "error" not in feed else f"not read ({feed['error']})"
        )
        lines.append(f"{DIM}Malicious-release feed: {shown}{RESET}")
    known = result.data_feeds.get("knownVulnerabilities")
    if known:
        shown = (
            f"{known.get('origin', '?')} copy, generated {known.get('generatedAt') or 'at an unknown time'}"
            + (f", {known['severityFloor']} and CRITICAL advisories only" if known.get("severityFloor") else "")
            + (f", NVD CNA records modified {known['nvdWindow']}" if known.get("nvdWindow") else "")
            if "error" not in known else f"not read ({known['error']})"
        )
        lines.append(f"{DIM}Advisory feed: {shown}{RESET}")
    advisories = result.data_feeds.get("runtimeAdvisories")
    if advisories and "error" not in advisories:
        lines.append(
            f"{DIM}Runtime advisories: {advisories.get('origin', '?')} copy, generated "
            f"{advisories.get('generatedAt') or 'at an unknown time'}{RESET}"
        )
    # Not dim: through 0.6.36 the feed line above was the only sign of an old feed, and
    # a scan read a six-day-old bundled copy and passed a release published as malware.
    # A WARNING is yellow; a NOTE (the copy bundled with the release) is plain text.
    for warning in stale_feed_warnings(result.data_feeds):
        lines.append(f"{YELLOW}{warning}{RESET}" if warning.startswith("WARNING") else warning)
    for suppression_notice in result.notices:
        lines.append(f"{YELLOW}{suppression_notice_line(suppression_notice)}{RESET}")
    lines.append(f"{DIM}Time: {result.scan_duration_ms:.0f}ms{RESET}")
    # The tip names this release's tag. It said `@v1` until 0.6.33, a ref the
    # repository never had, so a workflow copied from it failed to resolve.
    lines.append(f"\n{DIM}\U0001f4a1 GitHub Action: uses: sattyamjjain/agent-audit-kit@v{__version__}{RESET}\n{DIM}\U0001f4a1 CI mode: agent-audit-kit scan . --ci{RESET}\n")
    return "\n".join(lines)


def _suppressed_line(finding: Finding) -> str:
    """One suppressed finding: what, where, and what suppressed it."""
    location = finding.file_path + (f":{finding.line_number}" if finding.line_number else "")
    head = f"  {finding.rule_id} [{finding.severity.value.upper()}] {location}"
    s = finding.suppression
    if s is None:
        return head
    if s.kind == "waiver":
        why = f"waiver {s.source}, owner {s.owner}, expires {s.expires}: {s.justification}"
    elif s.kind == "inline":
        why = f"aak-ignore at {s.source}: {s.justification}"
    else:
        why = f"baseline {s.source}"
    return f"{head}\n    {DIM}{why}{RESET}"
