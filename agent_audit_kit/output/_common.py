"""What the JUnit, GitLab SAST, CSV and HTML reports share.

Each of the four writes the same `ScanResult` for a different reader, so the
choices that must not differ between them are made here once: which findings a
report lists and in what order, the rule page a finding links to, the
fingerprint that names a finding across runs, how a suppression is described,
and which characters XML cannot carry.

The rule page and the fingerprint are the ones SARIF and the JSON report write
(`rules/links.py`, `sarif/fingerprints.py`), so a CSV row, a GitLab
vulnerability and a SARIF result for the same finding carry the same values.
"""

from __future__ import annotations

from collections.abc import Iterable

from agent_audit_kit.models import INCOMPLETE_RULE_IDS, Finding, ScanResult, Severity, Suppression
from agent_audit_kit.rules.links import rule_help_uri
from agent_audit_kit.rules.lookup import lookup
from agent_audit_kit.sarif.fingerprints import partial_fingerprint

__all__ = [
    "SEVERITIES",
    "advisory_hidden",
    "fails_gate",
    "help_uri",
    "is_incomplete_record",
    "location",
    "ordered",
    "original_severity",
    "partial_fingerprint",
    "reported",
    "rule_title",
    "strip_xml_illegal",
    "suppressed_shown",
    "suppression_reason",
]

#: Severities from worst to least, the order every report lists them in.
SEVERITIES: tuple[Severity, ...] = (
    Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO,
)

# XML 1.0 allows TAB, LF and CR below U+0020 and nothing else, and no lone
# surrogate, U+FFFE or U+FFFF. Evidence is text from the scanned repository, so
# any of them can reach a report.
_XML_ILLEGAL_CODES = (
    *range(0x00, 0x09), 0x0B, 0x0C, *range(0x0E, 0x20), *range(0xD800, 0xE000), 0xFFFE, 0xFFFF,
)
# A translate table rather than a regex class: the same replacement in one pass, and no
# control-character range for a reader (or CodeQL) to mistake for a typo.
_XML_ILLEGAL = dict.fromkeys(_XML_ILLEGAL_CODES, "\ufffd")


def help_uri(rule_id: str) -> str | None:
    """Where a finding of `rule_id` links, as the JSON report and SARIF decide
    (`rules.links.rule_help_uri`): AAK's page for its own rule, a custom rule's
    `help-uri`, and None for a custom rule without one or an unknown id."""
    return rule_help_uri(rule_id)


def rule_title(finding: Finding) -> str:
    """The title of the finding's rule (`rules.lookup`: AAK's registry, then the
    running scan's custom rules), else the finding's own."""
    rule = lookup(finding.rule_id)
    return rule.title if rule is not None and rule.title else finding.title


def ordered(findings: Iterable[Finding]) -> list[Finding]:
    """Worst severity first, then rule id, path and line: the same input gives
    the same rows in the same order on every run."""
    return sorted(
        findings,
        key=lambda f: (-f.severity.numeric(), f.rule_id, f.file_path or "", f.line_number or 0),
    )


def reported(result: ScanResult, min_severity: Severity) -> list[Finding]:
    """The open findings a report lists: at or above `min_severity`, plus the
    records of a run that did not finish (`ScanResult.findings_at_or_above`)."""
    return ordered(result.findings_at_or_above(min_severity))


def suppressed_shown(result: ScanResult, min_severity: Severity) -> list[Finding]:
    """The suppressed findings at or above `min_severity`, as SARIF and the JSON
    report list them."""
    return ordered(f for f in result.suppressed if f.severity >= min_severity)


def is_incomplete_record(finding: Finding) -> bool:
    """A record of something the run did not evaluate (a scanner that stopped, a
    refused file, a tool `--llm-scan` skipped, a server `--live` could not list),
    which is a fact about the run, not a finding in the code."""
    return finding.rule_id in INCOMPLETE_RULE_IDS


def fails_gate(finding: Finding, fail_on: str) -> bool:
    """Whether `finding` fails the build at `--fail-on fail_on`, as `aak scan`'s
    gate decides: at or above the threshold and from a rule that gates."""
    if fail_on == "none" or is_incomplete_record(finding):
        return False
    from agent_audit_kit.rules.gating import gates_build

    return finding.severity >= Severity(fail_on) and gates_build(finding.rule_id)


def location(finding: Finding) -> str:
    """`path:line`, or the path alone when the finding has no line."""
    if finding.line_number:
        return f"{finding.file_path}:{finding.line_number}"
    return finding.file_path


def suppression_reason(suppression: Suppression) -> str:
    """One line saying what accepted a suppressed finding and why; for an open
    finding whose waiver expired (status `rejected`), which waiver that was."""
    if suppression.kind == "waiver":
        why = (
            f"waived by {suppression.owner or 'an unnamed owner'} until {suppression.expires or 'no date'}: "
            f"{suppression.justification}"
        )
        if suppression.ticket:
            why += f" ({suppression.ticket})"
        return f"waiver expired, finding open again: {why}" if suppression.status == "rejected" else why
    if suppression.kind == "inline":
        return f"aak-ignore comment at {suppression.source}: {suppression.justification}"
    return f"in the baseline {suppression.source}"


def strip_xml_illegal(text: str) -> str:
    """`text` with each character XML 1.0 cannot hold replaced by U+FFFD, so a
    NUL or a form feed in evidence shows as a mark instead of breaking the file."""
    return (text or "").translate(_XML_ILLEGAL)


def advisory_hidden(result: ScanResult) -> int:
    """How many findings of advisory-tier rules `aak scan` left out
    (`ScanResult.advisory_hidden`, `rules/tiers.py`; 0 with `--include-advisory`)."""
    return result.advisory_hidden


def original_severity(finding: Finding) -> str:
    """The rule's own severity when a severity override changed the finding's,
    else empty. Read with a default: `Finding.original_severity` arrives with
    org-policy severity overrides."""
    value = getattr(finding, "original_severity", None)
    return value.value if isinstance(value, Severity) else str(value or "")
