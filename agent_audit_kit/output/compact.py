"""The compact report (`--format compact`): a short JSON document for an agent to read.

`aak scan --format compact`, `aak check-file --format compact` and the in-assistant
integrations (the MCP server, the skills, the session summary) hand this to a model
whose context is the budget: one object, the worst findings first and at most
`max_findings` of them, each with a one-sentence fix and its rule page, then the
counts that say what was left out. `schema/compact-v1.schema.json` describes every
key; within `compact-v1` keys are only added.

The full report is `--format json`.
"""

from __future__ import annotations

import json
from typing import Any

from agent_audit_kit import __version__
from agent_audit_kit.malicious_feed import stale_feed_warnings
from agent_audit_kit.models import Finding, ScanResult, Severity
from agent_audit_kit.output.notices import advisory_hidden_line, policy_line
from agent_audit_kit.rules.links import rule_help_uri

__all__ = [
    "COMPACT_SCHEMA_VERSION", "DEFAULT_MAX_FINDINGS", "EVIDENCE_CHARS", "FIX_CHARS", "compact_report", "format_results",
    "sort_key",
]

#: The value of the document's `schemaVersion`.
COMPACT_SCHEMA_VERSION = "compact-v1"

#: How many findings are listed by default; `aak check-file --max-findings` takes 1 to 200.
DEFAULT_MAX_FINDINGS = 25

#: The longest evidence and fix a finding carries, in characters.
EVIDENCE_CHARS = 300
FIX_CHARS = 240

_ORDER = {s: i for i, s in enumerate((Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO))}
_FEEDS = ("maliciousReleases", "knownVulnerabilities")


def _cut(text: str, limit: int) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= limit else text[: limit - 3].rstrip() + "..."


def _first_sentence(text: str) -> str:
    """The remediation's first sentence: up to the first `. ` (or the end)."""
    flat = " ".join((text or "").split())
    end = flat.find(". ")
    return flat if end < 0 else flat[: end + 1]


def sort_key(finding: Finding) -> tuple[int, str, int, str]:
    return (_ORDER[finding.severity], finding.file_path or "", finding.line_number or 0, finding.rule_id)


def _finding(finding: Finding) -> dict[str, Any]:
    return {
        "ruleId": finding.rule_id,
        "severity": finding.severity.value,
        "file": finding.file_path,
        "line": finding.line_number,
        "title": finding.title,
        # Evidence is redacted when it is set on the finding (`models.Finding`).
        "evidence": _cut(finding.evidence, EVIDENCE_CHARS),
        "fix": _cut(_first_sentence(finding.remediation), FIX_CHARS),
        "docs": rule_help_uri(finding.rule_id),
    }


def _notes(result: ScanResult, min_severity: Severity, below: int) -> list[str]:
    notes: list[str] = []
    live_gaps = result.live_gaps
    if result.incomplete and (result.scanner_failures or result.llm_gaps or not live_gaps):
        notes.append(
            f"INCOMPLETE: {len(result.scanner_failures)} scanner failure(s) or refused file(s); the rules "
            "they own may be missing findings, so this is not a clean result"
        )
    if live_gaps:
        notes.append(
            f"INCOMPLETE: --live could not list {len(live_gaps)} server(s) it contacted (AAK-LIVE-002), "
            "so this is not a clean result for them"
        )
    if below:
        notes.append(f"{below} finding(s) below {min_severity.value} are counted, not listed")
    if result.suppressed:
        notes.append(f"{len(result.suppressed)} finding(s) suppressed by a waiver, a comment or the baseline")
    if result.advisory_hidden:
        notes.append(advisory_hidden_line(result.advisory_hidden))
    if result.policy:
        notes.append(policy_line(result.policy))
    notes.extend(stale_feed_warnings(result.data_feeds))
    return notes


def compact_report(
    result: ScanResult,
    *,
    min_severity: Severity = Severity.LOW,
    max_findings: int = DEFAULT_MAX_FINDINGS,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """The compact document for `result`.

    Args:
        result: The scan or check.
        min_severity: Findings below it are counted in `counts`, not listed.
        max_findings: The most findings listed; `omitted` counts the rest at or
            above `min_severity`.
        extra: Top-level keys to add (`aak check-file` adds `fileCheck`).

    Returns:
        The document, ready for `json.dumps`.
    """
    if max_findings < 1:
        raise ValueError("max_findings must be at least 1")
    ordered = sorted(result.findings, key=sort_key)
    listed = [f for f in ordered if f.severity >= min_severity]
    shown = listed[:max_findings]
    by_rule: dict[str, int] = {}
    for finding in listed:
        by_rule[finding.rule_id] = by_rule.get(finding.rule_id, 0) + 1
    doc: dict[str, Any] = {
        "schemaVersion": COMPACT_SCHEMA_VERSION,
        "version": __version__,
        "complete": not result.incomplete,
        "counts": {
            "critical": result.critical_count,
            "high": result.high_count,
            "medium": result.medium_count,
            "low": result.low_count,
            "info": result.info_count,
        },
        "shown": len(shown),
        "omitted": len(listed) - len(shown),
        "findings": [_finding(f) for f in shown],
        "byRule": [{"ruleId": r, "count": n} for r, n in sorted(by_rule.items(), key=lambda kv: (-kv[1], kv[0]))],
        "feeds": {
            name: {"ageDays": result.data_feeds[name].get("ageDays", "unknown"),
                   "stale": result.data_feeds[name].get("stale", "true")}
            for name in _FEEDS if name in result.data_feeds
        },
        "notes": _notes(result, min_severity, len(ordered) - len(listed)),
    }
    if extra:
        doc.update(extra)
    return doc


def format_results(
    result: ScanResult,
    min_severity: Severity = Severity.LOW,
    *,
    max_findings: int = DEFAULT_MAX_FINDINGS,
    extra: dict[str, Any] | None = None,
) -> str:
    """`compact_report` as JSON text."""
    return json.dumps(
        compact_report(result, min_severity=min_severity, max_findings=max_findings, extra=extra), indent=2,
    )
