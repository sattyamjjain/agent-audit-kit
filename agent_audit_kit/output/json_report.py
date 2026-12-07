"""The JSON report (`aak scan --format json`, `--format json-v1`).

The document is the `json-v1` contract: `schema/scan-report-v1.schema.json`
describes every key, docs/reference/json-report.md explains them, and
tests/test_json_report_schema.py fails when this writer emits a key the schema
does not list. Within v1 keys are only added, never renamed or removed, and a
consumer must ignore keys it does not know.
"""

from __future__ import annotations

import json
from pathlib import Path

from agent_audit_kit import __version__
from agent_audit_kit.models import Finding, Notice, ScanResult, Severity, Suppression
from agent_audit_kit.output.notices import suppressed_by_kind
from agent_audit_kit.rules.links import rule_help_uri
from agent_audit_kit.rules.lookup import is_custom
from agent_audit_kit.sarif.fingerprints import LineCache, partial_fingerprint

#: The value of the report's `schemaVersion`. `--format json-v1` names this
#: version; `--format json` is the current one. When a json-v2 exists, `json`
#: moves to it and `json-v1` keeps writing this document.
REPORT_SCHEMA_VERSION = "json-v1"

#: The `--format` values this module writes, the same document today.
JSON_FORMATS = ("json", REPORT_SCHEMA_VERSION)


def _finding_to_dict(finding: Finding, line_cache: LineCache) -> dict:
    d: dict = {
        "ruleId": finding.rule_id,
        "title": finding.title,
        "description": finding.description,
        "severity": finding.severity.value,
        "category": finding.category.value,
        "filePath": finding.file_path,
        "lineNumber": finding.line_number,
        "evidence": finding.evidence,
        "remediation": finding.remediation,
        "cveReferences": finding.cve_references,
        "owaspMcpReferences": finding.owasp_mcp_references,
        "owaspAgenticReferences": finding.owasp_agentic_references,
        "adversaReferences": finding.adversa_references,
        # json-v1 additions. The rule's page, null for an id the registry does
        # not hold, which has none (SARIF leaves its helpUri out the same way).
        # The fingerprint is SARIF's primaryLocationLineHash, the value GitHub
        # matches alerts on, so a finding keyed on it here is the alert there.
        "helpUri": rule_help_uri(finding.rule_id),
        "fingerprint": partial_fingerprint(finding, line_cache),
        "owaspAstReferences": finding.owasp_ast_references,
        "incidentReferences": finding.incident_references,
        "aicmReferences": finding.aicm_references,
        # Rule schema 4: MITRE ATLAS, OWASP LLM Top 10 2025, CoSAI MCP threats,
        # NIST AI 600-1 and CSA MAESTRO. Mostly derived, not reviewed: the rule's
        # `reference_provenance` in rules.json says which (`rules/taxonomy_map.py`).
        "atlasReferences": finding.atlas_references,
        "owaspLlmReferences": finding.owasp_llm_references,
        "cosaiMcpReferences": finding.cosai_mcp_references,
        "nistAi6001References": finding.nist_ai_600_1_references,
        "maestroReferences": finding.maestro_references,
    }
    if finding.related_locations:
        d["relatedLocations"] = finding.related_locations
    if finding.original_severity is not None:
        # The registry's severity, when an org policy's or the repository's
        # `severity-overrides` changed `severity`; absent otherwise.
        d["originalSeverity"] = finding.original_severity.value
    for key, value in (("config", finding.config), ("owner", finding.owner),
                       ("businessUnit", finding.business_unit)):
        if value is not None:
            # Only when the tree holds a nested .agent-audit-kit.yml (`config_tree`).
            d[key] = value
    if is_custom(finding.rule_id):
        # A finding of a custom rule (a rule file's, not AAK's); absent otherwise.
        d["origin"] = "custom"
    if finding.suppression is not None:
        # On every entry of `suppressedFindings`, and on an open finding whose
        # waiver expired (status "rejected").
        d["suppression"] = _suppression_to_dict(finding.suppression)
    return d


def _suppression_to_dict(suppression: Suppression) -> dict:
    return {
        "kind": suppression.kind,
        "status": suppression.status,
        "justification": suppression.justification,
        "source": suppression.source,
        "owner": suppression.owner,
        "expires": suppression.expires,
        "ticket": suppression.ticket,
    }


def _notice_to_dict(notice: Notice) -> dict:
    return {
        "kind": notice.kind,
        "level": notice.level,
        "message": notice.message,
        "path": notice.path,
        "line": notice.line,
    }


def format_results(
    result: ScanResult,
    min_severity: Severity = Severity.LOW,
    project_root: Path | None = None,
    *,
    line_cache: LineCache | None = None,
    file_check: dict | None = None,
) -> str:
    """Render a scan result as the json-v1 report.

    `file_check` is the `fileCheck` object `aak check-file` and `aak scan --stdin`
    add: which file was checked, as what kind, under which root, by which scanners,
    and the rules a one-file check does not run.

    `project_root` is where each finding's file is read to fingerprint its line
    (`sarif/fingerprints.py`); without it the path is read relative to the
    working directory, and a file not found there gets the location hash.
    `line_cache` is a `LineCache` the caller already holds, so a file read for
    one report is not read again for another; when None, one is made from
    `project_root` and each file is read once.

    On the two counts in ``summary``: the severity histogram and ``total`` describe
    everything the scan found, while ``findings`` contains only what cleared
    ``min_severity`` (default LOW, so INFO findings are counted but not listed).
    Those numbers therefore disagree by design, and previously nothing in the
    document said so — a consumer reading ``summary.total`` and then counting
    ``findings`` saw a silent off-by-N, and a histogram claiming ``info: 1`` beside
    an array holding no INFO finding.

    ``reported`` and ``minSeverity`` make the document explain itself:
    ``reported == len(findings)`` always, and ``minSeverity`` names the threshold
    that produced the gap. Existing fields keep their meaning, so consumers reading
    ``total`` are unaffected.
    """
    filtered = result.findings_at_or_above(min_severity)
    cache = line_cache if line_cache is not None else LineCache(project_root)
    report: dict = {
        "schemaVersion": REPORT_SCHEMA_VERSION,
        "tool": "AgentAuditKit",
        "version": __version__,
        "summary": {
            "critical": result.critical_count,
            "high": result.high_count,
            "medium": result.medium_count,
            "low": result.low_count,
            "info": result.info_count,
            # Everything found, at any severity.
            "total": len(result.findings),
            # What `findings` below actually contains, after the threshold.
            "reported": len(filtered),
            "minSeverity": min_severity.value,
            "filesScanned": result.files_scanned,
            # How many of those files are agent surfaces (MCP client config, hook
            # settings, skill, plugin manifest, instruction file, ...). 0 beside an
            # empty `findings` is a scan that judged no agent configuration, not a
            # clean one; the console and SARIF say so in words (`output.notices`).
            "agentSurfaceFiles": result.agent_surface_files,
            "rulesEvaluated": result.rules_evaluated,
            "scanDurationMs": round(result.scan_duration_ms, 1),
            # A machine-readable "do not trust this run" flag. Consumers that
            # gate on `total == 0` were previously told a crashed run was clean
            # (issue #743); `scannerFailures > 0` means the rules those scanners
            # own were never evaluated, so `complete` is false.
            "scannerFailures": len(result.scanner_failures),
            # Tools `--llm-scan` was asked to analyze and did not (AAK-LLM-002).
            # Same meaning for `complete`: part of the requested run is missing.
            "llmGaps": len(result.llm_gaps),
            "complete": not result.incomplete,
            # Findings an `aak-ignore` comment, a waiver or the baseline
            # suppressed, at any severity; none of them is in `total` or the
            # counts above. `suppressedFindings` lists those at or above the floor.
            "suppressed": len(result.suppressed),
            "suppressedBy": suppressed_by_kind(result),
        },
        "findings": [_finding_to_dict(f, cache) for f in filtered],
    }
    if result.advisory_hidden:
        # Findings of advisory-tier rules (`rules.tiers`) the scan or check left out because
        # `--include-advisory` was not given, at any severity; none of them is in
        # `total` or the counts above. Written only when one was hidden, so a run
        # with `--include-advisory` writes the same document as before the tier.
        report["summary"]["advisoryHidden"] = result.advisory_hidden
    if result.policy is not None:
        # The org policy in force (`--org-policy`, `AAK_ORG_POLICY` or `extends`):
        # its name, where it was read, its SHA-256, and how many settings its floor
        # changed and findings a severity override changed. Absent without one.
        report["policy"] = result.policy
    if result.suppressed:
        report["suppressedFindings"] = [
            _finding_to_dict(f, cache) for f in result.suppressed if f.severity >= min_severity
        ]
    if result.notices:
        report["notices"] = [_notice_to_dict(n) for n in result.notices]
    if result.data_feeds:
        # Which copy of each offline feed the scan read and when it was built, with
        # `ageDays` and `stale` for the malicious-release and advisory feeds: the
        # same object SARIF puts in the run's property bag, so a clean JSON report
        # on an old feed says so.
        report["dataFeeds"] = result.data_feeds
    if result.analysis:
        # Per language, whether the code-flow rules ran as data flow or as the
        # pattern fallback, and on how many files that register tools.
        report["analysis"] = result.analysis
    if result.scope != "project":
        # `aak scan --machine`: this user's and the machine-wide agent configs,
        # every path absolute. A project scan writes no `scope`, as before.
        report["scope"] = result.scope
    failures = result.scanner_failures
    if failures:
        report["scannerFailures"] = [
            {"scanner": _scanner_name(f), "evidence": f.evidence} for f in failures
        ]
    if file_check is not None:
        report["fileCheck"] = file_check
    if result.score is not None:
        report["score"] = result.score
        report["grade"] = result.grade
        if failures:
            # The score is derived from findings that exist. When a scanner
            # crashed, the findings it would have produced are absent, so the
            # number is an upper bound rather than a measurement.
            report["scoreReliable"] = False
    return json.dumps(report, indent=2)


def _scanner_name(finding: Finding) -> str:
    """Pull the scanner name back out of the failure evidence string."""
    ev = finding.evidence or ""
    if ev.startswith("scanner=") and " error=" in ev:
        return ev[len("scanner="):ev.index(" error=")].strip("'\"")
    return "unknown"
