from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from agent_audit_kit import __version__
from agent_audit_kit.malicious_feed import stale_feed_level, stale_feed_notices
from agent_audit_kit.models import LLM_INCOMPLETE_RULE_ID, Finding, ScanResult, Severity
from agent_audit_kit.output.notices import NO_AGENT_SURFACE_NOTICE_ID, no_agent_surface_notice
from agent_audit_kit.rules.builtin import RULES

# Public rule-doc URL per finding. Keep this stable -- SARIF ingesters cache
# helpUri and follow it from the GH Security tab.
#
# This pointed at agent-audit-kit.dev until 2026-09-05, on a domain that has
# never been registered (NXDOMAIN: no NS, A or MX), so every "more info" link
# the Security tab offered was dead. It now points at the published docs site,
# which is served from the gh-pages branch and resolves.
#
# Every rule links to its own page, `<base>/<rule id>/`. The page exists for
# every registered rule because the docs build generates it from the registry:
# scripts/rule_pages.py renders one per rule and scripts/mkdocs_hooks.py adds
# them to the build, and a rule with a hand-written docs/rules/<id>.md keeps that
# text on its page.
#
# This used to link only the rules that had a hand-written page (13 of 388) and
# send the rest to the rules index, because a per-rule URL with no page behind it
# is a 404. A frozen set in this package recorded which rules had one. The set is
# gone: "which rules have a page" can no longer differ from "which rules exist".
# tests/test_rule_pages.py builds the site and fails unless each registered
# rule's page sits exactly where this URL points.
#
# A rule's page is published when the docs are rebuilt, which is why
# mcp-security-index.yml also deploys on a change to agent_audit_kit/: a rule
# merged on a Tuesday must not 404 from its own "more info" link until Monday.
_HELP_URI_BASE = "https://sattyamjjain.github.io/agent-audit-kit/docs/rules"

SEVERITY_TO_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

SEVERITY_TO_SCORE: dict[Severity, str] = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "7.5",
    Severity.MEDIUM: "5.0",
    Severity.LOW: "2.0",
    Severity.INFO: "0.5",
}


def _help_uri(rule_id: str) -> str:
    """The rule's own help page.

    The trailing slash matters: the docs site is MkDocs with directory URLs, so
    `/rules/AAK-FOO-001` redirects and `/rules/AAK-FOO-001/` is the canonical
    address an ingester should cache.
    """
    return f"{_HELP_URI_BASE}/{rule_id}/"


def _build_fingerprint(finding: Finding) -> str:
    """Generate a full SHA-256 fingerprint for a finding."""
    data = f"{finding.rule_id}:{finding.file_path}:{finding.line_number or 0}:{finding.title}"
    return hashlib.sha256(data.encode()).hexdigest()


def _read_finding_line(finding: Finding, project_root: Path | None) -> str | None:
    """Best-effort read of the source line at `finding.line_number`.

    Used to build a *content-aware* partialFingerprint so GitHub Code
    Scanning dedupes the same alert across moves (line shifts) when the
    surrounding code hasn't changed, and flags it as new when the code
    DID change. Returns None if the file can't be read (binary, too
    large, not on disk).
    """
    if not finding.line_number or not finding.file_path:
        return None
    candidates: list[Path] = []
    if project_root:
        candidates.append(project_root / finding.file_path)
    candidates.append(Path(finding.file_path))
    for path in candidates:
        try:
            if not path.is_file():
                continue
            # Cap at 2MB to keep SARIF emission fast.
            if path.stat().st_size > 2_000_000:
                return None
            with path.open("r", encoding="utf-8", errors="replace") as fh:
                for i, line in enumerate(fh, start=1):
                    if i == finding.line_number:
                        return line.rstrip("\r\n")
        except OSError:
            continue
    return None


def _build_partial_fingerprint(finding: Finding, line_content: str | None) -> str:
    """SHA-256(line content + rule ID). Falls back to location-based hash
    when the line content can't be read so we always emit *something*
    stable for de-dup."""
    if line_content is not None:
        data = f"{line_content}\0{finding.rule_id}"
    else:
        data = f"{finding.rule_id}:{finding.file_path}:{finding.line_number or 0}"
    return hashlib.sha256(data.encode()).hexdigest()


def _rule_to_sarif(rule_id: str, index: int) -> dict:  # noqa: ARG001
    del index  # kept for call-site compat; SARIF rules[] index is positional
    """Convert a rule definition to a SARIF reportingDescriptor.

    Args:
        rule_id: The rule identifier.
        index: The index of this rule in the rules array.

    Returns:
        SARIF-compliant rule descriptor dictionary.
    """
    rule = RULES.get(rule_id)
    if not rule:
        return {
            "id": rule_id,
            "shortDescription": {"text": rule_id},
            "properties": {"precision": "high"},
        }

    tags = ["security", rule.category.value]
    if rule.cve_references:
        tags.extend(rule.cve_references)
    if rule.owasp_agentic_references:
        tags.extend(f"OWASP-Agentic-{r}" for r in rule.owasp_agentic_references)
    if rule.adversa_references:
        tags.extend(f"Adversa-{r}" for r in rule.adversa_references)
    if rule.incident_references:
        tags.extend(f"incident-{r}" for r in rule.incident_references)
    if rule.aicm_references:
        tags.extend(f"AICM-{r}" for r in rule.aicm_references)

    # Build help text with remediation and references
    help_text = rule.remediation
    help_markdown = f"**Remediation:** {rule.remediation}"

    references: list[str] = []
    if rule.cve_references:
        references.extend(rule.cve_references)
    if rule.owasp_mcp_references:
        references.extend(f"OWASP MCP Top 10: {r}" for r in rule.owasp_mcp_references)
    if rule.owasp_agentic_references:
        references.extend(f"OWASP Agentic: {r}" for r in rule.owasp_agentic_references)
    if rule.adversa_references:
        references.extend(f"Adversa: {r}" for r in rule.adversa_references)

    if references:
        help_text += "\n\nReferences:\n" + "\n".join(f"- {ref}" for ref in references)
        help_markdown += "\n\n**References:**\n" + "\n".join(f"- {ref}" for ref in references)

    return {
        "id": rule.rule_id,
        "name": rule.sarif_name or rule.rule_id.replace("-", ""),
        "shortDescription": {"text": rule.title},
        "fullDescription": {"text": rule.description},
        "helpUri": _help_uri(rule.rule_id),
        "help": {
            "text": help_text,
            "markdown": help_markdown,
        },
        "defaultConfiguration": {"level": SEVERITY_TO_LEVEL[rule.severity]},
        "properties": {
            "security-severity": SEVERITY_TO_SCORE[rule.severity],
            "precision": "high",
            "tags": tags,
        },
    }


FINGERPRINT_STRATEGIES = ("auto", "line-hash", "disabled")


def _finding_to_result(
    finding: Finding,
    rule_index_map: dict[str, int],
    project_root: Path | None = None,
    fingerprint_strategy: str = "auto",
) -> dict:
    """Convert a Finding to a SARIF result object.

    Args:
        finding: The finding to convert.
        rule_index_map: Mapping from rule_id to index in the rules array.
        project_root: used to resolve relative paths for content-aware
            partial-fingerprint hashing. Falls back to location-based
            hashing when the file can't be read.
    """
    location: dict = {
        "physicalLocation": {
            "artifactLocation": {
                "uri": finding.file_path,
                "uriBaseId": "%SRCROOT%",
            },
        }
    }
    if finding.line_number:
        location["physicalLocation"]["region"] = {"startLine": finding.line_number}

    result: dict = {
        "ruleId": finding.rule_id,
        "ruleIndex": rule_index_map.get(finding.rule_id, 0),
        "level": SEVERITY_TO_LEVEL[finding.severity],
        "message": {"text": finding.description},
        "locations": [location],
        "properties": {
            "security-severity": SEVERITY_TO_SCORE[finding.severity],
        },
    }

    if fingerprint_strategy != "disabled":
        full_fingerprint = _build_fingerprint(finding)
        result["fingerprints"] = {"primaryLocationFingerprint": full_fingerprint}
        if fingerprint_strategy == "line-hash":
            # Force content-hash mode even when source isn't on disk —
            # falls back to location-hash inside _build_partial_fingerprint
            # so the SARIF always validates.
            line_content = _read_finding_line(finding, project_root)
            partial_fingerprint = _build_partial_fingerprint(finding, line_content)
        else:  # "auto"
            line_content = _read_finding_line(finding, project_root)
            partial_fingerprint = _build_partial_fingerprint(finding, line_content)
        result["partialFingerprints"] = {
            "primaryLocationLineHash": partial_fingerprint,
        }

    if finding.evidence:
        result["message"]["text"] += f"\n\nEvidence: {finding.evidence}"

    # NOTE: do NOT emit a SARIF `fixes` object here. A `fixes[].fix` requires
    # `artifactChanges` (it describes a machine-applicable patch, not prose);
    # emitting one with only `description` makes every result invalid and
    # GitHub's codeql-action/upload-sarif rejects the whole file. The remediation
    # prose is already surfaced via the rule-level `help`/`helpMarkdown`; the
    # per-finding copy goes in a valid property bag.
    if finding.remediation:
        result.setdefault("properties", {})["remediation"] = finding.remediation

    # relatedLocations: other artifacts that together with the primary location
    # constitute the finding (e.g. the individual skills whose capability union
    # AAK-AGENT-COMPOSE-001 flags). A code-scanning UI links each one so the
    # finding is navigable to every contributing file, not just the anchor.
    related = []
    for rel in finding.related_locations:
        phys: dict = {
            "artifactLocation": {
                "uri": rel["file_path"],
                "uriBaseId": "%SRCROOT%",
            },
        }
        if rel.get("line_number"):
            phys["region"] = {"startLine": rel["line_number"]}
        entry: dict = {"physicalLocation": phys}
        if rel.get("message"):
            entry["message"] = {"text": rel["message"]}
        related.append(entry)
    if related:
        result["relatedLocations"] = related

    return result


def format_results(
    result: ScanResult,
    min_severity: Severity = Severity.LOW,
    project_root: Path | None = None,
    fingerprint_strategy: str = "auto",
) -> str:
    """Format scan results as SARIF 2.1.0 JSON for GitHub Code Scanning.

    Args:
        result: The scan result containing findings.
        min_severity: Minimum severity level to include.
        project_root: used for content-aware partialFingerprint hashing.
            When omitted, partial fingerprints fall back to
            location-based hashing.
        fingerprint_strategy: one of ``auto``, ``line-hash``, ``disabled``.
            - ``auto`` (default) — emit both full + partial fingerprints;
              use content hashing if source is co-located, location hash
              otherwise. Matches GitHub Code Scanning's expectation.
            - ``line-hash`` — same behaviour as ``auto`` today; kept as a
              forward-compat slot for when we add AST-based fingerprints.
            - ``disabled`` — emit no fingerprints. Useful for bespoke
              downstream processors that compute their own.
    """
    if fingerprint_strategy not in FINGERPRINT_STRATEGIES:
        raise ValueError(
            f"unknown fingerprint_strategy {fingerprint_strategy!r}; "
            f"expected one of {FINGERPRINT_STRATEGIES}"
        )
    filtered = result.findings_at_or_above(min_severity)

    # Build ordered rules list (preserving first-seen order, deduped)
    seen_rules: list[str] = []
    for finding in filtered:
        if finding.rule_id not in seen_rules:
            seen_rules.append(finding.rule_id)

    sarif_rules = [_rule_to_sarif(rule_id, idx) for idx, rule_id in enumerate(seen_rules)]
    rule_index_map = {rule_id: idx for idx, rule_id in enumerate(seen_rules)}

    sarif_doc: dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AgentAuditKit",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "informationUri": "https://github.com/sattyamjjain/agent-audit-kit",
                        "rules": sarif_rules,
                    }
                },
                "automationDetails": {
                    "id": "agent-audit-kit/",
                },
                # SARIF 2.1.0 §3.20: `invocations[].executionSuccessful` is the
                # schema's own answer to "did the tool run cleanly", and
                # `toolExecutionNotifications` (§3.20.21) is where a tool reports
                # its own failures. A crashed scanner is a tool-execution
                # problem, not a finding about the scanned code, so it belongs
                # here as well as in `results` -- GitHub code scanning and other
                # consumers read this field, and a run that reported zero results
                # with four dead scanners previously looked clean (issue #743).
                "invocations": [
                    {
                        "executionSuccessful": not result.incomplete,
                        "toolExecutionNotifications": [
                            _scanner_failure_notification(f)
                            for f in result.scanner_failures + result.llm_gaps
                        ] + _stale_feed_notifications(result.data_feeds)
                        + _no_agent_surface_notifications(result, min_severity, project_root),
                    }
                ],
                "results": [
                    _finding_to_result(f, rule_index_map, project_root, fingerprint_strategy)
                    for f in filtered
                ],
            }
        ],
    }
    # SARIF 2.1.0 §3.8: a run's property bag. How many agent surfaces the scanners
    # read, always, so a run with no results on a project that has none can be told
    # apart from a clean one without parsing the notification's text.
    properties: dict[str, Any] = {"agentSurfaceFiles": result.agent_surface_files}
    if result.data_feeds:
        # Which copy of each offline feed the scan read, when it was generated, and
        # for the malicious-release and advisory feeds how old it is (`ageDays`) and
        # whether that is too old (`stale`), so a clean result on a known-malicious
        # release can be told apart from a stale feed.
        properties["dataFeeds"] = result.data_feeds
    sarif_doc["runs"][0]["properties"] = properties

    return json.dumps(sarif_doc, indent=2)


def _no_agent_surface_notifications(
    result: ScanResult, min_severity: Severity, project_root: Path | None,
) -> list[dict]:
    """One `warning` notification (§3.58) when the scan read no agent surface and
    reports no result: the run succeeded, but an empty `results` array would read as
    a clean bill for agent configuration it never saw (`output.notices`)."""
    text = no_agent_surface_notice(result, min_severity, project_root)
    if text is None:
        return []
    return [
        {
            "level": "warning",
            "message": {"text": text},
            "descriptor": {"id": NO_AGENT_SURFACE_NOTICE_ID},
        }
    ]


def _stale_feed_notifications(data_feeds: dict[str, dict[str, str]]) -> list[dict]:
    """One notification (§3.58) per stale feed: a run that read an old
    malicious-release or advisory feed ran, but what it checked against is old,
    which is a fact about the tool's run rather than a finding in the code. Its
    level is `note` for the copy bundled with the release and `warning` for a
    cached copy or an unreadable feed (`malicious_feed.stale_feed_level`)."""
    return [
        {
            "level": stale_feed_level(data_feeds[key]),
            "message": {"text": text},
            "properties": {
                "feed": key,
                "origin": data_feeds[key].get("origin", ""),
                "generatedAt": data_feeds[key].get("generatedAt", ""),
                "ageDays": data_feeds[key].get("ageDays", "unknown"),
            },
        }
        for key, text in stale_feed_notices(data_feeds)
    ]


def _scanner_failure_notification(finding) -> dict:
    """A SARIF `notification` object (§3.58) for one scanner failure: a
    scanner that crashed, one file a scanner refused, or a tool `--llm-scan`
    did not analyze."""
    if finding.rule_id == LLM_INCOMPLETE_RULE_ID:
        text = f"--llm-scan did not analyze a tool. {finding.evidence}"
    else:
        text = (
            f"Scanner did not finish (a crash or a refused file); the rules it "
            f"owns were not evaluated where it stopped. {finding.evidence}"
        )
    return {
        "level": "error",
        "message": {"text": text},
        "descriptor": {"id": finding.rule_id},
    }
