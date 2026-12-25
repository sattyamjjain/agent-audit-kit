from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agent_audit_kit import __version__
from agent_audit_kit.malicious_feed import stale_feed_level, stale_feed_notices
from agent_audit_kit.models import (
    LIVE_INCOMPLETE_RULE_ID, LLM_INCOMPLETE_RULE_ID, Finding, Notice, ScanResult, Severity, Suppression,
)
from agent_audit_kit.output.notices import (
    NO_AGENT_SURFACE_NOTICE_ID,
    SUPPRESSION_NOTICE_ID,
    no_agent_surface_notice,
)
from agent_audit_kit.rules.links import HELP_URI_BASE, help_uri, rule_help_uri
from agent_audit_kit.rules.lookup import lookup
from agent_audit_kit.rules.precision import sarif_precision
from agent_audit_kit.sarif.fingerprints import (
    LineCache,
    full_fingerprint,
    partial_fingerprint,
    partial_fingerprint_from_line,
)

# The rule-page URL and the fingerprints moved to `rules/links.py` and
# `sarif/fingerprints.py`, which the JSON report (and the suppressions that key
# on a fingerprint) share. These names stay for the code and tests that import
# them from here; the values are unchanged.
_HELP_URI_BASE = HELP_URI_BASE
_help_uri = help_uri
_build_fingerprint = full_fingerprint
_build_partial_fingerprint = partial_fingerprint_from_line


def _read_finding_line(finding: Finding, project_root: Path | None) -> str | None:
    """The source line at `finding.line_number`, or None (`LineCache.line`)."""
    return LineCache(project_root).line(finding.file_path, finding.line_number)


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


#: GitHub code scanning rejects a whole SARIF file when one rule carries more than
#: 20 tags, and shows the first 10 ("SARIF data limits" in GitHub's SARIF support
#: docs). A pin rule can name dozens of CVEs (one Langflow rule names 80), which
#: before this cap made any upload that reported it fail.
SARIF_MAX_TAGS = 20


def _rule_tags(rule: Any) -> list[str]:
    """A rule's SARIF tags: security and the category, the CVEs, then every framework id.

    When they do not fit in `SARIF_MAX_TAGS`, CVE tags are dropped first, since
    each CVE stays listed under the help text's references; then tags from the end.
    Tags are rule metadata, not fingerprints, so a changed tag never re-keys an alert.
    """
    head = ["security", rule.category.value]
    rest = [
        *(f"OWASP-Agentic-{r}" for r in rule.owasp_agentic_references),
        *(f"Adversa-{r}" for r in rule.adversa_references),
        *(f"incident-{r}" for r in rule.incident_references),
        *(f"AICM-{r}" for r in rule.aicm_references),
        *(f"OWASP-MCP-{r}" for r in rule.owasp_mcp_references),
        *(f"OWASP-AST-{r}" for r in rule.owasp_ast_references),
        *(f"OWASP-LLM-{r}" for r in getattr(rule, "owasp_llm_references", [])),
        *(f"ATLAS-{r}" for r in getattr(rule, "atlas_references", [])),
        *(f"CoSAI-{r}" for r in getattr(rule, "cosai_mcp_references", [])),
        # These two ids already carry their framework's name (NIST-600-1-09, MAESTRO-L4).
        *getattr(rule, "nist_ai_600_1_references", []),
        *getattr(rule, "maestro_references", []),
    ]
    room = max(SARIF_MAX_TAGS - len(head) - len(rest), 0)
    return (head + list(rule.cve_references)[:room] + rest)[:SARIF_MAX_TAGS]


#: The schema-4 reference fields, as the help text names them.
_FRAMEWORK_LABELS: tuple[tuple[str, str], ...] = (
    ("owasp_llm_references", "OWASP LLM Top 10 2025"),
    ("atlas_references", "MITRE ATLAS"),
    ("cosai_mcp_references", "CoSAI MCP threats"),
    ("nist_ai_600_1_references", "NIST AI 600-1"),
    ("maestro_references", "CSA MAESTRO"),
)


def _framework_references(rule: object) -> list[str]:
    """One help line per schema-4 framework the rule maps to, saying when the
    mapping was derived rather than reviewed by a person (`rules/taxonomy_map.py`)."""
    provenance = getattr(rule, "reference_provenance", {}) or {}
    lines: list[str] = []
    for field_name, label in _FRAMEWORK_LABELS:
        ids = getattr(rule, field_name, []) or []
        if ids:
            how = provenance.get(field_name, "derived")
            lines.append(f"{label} ({how}): {', '.join(ids)}")
    return lines


def _rule_to_sarif(rule_id: str, index: int) -> dict:  # noqa: ARG001
    del index  # kept for call-site compat; SARIF rules[] index is positional
    """Convert a rule definition to a SARIF reportingDescriptor.

    Args:
        rule_id: The rule identifier.
        index: The index of this rule in the rules array.

    Returns:
        SARIF-compliant rule descriptor dictionary.
    """
    rule = lookup(rule_id)
    if not rule:
        # Nothing is known about it, so no precision is claimed either.
        return {"id": rule_id, "shortDescription": {"text": rule_id}}

    custom = getattr(rule, "origin", "") == "custom"
    tags = _rule_tags(rule)
    if custom:
        # A team's own rule, from a rule file: the tag says so in the Security tab.
        tags = tags[: SARIF_MAX_TAGS - 1] + ["custom"]

    # Help: the remediation, what the rule does not catch (its documented
    # limitations, which only its page carried before), then the references.
    help_text = rule.remediation
    help_markdown = f"**Remediation:** {rule.remediation}"
    limitations = (getattr(rule, "limitations", "") or "").strip()
    if limitations:
        help_text += f"\n\nLimitations: {limitations}"
        help_markdown += f"\n\n**Limitations:** {limitations}"

    references: list[str] = []
    if rule.cve_references:
        references.extend(rule.cve_references)
    if rule.owasp_mcp_references:
        references.extend(f"OWASP MCP Top 10: {r}" for r in rule.owasp_mcp_references)
    if rule.owasp_agentic_references:
        references.extend(f"OWASP Agentic: {r}" for r in rule.owasp_agentic_references)
    if rule.adversa_references:
        references.extend(f"Adversa: {r}" for r in rule.adversa_references)
    references.extend(_framework_references(rule))
    if custom:
        references.extend(getattr(rule, "references", []))

    if references:
        help_text += "\n\nReferences:\n" + "\n".join(f"- {ref}" for ref in references)
        help_markdown += "\n\n**References:**\n" + "\n".join(f"- {ref}" for ref in references)

    descriptor: dict[str, Any] = {
        "id": rule.rule_id,
        "name": rule.sarif_name or rule.rule_id.replace("-", ""),
        "shortDescription": {"text": rule.title},
        "fullDescription": {"text": rule.description},
        "helpUri": rule_help_uri(rule.rule_id),
        "help": {
            "text": help_text,
            "markdown": help_markdown,
        },
        "defaultConfiguration": {"level": SEVERITY_TO_LEVEL[rule.severity]},
        "properties": {
            "security-severity": SEVERITY_TO_SCORE[rule.severity],
            "tags": tags,
        },
    }
    # Only a level a benchmark measured for this rule; most rules claim none.
    level = sarif_precision(rule.rule_id)
    if level:
        descriptor["properties"]["precision"] = level
    if descriptor["helpUri"] is None:
        # A custom rule without `help-uri` has no page, and a SARIF helpUri must be a URI.
        del descriptor["helpUri"]
    if custom:
        descriptor["properties"]["aakOrigin"] = "custom"
        descriptor["properties"]["aakRuleSource"] = getattr(rule, "source", "")
    return descriptor


FINGERPRINT_STRATEGIES = ("auto", "line-hash", "disabled")


def _artifact_location(path: str) -> dict[str, str]:
    """A result's `artifactLocation`: relative to `%SRCROOT%` for a project file, a
    `file:` URI for an absolute path (a user's or a machine-wide config, read under
    `--include-user-config` or `aak scan --machine`), which no base resolves."""
    native = Path(path)
    if native.is_absolute():
        return {"uri": native.as_uri()}
    return {"uri": path, "uriBaseId": "%SRCROOT%"}


def _finding_to_result(
    finding: Finding,
    rule_index_map: dict[str, int],
    project_root: Path | None = None,
    fingerprint_strategy: str = "auto",
    line_cache: LineCache | None = None,
) -> dict:
    """Convert a Finding to a SARIF result object.

    Args:
        finding: The finding to convert.
        rule_index_map: Mapping from rule_id to index in the rules array.
        project_root: used to resolve relative paths for content-aware
            partial-fingerprint hashing. Falls back to location-based
            hashing when the file can't be read.
        line_cache: the source lines read so far, shared by every result of a
            report; one is made from `project_root` when it is None.
    """
    location: dict = {"physicalLocation": {"artifactLocation": _artifact_location(finding.file_path)}}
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
        result["fingerprints"] = {"primaryLocationFingerprint": full_fingerprint(finding)}
        # "auto" and "line-hash" are the same today: the content hash of the
        # finding's line, or the location hash when that line cannot be read,
        # so the SARIF always validates (`sarif/fingerprints.py`).
        cache = line_cache if line_cache is not None else LineCache(project_root)
        result["partialFingerprints"] = {
            "primaryLocationLineHash": partial_fingerprint(finding, cache),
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
    if finding.original_severity is not None:
        # `level` follows the severity a policy's or repository's override set; the
        # registry's is kept here.
        result.setdefault("properties", {})["originalSeverity"] = finding.original_severity.value
    # Only when the tree holds a nested .agent-audit-kit.yml (`config_tree`): the config
    # that governs the finding's file, and the owner and business unit it names.
    for key, value in (("aakConfig", finding.config), ("aakOwner", finding.owner),
                       ("aakBusinessUnit", finding.business_unit)):
        if value is not None:
            result.setdefault("properties", {})[key] = value

    # relatedLocations: other artifacts that together with the primary location
    # constitute the finding (e.g. the individual skills whose capability union
    # AAK-AGENT-COMPOSE-001 flags). A code-scanning UI links each one so the
    # finding is navigable to every contributing file, not just the anchor.
    related = []
    for rel in finding.related_locations:
        phys: dict = {"artifactLocation": _artifact_location(rel["file_path"])}
        if rel.get("line_number"):
            phys["region"] = {"startLine": rel["line_number"]}
        entry: dict = {"physicalLocation": phys}
        if rel.get("message"):
            entry["message"] = {"text": rel["message"]}
        related.append(entry)
    if related:
        result["relatedLocations"] = related

    if finding.suppression is not None:
        result["suppressions"] = [_suppression_to_sarif(finding.suppression)]

    return result


def _suppression_to_sarif(suppression: Suppression) -> dict:
    """A SARIF 2.1.0 `suppression` object (§3.35).

    ``inSource`` for an `aak-ignore` comment, with the comment's location;
    ``external`` for a waiver or the baseline. ``status`` is ``accepted``, or
    ``rejected`` on a finding whose waiver expired (an open result). The AAK
    details go in the property bag: which mechanism, where it is written, and a
    waiver's owner, expiry and ticket.
    """
    entry: dict[str, Any] = {
        "kind": "inSource" if suppression.kind == "inline" else "external",
        "status": suppression.status,
        "justification": suppression.justification,
    }
    if suppression.kind == "inline" and suppression.path:
        phys: dict[str, Any] = {"artifactLocation": {"uri": suppression.path, "uriBaseId": "%SRCROOT%"}}
        if suppression.line:
            phys["region"] = {"startLine": suppression.line}
        entry["location"] = {"physicalLocation": phys}
    properties: dict[str, Any] = {"aakKind": suppression.kind, "source": suppression.source}
    if suppression.kind == "waiver":
        properties.update(owner=suppression.owner, expires=suppression.expires, ticket=suppression.ticket)
    entry["properties"] = properties
    return entry


def format_results(
    result: ScanResult,
    min_severity: Severity = Severity.LOW,
    project_root: Path | None = None,
    fingerprint_strategy: str = "auto",
    *,
    line_cache: LineCache | None = None,
    include_suppressed: bool = True,
    split_by_config: bool = False,
    started: datetime | None = None,
    finished: datetime | None = None,
    exit_code: int | None = None,
    version_control: dict[str, Any] | None = None,
) -> str:
    """Format scan results as SARIF 2.1.0 JSON for GitHub Code Scanning.

    Every key this writes is listed in docs/reference/sarif.md
    (tests/test_sarif_properties_doc.py).

    Args:
        result: The scan result containing findings.
        min_severity: Minimum severity level to include.
        project_root: used for content-aware partialFingerprint hashing.
            When omitted, a finding's path is read relative to the working
            directory, and one that is not found there gets the
            location-based hash.
        line_cache: the `LineCache` the caller already holds, so a file read
            for one report is not read again for another; when None, one is
            made from `project_root` and each file is read once.
        fingerprint_strategy: one of ``auto``, ``line-hash``, ``disabled``.
            - ``auto`` (default) — emit both full + partial fingerprints;
              use content hashing if source is co-located, location hash
              otherwise. Matches GitHub Code Scanning's expectation.
            - ``line-hash`` — same behaviour as ``auto`` today; kept as a
              forward-compat slot for when we add AST-based fingerprints.
            - ``disabled`` — emit no fingerprints. Useful for bespoke
              downstream processors that compute their own.
        include_suppressed: also write each suppressed finding (at or above
            ``min_severity``) as a result carrying `suppressions`, after the
            open ones. GitHub code scanning ignores that property and opens
            an alert for each, which is why the GitHub Action passes
            ``--sarif-suppressed omit``.
        split_by_config: one run for the root and one for each nested
            `.agent-audit-kit.yml` (`result.config_scopes`), each finding in the
            run of the config that governs it, each run's `automationDetails.id`
            `agent-audit-kit/<directory>/`, so GitHub tracks each as its own
            category; the root's run keeps the notifications and properties. A
            run is written for every config, with or without results, so fixing a
            package's last finding closes its alerts.
        started, finished: when the scan started and finished, written as each
            invocation's `startTimeUtc` and `endTimeUtc` (SARIF 2.1.0 3.20.7,
            3.20.8); left out when None.
        exit_code: the code the command exits with (`exitCode`, 3.20.9), which
            `aak scan` decides before it writes any report; left out when None,
            as for a one-file check that is not a process of its own.
        version_control: the checkout the scan read (`vcs.version_control`),
            written as the run's `versionControlProvenance` (3.23); left out when
            None.
    """
    if fingerprint_strategy not in FINGERPRINT_STRATEGIES:
        raise ValueError(
            f"unknown fingerprint_strategy {fingerprint_strategy!r}; "
            f"expected one of {FINGERPRINT_STRATEGIES}"
        )
    filtered = result.findings_at_or_above(min_severity)
    if include_suppressed:
        filtered = filtered + [f for f in result.suppressed if f.severity >= min_severity]
    cache = line_cache if line_cache is not None else LineCache(project_root)
    groups = _by_config(filtered, result.config_scopes) if split_by_config else {"": filtered}
    runs = [
        _run(scope, findings, result, project_root, fingerprint_strategy, cache, min_severity)
        for scope, findings in groups.items()
    ]
    # One process ran every run, so each run's invocation carries its times and exit
    # code, and each run names the checkout.
    invocation = _invocation_record(started, finished, exit_code)
    for run in runs:
        run["invocations"][0].update(invocation)
        if version_control:
            run["versionControlProvenance"] = [version_control]
    sarif_doc: dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": runs,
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
    if result.analysis:
        # Per language, whether AAK-TAINT-* ran as data flow or as the pattern
        # fallback (no grammar installed), and on how many files.
        properties["aakAnalysis"] = result.analysis
    if result.advisory_hidden:
        # Findings of advisory-tier rules (`rules.tiers`) the scan or check left out of
        # `results` because `--include-advisory` was not given; written only then.
        properties["advisoryHidden"] = result.advisory_hidden
    if result.policy is not None:
        # The org policy in force, as JSON's top-level `policy`; written only then.
        properties["policy"] = result.policy
    sarif_doc["runs"][0]["properties"] = properties
    if result.notices:
        # Suppression notices (SARIF 2.1.0 §3.20.22): about how the run was
        # configured, so written only when there is one.
        sarif_doc["runs"][0]["invocations"][0]["toolConfigurationNotifications"] = [
            _suppression_notification(n) for n in result.notices
        ]

    return json.dumps(sarif_doc, indent=2)


def _invocation_record(started: datetime | None, finished: datetime | None, exit_code: int | None) -> dict[str, Any]:
    """`exitCode`, `startTimeUtc` and `endTimeUtc`, each only when known."""
    record: dict[str, Any] = {}
    if exit_code is not None:
        record["exitCode"] = exit_code
    if started is not None:
        record["startTimeUtc"] = _utc(started)
    if finished is not None:
        record["endTimeUtc"] = _utc(finished)
    return record


def _utc(when: datetime) -> str:
    """SARIF's date-time form (3.9): UTC, to the millisecond, with a `Z`."""
    return when.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _by_config(findings: list[Finding], scopes: list[str]) -> dict[str, list[Finding]]:
    """The findings by the directory of the nested config that governs each ("" for
    the root's), with an entry for every config in `scopes`, root first."""
    groups: dict[str, list[Finding]] = {"": []}
    groups.update((scope, []) for scope in scopes)
    suffix = "/.agent-audit-kit.yml"
    for finding in findings:
        config = finding.config or ""
        scope = config[: -len(suffix)] if config.endswith(suffix) else ""
        groups[scope if scope in groups else ""].append(finding)
    return groups


def _run(
    scope: str,
    filtered: list[Finding],
    result: ScanResult,
    project_root: Path | None,
    fingerprint_strategy: str,
    cache: LineCache,
    min_severity: Severity,
) -> dict[str, Any]:
    """One SARIF run of `filtered`: the root's (`scope` "") carries the tool
    notifications; a nested config's names its config in the run's properties."""
    # Build ordered rules list (preserving first-seen order, deduped)
    seen_rules: list[str] = []
    for finding in filtered:
        if finding.rule_id not in seen_rules:
            seen_rules.append(finding.rule_id)

    sarif_rules = [_rule_to_sarif(rule_id, idx) for idx, rule_id in enumerate(seen_rules)]
    rule_index_map = {rule_id: idx for idx, rule_id in enumerate(seen_rules)}
    notifications: list[dict] = []
    if not scope:
        notifications = [
            _scanner_failure_notification(f) for f in result.scanner_failures + result.llm_gaps + result.live_gaps
        ] + _stale_feed_notifications(result.data_feeds) + _no_agent_surface_notifications(
            result, min_severity, project_root,
        )
    run: dict[str, Any] = {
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
            "id": f"agent-audit-kit/{scope}/" if scope else "agent-audit-kit/",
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
                "toolExecutionNotifications": notifications,
            }
        ],
        "results": [
            _with_baseline_state(
                _finding_to_result(f, rule_index_map, project_root, fingerprint_strategy, cache),
                f, result.baseline_file,
            )
            for f in filtered
        ],
    }
    if scope:
        # `--split-by-config`: the nested config this run reports for.
        run["properties"] = {"aakConfig": f"{scope}/.agent-audit-kit.yml"}
    return run


def _with_baseline_state(sarif_result: dict, finding: Finding, baseline_file: str | None) -> dict:
    """SARIF `baselineState` (§3.27.24) when the scan matched a baseline:
    ``unchanged`` for a result the baseline accepted, ``new`` for any other."""
    if baseline_file is not None:
        accepted = finding.suppression is not None and finding.suppression.kind == "baseline"
        sarif_result["baselineState"] = "unchanged" if accepted else "new"
    return sarif_result


def _suppression_notification(notice: Notice) -> dict:
    """A tool configuration notification (§3.20.22, §3.58) for one suppression
    notice: an `aak-ignore` comment that is malformed or not allowed, an expired,
    expiring, long or unused waiver, stale baseline entries."""
    entry: dict[str, Any] = {
        "level": notice.level,
        "message": {"text": notice.message},
        "descriptor": {"id": SUPPRESSION_NOTICE_ID},
        "properties": {"aakNotice": notice.kind},
    }
    if notice.path:
        phys: dict[str, Any] = {"artifactLocation": {"uri": notice.path, "uriBaseId": "%SRCROOT%"}}
        if notice.line:
            phys["region"] = {"startLine": notice.line}
        entry["locations"] = [{"physicalLocation": phys}]
    return entry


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
    scanner that crashed, one file a scanner refused, a tool `--llm-scan`
    did not analyze, or a server `--live` could not list."""
    if finding.rule_id == LLM_INCOMPLETE_RULE_ID:
        text = f"--llm-scan did not analyze a tool. {finding.evidence}"
    elif finding.rule_id == LIVE_INCOMPLETE_RULE_ID:
        text = f"--live could not list a server. {finding.evidence}"
    else:
        text = (
            f"Scanner did not finish (a crash, a refused file or the time budget); the rules it "
            f"owns were not evaluated where it stopped. {finding.evidence}"
        )
    return {
        "level": "error",
        "message": {"text": text},
        "descriptor": {"id": finding.rule_id},
    }
