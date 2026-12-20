"""docs/reference/sarif.md names every key AAK writes into a SARIF document.

The property bags (`properties` on the run, each rule, each result and each
notification) and the run-level objects GitHub and other ingesters read
(`automationDetails`, `invocations`, `fingerprints`, `partialFingerprints`) were
documented nowhere, so a consumer had to read `output/sarif.py`. This builds SARIF
from results that exercise every branch the writer has (a scanner failure, an
`--llm-scan` gap, a stale feed, related locations, a remediation, the
no-agent-surface notice, `aak diff`) and fails on any key the page does not name
in backticks.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agent_audit_kit.custom_rules import CustomRule, load_rule_file, make_custom_finding
from agent_audit_kit.engine import _data_feeds
from agent_audit_kit.models import Notice, ScanResult, Severity, Suppression
from agent_audit_kit.output.sarif import format_results
from agent_audit_kit.rules import lookup
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.sarif.diff import diff_sarif
from agent_audit_kit.scanners._helpers import make_finding

REPO_ROOT = Path(__file__).resolve().parent.parent
PAGE = REPO_ROOT / "docs" / "reference" / "sarif.md"
EXAMPLE_RULES = REPO_ROOT / "examples" / "custom-rules" / "npx-unpinned.yml"

#: Objects whose own keys the page documents, besides every property bag.
DOCUMENTED_OBJECTS = (
    "automationDetails",
    "invocations",
    "toolExecutionNotifications",
    "fingerprints",
    "partialFingerprints",
    "relatedLocations",
    "suppressions",
    "toolConfigurationNotifications",
    "versionControlProvenance",
)


def _stale_feeds() -> dict[str, dict[str, str]]:
    feeds = _data_feeds()
    feeds["maliciousReleases"].update({"origin": "cached", "ageDays": "40.0", "stale": "true"})
    feeds["knownVulnerabilities"].update({"ageDays": "9.0", "stale": "true"})
    return feeds


def _custom_rule() -> CustomRule:
    rules = load_rule_file(EXAMPLE_RULES, "examples/custom-rules/npx-unpinned.yml")
    return rules[0]


def _busy_result() -> ScanResult:
    rule_id = next(rid for rid, rule in RULES.items() if rule.remediation and rule.incident_references)
    finding = make_finding(rule_id, "skills/a/SKILL.md", "evidence", 2)
    finding.related_locations = [{"file_path": "skills/b/SKILL.md", "line_number": 3, "message": "with this"}]
    failure = make_finding("AAK-INTERNAL-SCANNER-FAIL", "", "scanner='Agent config' error=RuntimeError: boom")
    gap = make_finding("AAK-LLM-002", ".mcp.json", "tool 'x' not analyzed: no credential")
    custom = make_custom_finding(_custom_rule(), ".mcp.json", "server acme", 3)
    # A rule a benchmark measured, so its descriptor claims a `precision`.
    measured = make_finding("AAK-PQC-KEX-001", "nginx.conf", "ssl_ecdh_curve X25519", 3)
    result = ScanResult(
        findings=[finding, failure, gap, custom, measured], files_scanned=2, data_feeds=_stale_feeds(), agent_surface_files=1,
        analysis={"typescript": {"status": "data-flow", "grammar": "tree-sitter-typescript 0.23.2",
                                 "candidateFiles": "1", "analysedFiles": "1"}},
    )
    result.score, result.grade = 70, "C"
    result.advisory_hidden = 2
    # An org policy in force, and a finding its severity override raised.
    result.policy = {"name": "acme", "source": "policy.yml", "sha256": "0" * 64, "clamps": "1", "overrides": "1"}
    finding.original_severity, finding.severity = finding.severity, Severity.CRITICAL
    # A suppressed finding of each kind, an expired waiver's open one, a notice,
    # and a baseline, so `suppressions`, `baselineState` and the configuration
    # notifications are written.
    waived = make_finding(rule_id, "a.py", "evidence", 3)
    waived.suppression = Suppression(
        "waiver", "accepted", "lab", ".agent-audit-kit.yml waivers[0]",
        owner="sec@example.com", expires="2099-12-31", ticket="SEC-1",
    )
    commented = make_finding(rule_id, "a.py", "evidence", 4)
    commented.suppression = Suppression("inline", "accepted", "fine", "a.py:3", path="a.py", line=3)
    baselined = make_finding(rule_id, "a.py", "evidence", 5)
    baselined.suppression = Suppression("baseline", "accepted", "accepted in the baseline b.json", "b.json")
    finding.suppression = Suppression("waiver", "rejected", "old", ".agent-audit-kit.yml waivers[1]", owner="o", expires="2000-01-01")
    result.suppressed = [waived, commented, baselined]
    result.notices = [
        Notice("inline-invalid", "aak-ignore suppresses nothing", "a.py", 9), Notice("waiver-unused", "unused"),
        Notice("custom-rule-cap", "CUSTOM-X stopped at 100 findings in this file", ".mcp.json"),
    ]
    result.baseline_file = "b.json"
    # A nested .agent-audit-kit.yml governs the finding's file and names its owner.
    finding.config, finding.owner, finding.business_unit = "skills/.agent-audit-kit.yml", "team-a", "payments"
    result.config_scopes = ["skills"]
    return result


#: What `aak scan` adds about its own process: the times, the exit code, the checkout.
_PROCESS = {
    "started": datetime(2026, 12, 20, 9, 30, tzinfo=timezone.utc),
    "finished": datetime(2026, 12, 20, 9, 31, tzinfo=timezone.utc),
    "exit_code": 1,
    "version_control": {"repositoryUri": "https://github.com/acme/tools", "revisionId": "0" * 40, "branch": "main",
                        "mappedTo": {"uriBaseId": "%SRCROOT%"}},
}


def _documents(tmp_path: Path) -> list[dict[str, Any]]:
    with lookup.active([_custom_rule()]):
        busy = json.loads(format_results(_busy_result(), project_root=tmp_path, **_PROCESS))
        split = json.loads(format_results(_busy_result(), project_root=tmp_path, split_by_config=True, **_PROCESS))
    empty = json.loads(format_results(ScanResult(data_feeds=_data_feeds()), project_root=tmp_path))
    diffed = diff_sarif(empty, busy)
    return [busy, empty, diffed, split]


def _collect(node: Any, keys: set[str], inside: bool = False) -> None:
    """Every key under a `properties` object (at any depth) or one of
    `DOCUMENTED_OBJECTS`, and the names of those objects themselves."""
    if isinstance(node, list):
        for item in node:
            _collect(item, keys, inside)
        return
    if not isinstance(node, dict):
        return
    for key, value in node.items():
        if inside:
            keys.add(key)
        if key == "properties" or key in DOCUMENTED_OBJECTS:
            keys.add(key)
            _collect(value, keys, inside=True)
        else:
            _collect(value, keys, inside)


def test_every_key_aak_writes_is_on_the_page(tmp_path: Path) -> None:
    keys: set[str] = set()
    for doc in _documents(tmp_path):
        _collect(doc, keys)
    page = PAGE.read_text(encoding="utf-8")
    missing = sorted(k for k in keys if f"`{k}`" not in page)
    assert not missing, f"SARIF keys docs/reference/sarif.md does not name in backticks: {missing}"


def test_the_documents_exercise_every_branch(tmp_path: Path) -> None:
    """Guard on the test itself: each part of the writer the page covers shows up."""
    keys: set[str] = set()
    for doc in _documents(tmp_path):
        _collect(doc, keys)
    expected = {
        "automationDetails", "invocations", "toolExecutionNotifications", "executionSuccessful",
        "descriptor", "feed", "ageDays", "dataFeeds", "agentSurfaceFiles", "aakAnalysis", "candidateFiles",
        "advisoryHidden", "policy", "sha256", "clamps", "overrides", "originalSeverity",
        "security-severity", "precision", "tags", "remediation",
        "primaryLocationFingerprint", "primaryLocationLineHash", "relatedLocations",
        "aak_diff_state", "aak_diff_summary", "newly_introduced",
        "suppressions", "toolConfigurationNotifications", "aakKind", "aakNotice", "owner", "expires",
        "ticket", "justification", "status", "kind", "aakOrigin", "aakRuleSource",
        "aakConfig", "aakOwner", "aakBusinessUnit",
        "exitCode", "startTimeUtc", "endTimeUtc", "versionControlProvenance", "repositoryUri", "revisionId",
        "branch", "mappedTo", "uriBaseId",
    }
    assert expected <= keys, sorted(expected - keys)


def test_the_page_gives_both_fingerprint_formulas() -> None:
    page = PAGE.read_text(encoding="utf-8")
    assert "rule_id:file_path:line:title" in page
    assert "line text, NUL, rule_id" in page
    assert "rule_id:file_path:line" in page
