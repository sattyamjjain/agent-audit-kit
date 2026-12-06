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
from pathlib import Path
from typing import Any

from agent_audit_kit.engine import _data_feeds
from agent_audit_kit.models import ScanResult
from agent_audit_kit.output.sarif import format_results
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.sarif.diff import diff_sarif
from agent_audit_kit.scanners._helpers import make_finding

REPO_ROOT = Path(__file__).resolve().parent.parent
PAGE = REPO_ROOT / "docs" / "reference" / "sarif.md"

#: Objects whose own keys the page documents, besides every property bag.
DOCUMENTED_OBJECTS = (
    "automationDetails",
    "invocations",
    "toolExecutionNotifications",
    "fingerprints",
    "partialFingerprints",
    "relatedLocations",
)


def _stale_feeds() -> dict[str, dict[str, str]]:
    feeds = _data_feeds()
    feeds["maliciousReleases"].update({"origin": "cached", "ageDays": "40.0", "stale": "true"})
    feeds["knownVulnerabilities"].update({"ageDays": "9.0", "stale": "true"})
    return feeds


def _busy_result() -> ScanResult:
    rule_id = next(rid for rid, rule in RULES.items() if rule.remediation and rule.incident_references)
    finding = make_finding(rule_id, "skills/a/SKILL.md", "evidence", 2)
    finding.related_locations = [{"file_path": "skills/b/SKILL.md", "line_number": 3, "message": "with this"}]
    failure = make_finding("AAK-INTERNAL-SCANNER-FAIL", "", "scanner='Agent config' error=RuntimeError: boom")
    gap = make_finding("AAK-LLM-002", ".mcp.json", "tool 'x' not analyzed: no credential")
    result = ScanResult(
        findings=[finding, failure, gap], files_scanned=2, data_feeds=_stale_feeds(), agent_surface_files=1,
    )
    result.score, result.grade = 70, "C"
    return result


def _documents(tmp_path: Path) -> list[dict[str, Any]]:
    busy = json.loads(format_results(_busy_result(), project_root=tmp_path))
    empty = json.loads(format_results(ScanResult(data_feeds=_data_feeds()), project_root=tmp_path))
    diffed = diff_sarif(empty, busy)
    return [busy, empty, diffed]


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
        "descriptor", "feed", "ageDays", "dataFeeds", "agentSurfaceFiles",
        "security-severity", "precision", "tags", "remediation",
        "primaryLocationFingerprint", "primaryLocationLineHash", "relatedLocations",
        "aak_diff_state", "aak_diff_summary", "newly_introduced",
    }
    assert expected <= keys, sorted(expected - keys)


def test_the_page_gives_both_fingerprint_formulas() -> None:
    page = PAGE.read_text(encoding="utf-8")
    assert "rule_id:file_path:line:title" in page
    assert "line text, NUL, rule_id" in page
    assert "rule_id:file_path:line" in page
