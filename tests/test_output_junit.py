"""`aak scan --format junit`: the JUnit XML a CI test tab reads (output/junit.py)."""

from __future__ import annotations

import random
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

import pytest

from agent_audit_kit.models import ScanResult, Suppression
from agent_audit_kit.output import junit
from agent_audit_kit.scanners._helpers import make_finding

FIXTURES = Path(__file__).parent / "fixtures"
STARTED = datetime(2026, 12, 7, 9, 30, 0, tzinfo=timezone.utc)


def _render(result: ScanResult, **kwargs: object) -> ET.Element:
    text = junit.format_results(result, started=STARTED, **kwargs)  # type: ignore[arg-type]
    return ET.fromstring(text.encode("utf-8"))


def _cases(root: ET.Element) -> list[ET.Element]:
    return list(root.iter("testcase"))


def _finding_cases(root: ET.Element) -> list[ET.Element]:
    return [c for c in _cases(root) if c.get("classname") != junit.SUITE_NAME]


def _two_findings() -> ScanResult:
    return ScanResult(findings=[
        make_finding("AAK-TRANSPORT-001", ".mcp.json", "Server 'x' URL: http://h/sse", 4),   # CRITICAL
        make_finding("AAK-MCP-005", ".mcp.json", "npx -y some-server", 9),            # MEDIUM
    ], scan_duration_ms=1234.5)


def test_a_clean_run_has_one_passing_summary_case() -> None:
    root = _render(ScanResult(scan_duration_ms=10.0))
    assert root.tag == "testsuites" and root.get("name") == junit.SUITE_NAME
    suites = root.findall("testsuite")
    assert len(suites) == 1
    suite = suites[0]
    assert (suite.get("tests"), suite.get("failures"), suite.get("errors"), suite.get("skipped")) == ("1", "0", "0", "0")
    assert suite.get("timestamp") == "2026-12-07T09:30:00"
    [case] = _cases(root)
    assert (case.get("classname"), case.get("name")) == (junit.SUITE_NAME, "scan completed")
    assert list(case) == []


def test_properties_name_the_run() -> None:
    root = _render(ScanResult(), fail_on="high")
    props = {p.get("name"): p.get("value") for p in root.iter("property")}
    assert props["aak.fail_on"] == "high"
    assert props["aak.min_severity"] == "low"
    assert props["aak.version"]


@pytest.mark.parametrize(
    ("fail_on", "failing"),
    [("none", set()), ("critical", {"AAK-TRANSPORT-001"}), ("high", {"AAK-TRANSPORT-001"}),
     ("medium", {"AAK-TRANSPORT-001", "AAK-MCP-005"})],
)
def test_a_finding_fails_exactly_when_the_gate_would(fail_on: str, failing: set[str]) -> None:
    root = _render(_two_findings(), fail_on=fail_on)
    cases = _finding_cases(root)
    assert {c.get("classname") for c in cases} == {"AAK-TRANSPORT-001", "AAK-MCP-005"}
    failed = {c.get("classname") for c in cases if c.find("failure") is not None}
    assert failed == failing
    assert root.find("testsuite").get("failures") == str(len(failing))  # type: ignore[union-attr]
    for case in cases:
        if case.get("classname") in failing:
            failure = case.find("failure")
            assert failure is not None and failure.get("type") in ("critical", "medium")
            assert "Rule page: https://" in (failure.text or "")
        else:
            out = case.find("system-out")
            assert out is not None and "Passes" in (out.text or "")


def test_a_case_names_its_rule_file_and_line() -> None:
    root = _render(_two_findings(), fail_on="high")
    case = next(c for c in _finding_cases(root) if c.get("classname") == "AAK-TRANSPORT-001")
    assert (case.get("name"), case.get("file"), case.get("line")) == (".mcp.json:4", ".mcp.json", "4")
    failure = case.find("failure")
    assert failure is not None
    assert failure.get("message") == "MCP server uses a cleartext transport (http:// or ws://)"
    assert "Evidence: Server 'x' URL: http://h/sse" in (failure.text or "")


def test_a_held_rule_passes_and_says_why() -> None:
    from agent_audit_kit.rules.gating import NOT_GATING

    assert "AAK-AGENT-001" in NOT_GATING
    result = ScanResult(findings=[make_finding("AAK-AGENT-001", "CLAUDE.md", "ignore previous", 3)])
    root = _render(result, fail_on="low")
    [case] = _finding_cases(root)
    assert case.find("failure") is None
    out = case.find("system-out")
    assert out is not None and "Reported, not gating" in (out.text or "")
    assert root.find("testsuite").get("failures") == "0"  # type: ignore[union-attr]


def test_an_incomplete_run_errors_on_the_summary_case() -> None:
    result = _two_findings()
    result.findings.append(make_finding(
        "AAK-INTERNAL-SCANNER-FAIL", "<scanner>", "scanner='mcp_config' error=RuntimeError: boom",
    ))
    root = _render(result, fail_on="none")
    summary = next(c for c in _cases(root) if c.get("name") == "scan completed")
    error = summary.find("error")
    assert error is not None and error.get("type") == "incomplete"
    assert "mcp_config" in (error.get("message") or "")
    assert "boom" in (error.text or "")
    # The record is in the error, not a test case of its own.
    assert "AAK-INTERNAL-SCANNER-FAIL" not in {c.get("classname") for c in _cases(root)}
    assert root.find("testsuite").get("errors") == "1"  # type: ignore[union-attr]


def _stale_feeds() -> dict[str, dict[str, str]]:
    return {"maliciousReleases": {
        "generatedAt": "2026-11-01T00:00:00Z", "source": "osv", "origin": "cache", "entries": "10",
        "ageDays": "36", "stale": "true",
    }}


def test_fail_on_stale_feed_adds_a_feed_case_that_errors_when_stale() -> None:
    stale = ScanResult(data_feeds=_stale_feeds())
    root = _render(stale, fail_on_stale_feed=True)
    case = next(c for c in _cases(root) if c.get("name") == "data feeds current")
    error = case.find("error")
    assert error is not None and error.get("type") == "stale-feed"
    props = {p.get("name"): p.get("value") for p in root.iter("property")}
    assert props["aak.feed.maliciousReleases.ageDays"] == "36"

    fresh = _render(ScanResult(), fail_on_stale_feed=True)
    case = next(c for c in _cases(fresh) if c.get("name") == "data feeds current")
    assert list(case) == []
    assert "data feeds current" not in {c.get("name") for c in _cases(_render(stale))}


def test_control_characters_and_cdata_ends_in_evidence_still_parse() -> None:
    evidence = "a\x00b\x1b[31m]]><script>alert(1)</script>&amp;\x0c\x7f\ud800 end"
    result = ScanResult(findings=[make_finding("AAK-TRANSPORT-001", ".mcp.json", evidence, 2)])
    text = junit.format_results(result, fail_on="critical", started=STARTED)
    root = ET.fromstring(text.encode("utf-8"))
    failure = next(iter(root.iter("failure")))
    body = failure.text or ""
    assert "]]><script>alert(1)</script>&amp;" in body
    assert "\x00" not in body and "\x1b" not in body and "�" in body
    assert "<script>" not in text


def test_suppressed_findings_are_skipped_with_what_accepted_them() -> None:
    finding = make_finding("AAK-TRANSPORT-001", ".mcp.json", "x", 4)
    finding.suppression = Suppression(
        "waiver", "accepted", "internal test server", ".agent-audit-kit.yml waivers[0]",
        owner="alice", expires="2027-01-31", ticket="SEC-12",
    )
    root = _render(ScanResult(suppressed=[finding]), fail_on="low")
    [case] = _finding_cases(root)
    skipped = case.find("skipped")
    assert skipped is not None
    assert skipped.get("message") == "waived by alice until 2027-01-31: internal test server (SEC-12)"
    assert root.find("testsuite").get("skipped") == "1"  # type: ignore[union-attr]


def test_order_is_deterministic_worst_first() -> None:
    findings = [
        make_finding("AAK-MCP-005", "b/.mcp.json", "x", 2),
        make_finding("AAK-TRANSPORT-001", "b/.mcp.json", "x", 9),
        make_finding("AAK-TRANSPORT-001", "a/.mcp.json", "x", 3),
        make_finding("AAK-SECRET-004", "a/.env", "x", 1),
    ]
    first = junit.format_results(ScanResult(findings=list(findings)), fail_on="high", started=STARTED)
    shuffled = list(findings)
    random.Random(7).shuffle(shuffled)
    assert junit.format_results(ScanResult(findings=shuffled), fail_on="high", started=STARTED) == first
    names = [(c.get("classname"), c.get("name")) for c in _finding_cases(ET.fromstring(first))]
    assert names == [
        ("AAK-TRANSPORT-001", "a/.mcp.json:3"), ("AAK-TRANSPORT-001", "b/.mcp.json:9"),
        ("AAK-SECRET-004", "a/.env:1"), ("AAK-MCP-005", "b/.mcp.json:2"),
    ]


def test_the_advisory_hidden_count_is_a_property_when_the_run_has_one() -> None:
    result = ScanResult()
    assert "aak.advisory_hidden" not in {p.get("name") for p in _render(result).iter("property")}
    result.advisory_hidden = 3
    props = {p.get("name"): p.get("value") for p in _render(result).iter("property")}
    assert props["aak.advisory_hidden"] == "3"


def test_the_report_validates_against_the_jenkins_junit_schema() -> None:
    """Jenkins xUnit's junit-10.xsd, plus the `file` and `line` attributes of a
    test case, which GitLab and CircleCI read and the XSD does not list."""
    etree = pytest.importorskip("lxml.etree")
    schema = etree.XMLSchema(etree.parse(str(FIXTURES / "junit" / "junit-10.xsd")))
    result = _two_findings()
    result.findings.append(make_finding("AAK-INTERNAL-SCANNER-FAIL", "<scanner>", "scanner='x' error=E: y"))
    suppressed = make_finding("AAK-SECRET-004", ".env", "k", 1)
    suppressed.suppression = Suppression("baseline", "accepted", "in the baseline b.json", "b.json")
    result.suppressed.append(suppressed)
    result.data_feeds = _stale_feeds()
    text = junit.format_results(result, fail_on="medium", started=STARTED, fail_on_stale_feed=True)
    doc = etree.fromstring(text.encode("utf-8"))
    extra = set()
    for case in doc.iter("testcase"):
        extra |= {name for name in case.attrib if name in ("file", "line")}
        case.attrib.pop("file", None)
        case.attrib.pop("line", None)
    assert extra == {"file", "line"}
    assert schema.validate(doc), schema.error_log


def test_a_custom_rule_finding_is_a_case_with_its_rules_title_and_page(tmp_path: Path) -> None:
    from _custom_findings import CUSTOM_PAGE, CUSTOM_TITLES, CUSTOM_WITH_PAGE, CUSTOM_WITHOUT_PAGE, custom_scan

    with custom_scan(tmp_path) as (_, result):
        root = _render(result, fail_on="high")
    cases = {c.get("classname"): c for c in _finding_cases(root)}
    assert set(cases) == {CUSTOM_WITH_PAGE, CUSTOM_WITHOUT_PAGE}
    failure = cases[CUSTOM_WITH_PAGE].find("failure")  # HIGH at --fail-on high
    assert failure is not None and failure.get("message") == CUSTOM_TITLES[CUSTOM_WITH_PAGE]
    assert f"Rule page: {CUSTOM_PAGE}" in (failure.text or "")
    passed = cases[CUSTOM_WITHOUT_PAGE].find("system-out")  # MEDIUM passes
    assert passed is not None and CUSTOM_TITLES[CUSTOM_WITHOUT_PAGE] in (passed.text or "")
    assert "Rule page:" not in (passed.text or "")
