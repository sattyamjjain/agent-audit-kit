"""A feed finding on an advisory its source rates LOW is LOW, and a LOW pin stands it down.

The advisory feed's file has no LOW level, so a record CVSS 3.x scores below 4.0 comes
back MEDIUM. Until the 18 Dec 2026 ruling a LOW pin on its CVE could not stand that
finding down, and one flaw was reported twice on one line: mcp-atlassian's
CVE-2026-152950 (3.1) and concord-mcp's CVE-2026-154435 (3.7) in 0.7.10. That ruling
counted such a MEDIUM as LOW in the stand-down pass (`evidence_scores_low`). Since the
25 Dec 2026 ruling the finding itself is LOW (`Advisory.level`), and so is one GitHub or
NVD rates LOW by label alone, which the 18 Dec ruling had kept at MEDIUM. A record with no score
or rating, a label-scored entry from a feed that predates `rated`, one CISA lists as
exploited, and one scoring 4.0 or more keep their finding beside a LOW pin.
"""
from __future__ import annotations

import dataclasses

import pytest

from agent_audit_kit.advisory_feed import Advisory
from agent_audit_kit.engine import _drop_known_vulns_a_rule_reports
from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.scanners._helpers import make_finding
from agent_audit_kit.scanners.known_vulns import RULE as KNOWN, evidence_scores_low

PIN = "AAK-MCP-CONCORD-CVE-2026-154435-001"
CVE = "CVE-2026-154435"


def _advisory(cve: str = CVE, score: float | None = 3.7, scored_by: str = "nvd-cvss3",
              severity: str = "MEDIUM", kev: str | None = None, rated: str = "") -> Advisory:
    return Advisory(
        id=cve, aliases=(), ecosystem="npm", name="concord-mcp", ranges=(), versions=frozenset(),
        fixed=("0.7.1",), severity=severity, score=score, scored_by=scored_by, modified="2026-12-17",
        url="https://nvd.nist.gov/vuln/detail/" + cve, source="nvd", kev_added=kev,
        kev_due="2026-12-20" if kev else None, rated=rated)


@pytest.mark.parametrize(("advisory", "level"), [
    (_advisory(score=3.9), "LOW"),
    (_advisory(score=0.0, scored_by="cvss3"), "LOW"),
    (_advisory(score=4.0), "MEDIUM"),
    (_advisory(score=None, scored_by="github", rated="LOW"), "LOW"),
    (_advisory(score=None, scored_by="github", rated="MODERATE"), "MEDIUM"),
    (_advisory(score=None, scored_by="github"), "MEDIUM"),
    (_advisory(score=None, scored_by="nvd-label", rated="LOW"), "LOW"),
    (_advisory(score=None, scored_by="nvd-label", rated="NONE"), "LOW"),
    (_advisory(score=None, scored_by="nvd-label", rated="MEDIUM"), "MEDIUM"),
    (_advisory(score=None, scored_by="nvd-label"), "MEDIUM"),
    (_advisory(score=None, scored_by=""), "MEDIUM"),
    (_advisory(score=None, scored_by="", rated="LOW"), "MEDIUM"),
    (_advisory(score=3.1, kev="2026-12-17"), "CRITICAL"),
    (_advisory(score=None, scored_by="github", rated="LOW", kev="2026-12-17"), "CRITICAL"),
    (_advisory(score=7.5, severity="HIGH"), "HIGH"),
    (_advisory(score=3.1, severity="HIGH"), "HIGH"),
], ids=["3.9", "0.0", "4.0", "github-low", "github-moderate", "github-unrated", "nvd-low", "nvd-none",
        "nvd-medium", "nvd-unrated", "unscored", "unscored-with-label", "kev-3.1", "kev-github-low", "high",
        "high-bucket-wins"])
def test_an_advisory_its_source_rates_low_reports_at_low(advisory: Advisory, level: str) -> None:
    """A score below 4.0, or a LOW (NVD: also NONE) label kept as `rated`, is LOW;
    a label-scored entry with no `rated` cannot tell LOW from MODERATE and stays
    MEDIUM, and KEV still makes it CRITICAL. Only a MEDIUM `severity` is lowered."""
    assert advisory.level == level


def _evidence(*advisories: Advisory) -> str:
    """Worded as known_vulns words a finding on an exact release."""
    named = ", ".join(a.label() for a in advisories)
    return (f'`"concord-mcp": "0.7.0"` in package.json installs concord-mcp 0.7.0, which {named} '
            "lists as affected; it is fixed in 0.7.1 (https://nvd.nist.gov/vuln/detail/x)")


@pytest.mark.parametrize(("advisories", "low"), [
    ((_advisory(score=3.7),), True),
    ((_advisory(score=3.9, scored_by="cvss3"),), True),
    ((_advisory(score=4.0),), False),
    ((_advisory(score=None, scored_by="github"),), False),
    ((_advisory(score=None, scored_by="nvd-label"),), False),
    ((_advisory(score=None, scored_by=""),), False),
    ((_advisory(score=3.1, kev="2026-12-17", severity="MEDIUM"),), False),
    ((_advisory(score=3.1), _advisory("CVE-2026-152950", score=3.7)), True),
    ((_advisory(score=3.1), _advisory("CVE-2026-152950", score=8.0, severity="HIGH")), False),
    ((_advisory(score=3.1), _advisory("CVE-2026-152950", score=None, scored_by="github")), False),
])
def test_evidence_scores_low_reads_every_advisory_s_rating(advisories: tuple[Advisory, ...], low: bool) -> None:
    assert evidence_scores_low(_evidence(*advisories)) is low


def test_evidence_with_no_rating_or_unnamed_advisories_is_not_low() -> None:
    assert evidence_scores_low("installs concord-mcp 0.7.0, which CVE-2026-154435 lists as affected") is False
    counted = _evidence(_advisory(score=3.1)) + "; and 3 more. "
    assert evidence_scores_low(counted) is False


def _feed_finding(advisory: Advisory, line: int = 1) -> Finding:
    finding = make_finding(KNOWN, "package.json", _evidence(advisory), line)
    return dataclasses.replace(finding, severity=Severity[advisory.level])


def _pin_finding(line: int = 1) -> Finding:
    return make_finding(PIN, "package.json", "concord-mcp referenced as '\"concord-mcp\": \"0.7.0\"'", line)


def _kept(*findings: Finding) -> list[tuple[str, str]]:
    return sorted((f.rule_id, f.severity.name) for f in _drop_known_vulns_a_rule_reports(list(findings)))


def test_the_low_pin_registers_at_low_and_names_the_cve() -> None:
    pin = _pin_finding()
    assert pin.severity is Severity.LOW and CVE in pin.cve_references


def test_a_low_pin_stands_down_a_feed_finding_scored_below_4() -> None:
    assert _kept(_feed_finding(_advisory(score=3.7)), _pin_finding()) == [(PIN, "LOW")]


@pytest.mark.parametrize("advisory", [
    _advisory(score=4.0),
    _advisory(score=None, scored_by="github"),
    _advisory(score=None, scored_by=""),
    _advisory(score=3.1, kev="2026-12-17"),
], ids=["scored-4.0", "github-label-unrated", "unscored", "kev-listed"])
def test_the_feed_finding_stays_where_its_medium_or_critical_is_not_a_low_score(advisory: Advisory) -> None:
    feed = _feed_finding(advisory)
    assert sorted(_kept(feed, _pin_finding())) == sorted([(KNOWN, feed.severity.name), (PIN, "LOW")])


@pytest.mark.parametrize("advisory", [
    _advisory(score=None, scored_by="github", rated="LOW"),
    _advisory(score=None, scored_by="nvd-label", rated="LOW"),
], ids=["github-low", "nvd-low"])
def test_a_low_pin_stands_down_a_feed_finding_rated_low_by_label(advisory: Advisory) -> None:
    feed = _feed_finding(advisory)
    assert feed.severity is Severity.LOW
    assert _kept(feed, _pin_finding()) == [(PIN, "LOW")]


def test_a_low_pin_on_another_line_stands_nothing_down() -> None:
    feed = _feed_finding(_advisory(score=3.7), line=1)
    assert _kept(feed, _pin_finding(line=2)) == [(KNOWN, "LOW"), (PIN, "LOW")]


def test_with_no_pin_the_feed_reports_a_low_score_at_low() -> None:
    assert _kept(_feed_finding(_advisory(score=3.7))) == [(KNOWN, "LOW")]
