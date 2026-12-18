"""A feed entry keeps the label that decided its severity, so a finding says what the source said.

The advisory feed has no LOW level: GitHub's LOW and MODERATE, and NVD's NONE and LOW, all
come back MEDIUM. A finding used to name the bucket as the source's word ("GitHub rates it
MEDIUM" for NocoDB's CVE-2026-47388, which GitHub labels LOW). An entry now keeps the label as
`rated`, and an entry written before the field existed says what a MEDIUM bucket may hold.
"""
from __future__ import annotations

from typing import Any

import pytest

from agent_audit_kit import advisory_feed, nvd_feed
from agent_audit_kit.advisory_feed import _advisory
from agent_audit_kit.scanners.known_vulns import evidence_scores_low


def _osv(**fields: Any) -> dict[str, Any]:
    return {"id": "GHSA-aaaa-bbbb-rate", "aliases": ["CVE-2026-990010"], "modified": "2026-12-18T00:00:00Z",
            "affected": [{"package": {"ecosystem": "PyPI", "name": "plain-lib"},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]}],
            **fields}


def _entry(**fields: Any) -> dict[str, Any]:
    (entry,) = advisory_feed.advisory_entries(_osv(**fields), "PyPI")
    return entry


@pytest.mark.parametrize(("label", "bucket"), [
    ("LOW", "MEDIUM"), ("moderate", "MEDIUM"), ("HIGH", "HIGH"), ("CRITICAL", "CRITICAL")])
def test_an_osv_entry_keeps_github_s_label(label: str, bucket: str) -> None:
    entry = _entry(database_specific={"severity": label})
    assert (entry["severity"], entry["scored_by"], entry["rated"]) == (bucket, "github", label.upper())
    assert f"GitHub rates it {label.upper()})" in _advisory("PyPI", entry).label()


def test_a_cvss_scored_osv_entry_carries_no_label() -> None:
    entry = _entry(severity=[{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"}],
                   database_specific={"severity": "LOW"})
    assert entry["scored_by"] == "cvss3" and "rated" not in entry
    assert "rates it" not in _advisory("PyPI", entry).label()


@pytest.mark.parametrize(("scored_by", "severity", "said"), [
    ("github", "MEDIUM", "GitHub rates it MODERATE or LOW"),
    ("github", "HIGH", "GitHub rates it HIGH"),
    ("nvd-label", "MEDIUM", "NVD rates it MEDIUM or lower"),
    ("nvd-label", "CRITICAL", "NVD rates it CRITICAL"),
])
def test_an_entry_written_before_the_field_never_names_the_bucket_as_the_source_s_word(
        scored_by: str, severity: str, said: str) -> None:
    entry = {**_entry(database_specific={"severity": "LOW"}), "scored_by": scored_by, "severity": severity}
    del entry["rated"]
    assert f"{said})" in _advisory("PyPI", entry).label()


@pytest.mark.parametrize("junk", ["low", "SEVERE", "LOW) and more", 3, None, [], {}])
def test_a_rated_value_outside_the_labels_is_not_read(junk: object) -> None:
    entry = {**_entry(database_specific={"severity": "LOW"}), "rated": junk}
    advisory = _advisory("PyPI", entry)
    assert advisory.rated == ""
    assert "GitHub rates it MODERATE or LOW)" in advisory.label()


def _cna(*affected: dict[str, Any], metrics: dict[str, Any]) -> dict[str, Any]:
    cna = "cna@example.com"
    return {"cve": {"id": "CVE-2026-90011", "sourceIdentifier": cna, "vulnStatus": "Received",
                    "lastModified": "2026-12-18T00:00:00.000",
                    "affected": [{"source": cna, "affectedData": list(affected)}], "metrics": metrics}}


_PACKAGE = {"vendor": "IBM", "product": "Langflow OSS",
            "versions": [{"version": "1.0.0", "lessThan": "1.13.0", "versionType": "semver", "status": "affected"}]}
_LAUNCH = {"vendor": "gojue", "product": "moling", "versions": [{"version": "< 0.5.0", "status": "affected"}]}


def _v40(label: str) -> dict[str, Any]:
    return {"cvssMetricV40": [{"source": "cna@example.com", "type": "Secondary",
                               "cvssData": {"version": "4.0", "baseSeverity": label}}]}


@pytest.mark.parametrize(("label", "bucket"), [("NONE", "MEDIUM"), ("low", "MEDIUM"), ("HIGH", "HIGH")])
def test_nvd_package_and_launch_entries_keep_the_4_0_label(label: str, bucket: str) -> None:
    found = nvd_feed.record_entries(_cna(_PACKAGE, _LAUNCH, metrics=_v40(label)), nvd_feed.load_package_map(),
                                    None, nvd_feed.load_launch_map())
    assert [(e["ecosystem"], e["severity"], e["scored_by"], e["rated"]) for e in found] == [
        ("PyPI", bucket, "nvd-label", label.upper()), (advisory_feed.LAUNCH, bucket, "nvd-label", label.upper())]
    assert f"NVD rates it {label.upper()})" in _advisory("PyPI", found[0]).label()


def test_a_cvss_scored_nvd_entry_carries_no_label() -> None:
    metrics = {**_v40("LOW"), "cvssMetricV31": [{"source": "cna@example.com", "type": "Secondary", "cvssData": {
        "version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"}}]}
    found = nvd_feed.record_entries(_cna(_PACKAGE, _LAUNCH, metrics=metrics), nvd_feed.load_package_map(),
                                    None, nvd_feed.load_launch_map())
    assert [(e["scored_by"], e["score"], "rated" in e) for e in found] == [("nvd-cvss3", 6.5, False)] * 2
    assert nvd_feed.nvd_severity(metrics) == ("MEDIUM", 6.5, "nvd-cvss3")


def test_a_label_is_not_a_score_so_a_low_label_still_stands_beside_a_low_pin() -> None:
    """The 18 Dec ruling: only a CVSS 3.x score below 4.0 lets a LOW pin stand the feed down."""
    advisory = _advisory("PyPI", _entry(database_specific={"severity": "LOW"}))
    evidence = f"installs plain-lib 1.0.0, which {advisory.label()} lists as affected; it is fixed in 2.0.0"
    assert "GitHub rates it LOW" in evidence
    assert evidence_scores_low(evidence) is False
