"""The reviewed rows of 2026-12-24 in `data/cna_package_map.json`: IBM / ContextForge MCP Gateway
and MongoDB / MongoDB MCP Server, against NVD's records of 23 December 2026.

IBM published 11 ContextForge records that day. Each names vendor IBM and product ContextForge
MCP Gateway with a version range and no packageURL, collectionURL or repository, so before the
row `aak update` kept none of them. IBM's bulletins agree with the records' ranges: seven are
affected from 1.0.0 through 1.1.1 and fixed in 1.1.2, four through 1.1.2 and fixed in 1.1.3.
MongoDB's CVE-2026-159017 names four blocks of the same vendor and product, whose packageName
fields read npm mongodb-mcp-server, npm @mongodb-js/mcp-cli, npm @mongodb-js/mcp-tools-mongodb
and Docker mongodb/mongodb-mcp-server, each 3.0.0 below 3.6.0. The row maps them to
mongodb-mcp-server alone.

The records are under tests/fixtures/nvd_cna, read from NVD's API on 2026-12-24 and unedited.
The scans read a bundled feed built here from those records alone, never the shipped one.
Nothing here touches the network.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit import advisory_feed, nvd_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.scanners.known_vulns import RULE as KNOWN
from agent_audit_kit.scanners.known_vulns import evidence_ids
from _feed_parts import advisories

NVD_CNA = Path(__file__).parent / "fixtures" / "nvd_cna"
GATEWAY = "mcp-contextforge-gateway"
MONGODB = "mongodb-mcp-server"

# CVSS 3.1 from IBM's records (NVD's Primary metric), by the last release each names.
THROUGH_1_1_1 = {
    "CVE-2026-127068": 8.5, "CVE-2026-128882": 7.4, "CVE-2026-128883": 8.1, "CVE-2026-130559": 7.2,
    "CVE-2026-130564": 7.4, "CVE-2026-130568": 7.1, "CVE-2026-130570": 7.4,
}
THROUGH_1_1_2 = {"CVE-2026-133123": 8.2, "CVE-2026-128880": 8.1, "CVE-2026-130558": 7.1, "CVE-2026-141359": 6.4}
CONTEXTFORGE = {**THROUGH_1_1_1, **THROUGH_1_1_2}
MONGODB_CVE = "CVE-2026-159017"
# IBM's record of the flaw VulnCheck's CVE-2026-156321 describes. Its pin is HIGH from 24 Dec and
# cites both, so on the pin's lines the feed's finding for it stands down.
A2A_IBM = "CVE-2026-128880"
A2A_PIN = "AAK-MCP-CONTEXTFORGE-CVE-2026-156321-001"


def _record(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.record_entries(_record(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                   launch_rows=nvd_feed.load_launch_map())


@pytest.mark.parametrize("cve", sorted(CONTEXTFORGE))
def test_ibm_s_records_map_to_the_gateway_package(cve: str) -> None:
    cna = _record(cve)["cve"]
    assert cna["sourceIdentifier"] == "psirt@us.ibm.com" and cna["published"].startswith("2026-12-23")
    assert nvd_feed.record_packages(_record(cve), nvd_feed.load_package_map()) == [("PyPI", GATEWAY, "map")]
    (entry,) = _entries(cve)
    last = "1.1.1" if cve in THROUGH_1_1_1 else "1.1.2"
    assert (entry["ecosystem"], entry["name"], entry["ranges"]) == (
        "PyPI", GATEWAY, [{"introduced": "1.0.0", "last_affected": last}])
    assert (entry["score"], entry["severity"]) == (CONTEXTFORGE[cve], "HIGH" if CONTEXTFORGE[cve] >= 7 else "MEDIUM")


def test_the_mongodb_row_maps_only_the_server_package() -> None:
    """Every block of the record names the same vendor and product, so each maps to the row's
    package; the other two npm packages and the image are not reported by it."""
    blocks = [d.get("packageName") for a in _record(MONGODB_CVE)["cve"]["affected"] for d in a["affectedData"]]
    assert blocks == ["npm mongodb-mcp-server", "npm @mongodb-js/mcp-cli", "npm @mongodb-js/mcp-tools-mongodb",
                      "Docker mongodb/mongodb-mcp-server"]
    assert nvd_feed.record_packages(_record(MONGODB_CVE), nvd_feed.load_package_map()) == [("npm", MONGODB, "map")]
    (entry,) = _entries(MONGODB_CVE)
    assert (entry["name"], entry["ranges"], entry["fixed"], entry["severity"], entry["score"]) == (
        MONGODB, [{"introduced": "3.0.0", "fixed": "3.6.0"}], ["3.6.0"], "MEDIUM", 6.5)


@pytest.fixture
def records_bundled(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A bundled feed holding only what the map makes of the 12 records."""
    entries = nvd_feed.merged(e for cve in (*CONTEXTFORGE, MONGODB_CVE) for e in _entries(cve))
    path = tmp_path / "feed" / "advisories.json"
    path.parent.mkdir()
    path.write_text(json.dumps({"generated_at": "2026-12-24T06:00:00Z", "source": "test", "entries": [],
                                "nvd": entries, "launch": [], "repo_advisories": []}), encoding="utf-8")
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", path)


def _known(tmp_path: Path, name: str, text: str) -> dict[str, str]:
    """Each id AAK-KNOWN-VULN-001 names in a full scan of one file, with its level."""
    root = tmp_path / "project"
    root.mkdir(exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return {i: level.value for f in run_scan(project_root=root).findings if f.rule_id == KNOWN
            for text, level in advisories(f) for i in evidence_ids(text)}


@pytest.mark.parametrize(("version", "named"), [
    ("1.0.0", CONTEXTFORGE),
    ("1.1.1", CONTEXTFORGE),
    ("1.1.2", THROUGH_1_1_2),
    ("1.1.3", {}),
    ("0.9.0", {}),          # IBM names no release before 1.0.0
])
def test_contextforge_releases(tmp_path: Path, records_bundled: None, version: str, named: dict[str, float]) -> None:
    """Every record the release has, but IBM's A2A record, which the HIGH A2A pin reports."""
    found = _known(tmp_path, "requirements.txt", f"{GATEWAY}=={version}\n")
    assert found == {cve: "high" if score >= 7 else "medium" for cve, score in named.items() if cve != A2A_IBM}


@pytest.mark.parametrize(("version", "fires"), [("1.0.0", True), ("1.1.2", True), ("1.1.3", False)])
def test_the_a2a_pin_reports_ibm_s_record_once(tmp_path: Path, records_bundled: None, version: str,
                                                fires: bool) -> None:
    root = tmp_path / "project"
    root.mkdir()
    (root / "requirements.txt").write_text(f"{GATEWAY}=={version}\n", encoding="utf-8")
    alone = {i for f in run_scan(project_root=root, rules=[KNOWN]).findings for i in evidence_ids(f.evidence)}
    assert (A2A_IBM in alone) is fires
    findings = run_scan(project_root=root).findings
    pins = [f for f in findings if f.rule_id == A2A_PIN]
    assert [(f.severity.value, f.cve_references) for f in pins] == (
        [("high", ["CVE-2026-156321", A2A_IBM])] if fires else [])
    assert A2A_IBM not in {i for f in findings if f.rule_id == KNOWN for i in evidence_ids(f.evidence)}


@pytest.mark.parametrize(("package", "version", "reported"), [
    (MONGODB, "3.0.0", True),
    (MONGODB, "3.5.0", True),
    (MONGODB, "3.6.0", False),
    (MONGODB, "2.1.2", False),
    ("@mongodb-js/mcp-cli", "3.5.0", False),
    ("@mongodb-js/mcp-tools-mongodb", "3.5.0", False),
])
def test_mongodb_releases(tmp_path: Path, records_bundled: None, package: str, version: str, reported: bool) -> None:
    found = _known(tmp_path, "package.json", json.dumps({"dependencies": {package: version}}))
    assert found == ({MONGODB_CVE: "medium"} if reported else {})


def test_the_rows_cover_no_image(tmp_path: Path, records_bundled: None) -> None:
    """The feed rows are about the packages: neither the gateway's image nor MongoDB's is
    matched by AAK-KNOWN-VULN-002, since no launch row names them."""
    root = tmp_path / "project"
    root.mkdir()
    (root / "docker-compose.yml").write_text(
        "services:\n  gateway:\n    image: ghcr.io/ibm/mcp-context-forge:v1.1.1\n"
        "  mongo:\n    image: mongodb/mongodb-mcp-server:3.5.0\n", encoding="utf-8")
    ids = {i for f in run_scan(project_root=root, rules=["AAK-KNOWN-VULN-002"]).findings
           for i in evidence_ids(f.evidence)}
    assert not ids & {*CONTEXTFORGE, MONGODB_CVE}


# The ContextForge records the pins reported before the row: eight of 13 Nov and one of 2 Dec.
PINNED_BEFORE = ("CVE-2026-110178", "CVE-2026-110194", "CVE-2026-110195", "CVE-2026-110199", "CVE-2026-94407",
                 "CVE-2026-110279", "CVE-2026-110278", "CVE-2026-110189", "CVE-2026-136657")


@pytest.mark.parametrize("version", ["1.0.0", "1.0.8", "1.0.11", "1.1.0", "1.1.1"])
def test_the_older_records_stand_down_beside_their_pins(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                        version: str) -> None:
    """The row also maps IBM's older records, which pins report. On a line a pin reports, the
    feed's finding for the same record is dropped, so each is reported once, by its pin."""
    entries = nvd_feed.merged(e for cve in PINNED_BEFORE for e in _entries(cve))
    path = tmp_path / "feed" / "advisories.json"
    path.parent.mkdir()
    path.write_text(json.dumps({"generated_at": "2026-12-24T06:00:00Z", "source": "test", "entries": [],
                                "nvd": entries, "launch": [], "repo_advisories": []}), encoding="utf-8")
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", path)
    root = tmp_path / "project"
    root.mkdir()
    (root / "requirements.txt").write_text(f"{GATEWAY}=={version}\n", encoding="utf-8")
    alone = {i for f in run_scan(project_root=root, rules=[KNOWN]).findings for i in evidence_ids(f.evidence)}
    assert alone  # the feed names some of them at every one of these releases
    findings = run_scan(project_root=root).findings
    assert not {i for f in findings if f.rule_id == KNOWN for i in evidence_ids(f.evidence)}
    by_pins = [c for f in findings if f.rule_id.startswith("AAK-MCP-CONTEXTFORGE-") for c in f.cve_references]
    assert all(by_pins.count(cve) == 1 for cve in alone)
