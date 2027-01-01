"""NVD's records of CNA version data in the advisory feed AAK-KNOWN-VULN-001 reads.

On 0.6.29 a project that locked langflow 1.12.8 passed every rule: IBM's
bulletin of 28 Oct 2026 names Langflow OSS 1.0.0 through 1.12.8 (CVE-2026-110186,
CVSS 9.8), OSV had no record of it, and the feed read only OSV. The one
machine-readable range was IBM's, in NVD's record of the CVE. These tests pin
how `nvd_feed` reads those records (which package, which versions, which
severity), the bundled entries converted from the five records saved unedited
under tests/fixtures/nvd_cna on 2026-10-30 and 2026-10-31, the OSV entry that wins over an NVD
entry for the same CVE, and `aak update`, which keeps the NVD entries scans read
before when NVD cannot be read. Nothing is fetched: every NVD answer here is a
fixture or written in the test.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from agent_audit_kit import advisory_feed, malicious_feed, nvd_feed
from agent_audit_kit.cli import cli
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Severity
from agent_audit_kit.output.console import format_results as console_results
from agent_audit_kit.scanners import known_vulns
from agent_audit_kit.scanners.known_vulns import RULE, scan

FIXTURES = Path(__file__).parent / "fixtures" / "nvd_cna"
LANGFLOW_CVES = ("CVE-2026-110186", "CVE-2026-93680", "CVE-2026-104339")
OPEN_CVE = "CVE-2026-119025"
LMDEPLOY_CVE = "CVE-2026-119706"
PREFAB_CVE = "CVE-2026-120338"
MCPHUB_CVE = "CVE-2026-120323"
SURREAL_CVE = "CVE-2026-121419"
MCP_GO_CVE = "CVE-2026-123272"
CHATCLI_CVE = "CVE-2026-123271"
NOW = datetime(2026, 10, 30, 9, 0, tzinfo=timezone.utc)


def _fixture(cve: str) -> dict[str, Any]:
    return json.loads((FIXTURES / f"{cve}.json").read_text())


def _record(cve: str) -> dict[str, Any]:
    (vuln,) = _fixture(cve)["vulnerabilities"]
    return vuln


def _uv_lock(root: Path, version: str, name: str = "langflow") -> None:
    (root / "uv.lock").write_text(f'[[package]]\nname = "{name}"\nversion = "{version}"\n')


def _package_lock(root: Path, version: str) -> None:
    (root / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "x"}, "node_modules/open": {"version": version}}}, indent=2))


def _cves(root: Path) -> list[tuple[Severity, str, int | None]]:
    findings, _ = scan(root)
    assert all(f.rule_id == RULE for f in findings)
    return sorted((f.severity, cve, f.line_number) for f in findings
                  for cve in sorted(set(LANGFLOW_CVES + (OPEN_CVE,))) if cve in f.evidence)


# ---- STEP 0: the records as NVD served them ------------------------------------------------------


def test_the_fixtures_are_nvd_api_answers_with_the_cna_data_at_cve_affected() -> None:
    """The CNA's version data is at `vulnerabilities[].cve.affected[].affectedData[]`;
    only VulnCheck's records (CVE-2026-119025 and CVE-2026-119706) carry packageURLs,
    IBM's carry a vendor and product alone."""
    purls: dict[str, list[str]] = {}
    for cve in LANGFLOW_CVES + (OPEN_CVE, LMDEPLOY_CVE):
        page = _fixture(cve)
        assert page["format"] == "NVD_CVE" and page["version"] == "2.0" and page["totalResults"] == 1
        record = page["vulnerabilities"][0]["cve"]
        assert record["id"] == cve
        blocks = [data for block in record["affected"] for data in block["affectedData"]]
        assert all(block["versions"] for block in blocks)
        purls[cve] = [block["packageURL"] for block in blocks if "packageURL" in block]
    assert purls == {
        "CVE-2026-110186": [], "CVE-2026-93680": [], "CVE-2026-104339": [],
        OPEN_CVE: ["pkg:npm/open", "pkg:npm/%40modelcontextprotocol/inspector", "pkg:npm/opencode-ai"],
        LMDEPLOY_CVE: ["pkg:pypi/lmdeploy"],
    }


def test_the_bundled_nvd_entries_are_the_fixtures_as_converted() -> None:
    """data/advisories.json's `nvd` list is exactly what `nvd_feed` makes of the ten
    records, with the reviewed map shipped beside it; every one of the ten maps.
    CVE-2026-119706 (lmdeploy), CVE-2026-121419 (surrealdb, on crates.io), CVE-2026-123272
    (mcp-go) and CVE-2026-123271 (ChatCLI, both on Go) map by their packageURL and
    CVE-2026-120338 (prefab-ui) by its collectionURL, so none needed a map row. JFrog's
    `lessThan` 0.21.0 is
    the converter's `fixed`, as every `lessThan` is. VulDB's CVE-2026-120323 (MCPHub)
    lists releases one by one and maps by its reviewed row. The frozen copy predates
    `advisories`, the GitHub advisories a record cites, which the converter has added
    since 2026-12-21: it is compared without them, and they are checked here."""
    rows = nvd_feed.load_package_map()
    tally = nvd_feed.Tally()
    converted = nvd_feed.merged(entry for cve in LANGFLOW_CVES + (OPEN_CVE, LMDEPLOY_CVE, PREFAB_CVE, MCPHUB_CVE, SURREAL_CVE, MCP_GO_CVE, CHATCLI_CVE)
                                for entry in nvd_feed.record_entries(_record(cve), rows, tally))
    bundled = json.loads(advisory_feed.BUNDLED_FEED.read_text())
    assert bundled["nvd"] == [{k: v for k, v in e.items() if k != "advisories"} for e in converted]
    assert {(e["id"], e["name"]): e["advisories"] for e in converted if "advisories" in e} == {
        (CHATCLI_CVE, "github.com/diillson/chatcli"): ["GHSA-95vg-3r9c-2v5q"],
        (MCP_GO_CVE, "github.com/mark3labs/mcp-go"): ["GHSA-xf6j-693p-wqxx"],
        (PREFAB_CVE, "prefab-ui"): ["GHSA-595q-jv4r-q7j9"],
        (SURREAL_CVE, "surrealdb"): ["GHSA-pgh9-49q4-hqcx"],
        (OPEN_CVE, "@modelcontextprotocol/inspector"): ["GHSA-q978-78c7-phqw"],
        (OPEN_CVE, "open"): ["GHSA-q978-78c7-phqw"],
        (OPEN_CVE, "opencode-ai"): ["GHSA-q978-78c7-phqw"],
    }
    assert (tally.records, tally.mapped, tally.unmapped, tally.entries) == (10, 10, 0, 12)
    assert [(e["name"], e["id"], e["ranges"]) for e in converted] == [
        ("github.com/diillson/chatcli", CHATCLI_CVE, [{"introduced": "v1.159.0", "fixed": "v1.215.2"}]),
        ("github.com/mark3labs/mcp-go", MCP_GO_CVE, [{"introduced": "v0.48.0", "fixed": "v1.2.1"}]),
        ("langflow", "CVE-2026-104339", [{"introduced": "1.0.0", "last_affected": "1.12.3"}]),
        ("langflow", "CVE-2026-110186", [{"introduced": "1.0.0", "last_affected": "1.12.8"}]),
        ("langflow", "CVE-2026-93680", [{"introduced": "1.0.0", "last_affected": "1.12.8"}]),
        ("lmdeploy", LMDEPLOY_CVE, [{"introduced": "0.9.0", "last_affected": "0.18.0"}]),
        ("prefab-ui", PREFAB_CVE, [{"introduced": "0.14.0", "fixed": "0.21.0"}]),
        ("surrealdb", SURREAL_CVE, [{"introduced": "3.1.0", "fixed": "3.3.0"}]),
        ("@modelcontextprotocol/inspector", OPEN_CVE, [{"introduced": "2.0.0", "fixed": "2.12.0"}]),
        ("@samanhappy/mcphub", MCPHUB_CVE, []),
        ("open", OPEN_CVE, [{"introduced": "7.2.0", "fixed": "11.0.0"}]),
        ("opencode-ai", OPEN_CVE, [{"introduced": "1.0.137", "fixed": "1.18.33"}]),
    ]
    assert {e["severity"] for e in converted if e["name"] in ("langflow", "lmdeploy", "prefab-ui")} == {"CRITICAL"}
    (hub,) = [e for e in converted if e["id"] == MCPHUB_CVE]
    assert (hub["mapped_by"], hub["severity"], hub["fixed"], len(hub["versions"])) == ("map", "MEDIUM", [], 54)
    assert "1.1.7" in hub["versions"] and "1.1.8" not in hub["versions"]
    (prefab,) = [e for e in converted if e["name"] == "prefab-ui"]
    assert (prefab["ecosystem"], prefab["mapped_by"], prefab["score"], prefab["fixed"]) == (
        "PyPI", "collectionURL", 10.0, ["0.21.0"])
    assert {(e["severity"], e["score"], e["scored_by"]) for e in converted if e["id"] == OPEN_CVE} == {
        ("HIGH", 7.5, "nvd-cvss3")}


def test_the_reviewed_map_names_each_package_s_own_repository() -> None:
    rows = nvd_feed.load_package_map()
    assert [(row.vendor, row.product, row.ecosystem, row.name, row.repo) for row in rows] == [
        ("IBM", "Langflow OSS", "PyPI", "langflow", "github.com/langflow-ai/langflow"),
        ("sindresorhus", "open", "npm", "open", "github.com/sindresorhus/open"),
        ("modelcontextprotocol", "inspector", "npm", "@modelcontextprotocol/inspector",
         "github.com/modelcontextprotocol/inspector"),
        ("samanhappy", "MCPHub", "npm", "@samanhappy/mcphub", "github.com/samanhappy/mcphub"),
        ("agentscope-ai", "AgentScope", "PyPI", "agentscope", "github.com/agentscope-ai/agentscope"),
        # No repo: tsparticles/tsparticles is a monorepo that publishes other packages (see the row's `checked`).
        ("@tsparticles", "mcp-server", "npm", "@tsparticles/mcp-server", ""),
        ("CircleCI-Public", "mcp-server-circleci", "npm", "@circleci/mcp-server-circleci",
         "github.com/circleci-public/mcp-server-circleci"),
        # One repository, one sandbox published under two names: both rows map its records.
        ("agentfront", "enclave", "npm", "@enclave-vm/core", "github.com/agentfront/enclave"),
        ("agentfront", "enclave", "npm", "enclave-vm", "github.com/agentfront/enclave"),
        ("opena2a-org", "agent-identity-management", "npm", "@opena2a/aim-sdk",
         "github.com/opena2a-org/agent-identity-management"),
        # A monorepo: npm's vite names its packages/vite (see the row's `checked`).
        ("vitejs", "vite", "npm", "vite", "github.com/vitejs/vite"),
        # The code ships in fastmcp-slim, which fastmcp requires at its own version; a record
        # naming fastmcp maps to fastmcp alone (see the row's `checked`).
        ("PrefectHQ", "fastmcp", "PyPI", "fastmcp", "github.com/prefecthq/fastmcp"),
        # IBM's records name the product with no package; the image is the image pins' (see `checked`).
        ("IBM", "ContextForge MCP Gateway", "PyPI", "mcp-contextforge-gateway", "github.com/ibm/mcp-context-forge"),
        # MongoDB's record names two more npm packages and an image; this row maps only the server.
        ("MongoDB", "MongoDB MCP Server", "npm", "mongodb-mcp-server", "github.com/mongodb-js/mongodb-mcp-server"),
    ]
    assert {row.reviewed for row in rows} == {"2026-10-30", "2026-11-02", "2026-11-07", "2026-12-11", "2026-12-12",
                                              "2026-12-23", "2026-12-24"}


# ---- the order's cases, on the bundled feed -----------------------------------------------------------


@pytest.mark.parametrize("version, expected", [
    ("1.12.8", ["CVE-2026-110186", "CVE-2026-93680"]),
    ("1.13.0", []),
    ("1.0.0", ["CVE-2026-104339", "CVE-2026-110186", "CVE-2026-93680"]),
    ("0.9.9", []),
])
def test_a_langflow_lockfile_is_judged_by_ibm_s_cna_ranges(tmp_path: Path, version: str, expected: list[str]) -> None:
    _uv_lock(tmp_path, version)
    assert _cves(tmp_path) == [(Severity.CRITICAL, cve, 2) for cve in sorted(expected)]


def test_the_langflow_finding_names_the_nvd_record_and_its_last_affected_release(tmp_path: Path) -> None:
    _uv_lock(tmp_path, "1.12.8")
    findings, _ = scan(tmp_path)
    (finding,) = [f for f in findings if "CVE-2026-110186" in f.evidence]
    assert finding.severity is Severity.CRITICAL
    assert finding.evidence.startswith(
        "uv.lock resolves langflow 1.12.8, which 2 advisories list as affected: CVE-2026-110186 (NVD CNA "
        "record, CVSS 3.x 9.8), no fixed release listed, last affected 1.12.8; CVE-2026-93680 (")
    assert ("No single release fixes all 2: CVE-2026-110186 and CVE-2026-93680 list no fixed release. "
            "Feed: the bundled copy generated ") in finding.evidence


@pytest.mark.parametrize("version, fires", [("10.1.0", True), ("11.0.0", False), ("7.1.0", False), ("7.2.0", True)])
def test_an_open_lockfile_is_judged_by_vulncheck_s_packageurl_ranges(tmp_path: Path, version: str, fires: bool) -> None:
    _package_lock(tmp_path, version)
    assert _cves(tmp_path) == ([(Severity.HIGH, OPEN_CVE, 7)] if fires else [])
    if fires:
        (finding,) = scan(tmp_path)[0]
        assert "; it is fixed in 11.0.0 (https://nvd.nist.gov/vuln/detail/CVE-2026-119025)" in finding.evidence


@pytest.mark.parametrize("version, fires", [("0.18.0", True), ("0.9.0", True), ("0.18.1", False), ("0.8.0", False)])
def test_an_lmdeploy_lockfile_is_judged_by_vulncheck_s_range(tmp_path: Path, version: str, fires: bool) -> None:
    """VulnCheck's record names lmdeploy 0.9.0 through 0.18.0 and no fixed release; the
    bundled entry is that record as converted, with no hand pin beside it."""
    _uv_lock(tmp_path, version, "lmdeploy")
    findings, _ = scan(tmp_path)
    assert [(f.severity, f.line_number) for f in findings if LMDEPLOY_CVE in f.evidence] == (
        [(Severity.CRITICAL, 2)] if fires else [])


def test_the_lmdeploy_finding_names_no_fixed_release_and_the_last_affected_one(tmp_path: Path) -> None:
    _uv_lock(tmp_path, "0.18.0", "lmdeploy")
    (finding,) = scan(tmp_path)[0]
    assert finding.severity is Severity.CRITICAL
    assert finding.evidence.startswith(
        "uv.lock resolves lmdeploy 0.18.0, which CVE-2026-119706 (NVD CNA record, CVSS 3.x 9.8) lists as "
        "affected; the advisory lists no fixed release, and 0.18.0 as the last affected one "
        "(https://nvd.nist.gov/vuln/detail/CVE-2026-119706). Feed: the bundled copy generated ")


def test_through_the_engine_lmdeploy_0_18_0_is_this_rule_s_alone(tmp_path: Path) -> None:
    """No other rule pins lmdeploy's version, so nothing stands this finding down."""
    _uv_lock(tmp_path, "0.18.0", "lmdeploy")
    result = run_scan(tmp_path)
    assert [(f.rule_id, f.severity) for f in result.findings] == [(RULE, Severity.CRITICAL)]


def test_a_range_admitting_releases_on_both_sides_of_the_last_affected_one_is_info(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("langflow>=1.12\n")
    findings, _ = scan(tmp_path)
    (finding,) = findings
    assert finding.severity is Severity.INFO
    assert "CVE-2026-110186 (NVD CNA record, CVSS 3.x 9.8), no fixed release listed, last affected 1.12.8" in (
        finding.evidence)


def test_through_the_engine_the_langflow_pin_reports_it_and_this_rule_stands_down(tmp_path: Path) -> None:
    """Nothing in 0.6.29 reported langflow 1.12.8. The langflow pin's floor is 1.13.0
    now and its rule names IBM's CVEs, so through the engine the pin's CRITICAL
    finding stands on that line and this rule's, which names the same CVEs, drops
    (`engine._drop_known_vulns_a_rule_reports`); `scan()` above still reports them."""
    _uv_lock(tmp_path, "1.12.8")
    result = run_scan(project_root=tmp_path)
    (pin,) = [f for f in result.findings if f.rule_id == "AAK-MCP-LANGFLOW-CVE-2026-12940-001"]
    assert pin.severity is Severity.CRITICAL and pin.line_number == 2
    assert {"CVE-2026-110186", "CVE-2026-93680"} <= set(pin.cve_references)
    assert not [f for f in result.findings if f.rule_id == RULE]


# ---- which package a record names ---------------------------------------------------------------------


@pytest.mark.parametrize("purl, expected", [
    ("pkg:npm/open", ("npm", "open")),
    ("pkg:npm/%40modelcontextprotocol/inspector", ("npm", "@modelcontextprotocol/inspector")),
    ("pkg:npm/%40modelcontextprotocol/inspector@2.11.0", ("npm", "@modelcontextprotocol/inspector")),
    ("pkg:npm/@scope/name@1.0.0?arch=x#sub", ("npm", "@scope/name")),
    ("pkg:pypi/langflow@1.12.8", ("PyPI", "langflow")),
    ("PKG:PyPI/Lang_Flow", ("PyPI", "Lang_Flow")),
    ("pkg:maven/org.example/lib@1.0", ("Maven", "org.example:lib")),
    ("pkg:maven/org.example", None),
    ("pkg:nuget/Newtonsoft.Json@12.0.3", ("NuGet", "Newtonsoft.Json")),
    ("pkg:gem/rails@7.0", ("RubyGems", "rails")),
    ("pkg:gem/ibm/langflow", None),
    ("pkg:composer/neuron-core/neuron-ai@2.8.11", ("Packagist", "neuron-core/neuron-ai")),
    ("pkg:composer/neuron-ai", None),
    ("pkg:swift/github.com/apple/swift-nio@2.12.0", ("SwiftURL", "github.com/apple/swift-nio")),
    ("pkg:swift/github.com/swift-nio", None),
    ("pkg:hex/phoenix@1.7.0", None),
    ("pkg:npm/%40scope", None),
    ("pkg:npm/a/b/c", None),
    ("pkg:pypi/ns/name", None),
    ("https://github.com/sindresorhus/open", None),
    ("", None),
])
def test_purl_package(purl: str, expected: tuple[str, str] | None) -> None:
    assert nvd_feed.purl_package(purl) == expected


def _cna(*affected: dict[str, Any], cna: str = "cna@example.com", metrics: dict[str, Any] | None = None,
         status: str = "Received", ident: str = "CVE-2026-90001") -> dict[str, Any]:
    return {"cve": {"id": ident, "sourceIdentifier": cna, "vulnStatus": status, "lastModified": "2026-10-30T00:00:00.000",
                    "affected": [{"source": cna, "affectedData": list(affected)}], "metrics": metrics or {}}}


def _affected(versions: list[dict[str, Any]], **fields: Any) -> dict[str, Any]:
    return {"vendor": "IBM", "product": "Langflow OSS", "versions": versions, **fields}


def test_a_packageurl_wins_over_the_map_and_one_of_another_registry_is_dropped() -> None:
    rows = nvd_feed.load_package_map()
    versions = [{"version": "1.0.0", "lessThan": "2.0.0", "versionType": "semver", "status": "affected"}]
    tally = nvd_feed.Tally()
    (entry,) = nvd_feed.record_entries(_cna(_affected(versions, packageURL="pkg:pypi/langflow-base")), rows, tally)
    assert (entry["name"], entry["mapped_by"]) == ("langflow-base", "packageURL")
    assert nvd_feed.record_entries(_cna(_affected(versions, packageURL="pkg:gem/ibm/langflow")), rows, tally) == []
    assert (tally.mapped, tally.unmapped) == (1, 1)


def test_a_repository_maps_whatever_the_vendor_is_called() -> None:
    rows = nvd_feed.load_package_map()
    versions = [{"version": "1.0.0", "lessThan": "2.0.0", "versionType": "semver", "status": "affected"}]
    affected = {"vendor": "langflow-ai", "product": "langflow", "repo": "git+https://github.com/Langflow-AI/langflow.git",
                "versions": versions}
    (entry,) = nvd_feed.record_entries(_cna(affected), rows)
    assert (entry["ecosystem"], entry["name"], entry["mapped_by"]) == ("PyPI", "langflow", "map")


def test_an_unmapped_vendor_and_product_is_dropped_and_counted() -> None:
    """Never a mapping from a name alone: `langflow` by another vendor is not IBM's."""
    tally = nvd_feed.Tally()
    versions = [{"version": "1.0.0", "lessThan": "2.0.0", "versionType": "semver", "status": "affected"}]
    for affected in ({"vendor": "someone", "product": "langflow", "versions": versions},
                     {"vendor": "IBM", "product": "Langflow Desktop", "versions": versions},
                     {"vendor": "IBM", "product": "Langflow OSS", "repo": "https://github.com/other/langflow",
                      "versions": versions}):
        found = nvd_feed.record_entries(_cna(affected), nvd_feed.load_package_map(), tally)
        if affected.get("repo"):
            assert [e["name"] for e in found] == ["langflow"]  # no row has that repo; vendor and product still map
        else:
            assert found == []
    assert (tally.records, tally.with_cna, tally.unmapped, tally.mapped) == (3, 3, 2, 1)


def test_a_cpe_only_record_is_counted_and_not_read() -> None:
    record = {"cve": {"id": "CVE-2026-90002", "sourceIdentifier": "cna@example.com", "vulnStatus": "Analyzed",
                      "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
                          {"vulnerable": True, "criteria": "cpe:2.3:a:langflow:langflow:*:*:*:*:*:*:*:*",
                           "versionEndExcluding": "1.13.0"}]}]}]}}
    tally = nvd_feed.Tally()
    assert nvd_feed.record_entries(record, nvd_feed.load_package_map(), tally) == []
    assert (tally.records, tally.no_cna, tally.with_cna, tally.unmapped) == (1, 1, 0, 0)


@pytest.mark.parametrize("record", [
    {}, {"cve": "nope"}, {"cve": {"id": 7}}, {"cve": {"id": "GHSA-x"}},
    {"cve": {"id": "CVE-2026-90003", "affected": "nope"}},
    {"cve": {"id": "CVE-2026-90003", "affected": [{"affectedData": [{"versions": "nope", "packageURL": 5}]}]}},
    {"cve": {"id": "CVE-2026-90003", "affected": [{"affectedData": [{"vendor": "IBM", "product": "Langflow OSS",
                                                                     "versions": [{"version": ["1"]}, 5]}]}]}},
])
def test_an_odd_record_costs_only_itself(record: dict[str, Any]) -> None:
    assert nvd_feed.record_entries(record, nvd_feed.load_package_map()) == []


def test_a_rejected_record_gives_nothing() -> None:
    versions = [{"version": "1.0.0", "lessThan": "2.0.0", "versionType": "semver", "status": "affected"}]
    tally = nvd_feed.Tally()
    assert nvd_feed.record_entries(_cna(_affected(versions), status="Rejected"), nvd_feed.load_package_map(), tally) == []
    assert (tally.records, tally.rejected) == (1, 1)


def test_an_adp_block_is_read_only_when_none_names_the_cna() -> None:
    versions = [{"version": "1.0.0", "lessThan": "2.0.0", "versionType": "semver", "status": "affected"}]
    other = [{"version": "1.0.0", "lessThan": "9.0.0", "versionType": "semver", "status": "affected"}]
    record = _cna(_affected(versions))
    record["cve"]["affected"].append({"source": "adp@example.com", "affectedData": [_affected(other)]})
    (entry,) = nvd_feed.record_entries(record, nvd_feed.load_package_map())
    assert entry["ranges"] == [{"introduced": "1.0.0", "fixed": "2.0.0"}]
    record["cve"]["affected"] = record["cve"]["affected"][1:]
    (entry,) = nvd_feed.record_entries(record, nvd_feed.load_package_map())
    assert entry["ranges"] == [{"introduced": "1.0.0", "fixed": "9.0.0"}]


# ---- which versions ---------------------------------------------------------------------------------


def _ranges(versions: list[dict[str, Any]], ecosystem: str = "PyPI", default: str | None = None) -> object:
    affected: dict[str, Any] = {"versions": versions}
    if default is not None:
        affected["defaultStatus"] = default
    read = nvd_feed.cna_ranges(affected, ecosystem)
    if read is None:
        return None
    return [advisory_feed._interval(row) for row in read[0]], read[1]


@pytest.mark.parametrize("versions, expected", [
    ([{"version": "1.0.0", "lessThan": "1.13.0", "versionType": "semver", "status": "affected"}],
     ([{"introduced": "1.0.0", "fixed": "1.13.0"}], [])),
    ([{"version": "1.0.0", "lessThanOrEqual": "1.12.8", "versionType": "custom", "status": "affected"}],
     ([{"introduced": "1.0.0", "last_affected": "1.12.8"}], [])),
    ([{"version": "0", "lessThan": "2.0", "versionType": "python", "status": "affected"}],
     ([{"introduced": "0", "fixed": "2.0"}], [])),
    ([{"version": "1.0.0", "lessThan": "*", "versionType": "semver", "status": "affected"}],
     ([{"introduced": "1.0.0"}], [])),
    ([{"version": "1.4.2", "status": "affected"}, {"version": "1.5.0", "status": "unaffected"}],
     ([], ["1.4.2"])),
    # GitHub's advisory grammar is read (see test_github_s_comparator_text below); other text is not.
    ([{"version": "< 4.13.5", "status": "affected"}, {"version": "1.0 to 1.8.0", "status": "affected"}],
     ([{"introduced": "0", "fixed": "4.13.5"}], [])),
    ([{"version": "abc123", "lessThan": "def456", "versionType": "git", "status": "affected"}], ([], [])),
    ([{"version": "1.0.0", "lessThan": "2.0.0", "versionType": "semver", "status": "unaffected"}], ([], [])),
    ([{"version": "1.0.0", "lessThan": "2.0.0", "versionType": "semver", "status": "affected",
       "changes": [{"at": "1.5.0", "status": "unaffected"}, {"at": "1.7.0", "status": "affected"}]}],
     ([{"introduced": "1.0.0", "fixed": "1.5.0"}, {"introduced": "1.7.0", "fixed": "2.0.0"}], [])),
])
def test_cna_versions(versions: list[dict[str, Any]], expected: object) -> None:
    assert _ranges(versions) == expected


def test_default_status_affected_leaves_every_release_the_entries_do_not_exclude() -> None:
    versions = [{"version": "2.0.0", "lessThan": "2.4.1", "versionType": "semver", "status": "unaffected"},
                {"version": "3.0.0", "lessThan": "*", "versionType": "semver", "status": "unaffected"}]
    assert _ranges(versions, "npm", default="affected") == (
        [{"introduced": "0", "fixed": "2.0.0"}, {"introduced": "2.4.1", "fixed": "3.0.0"}], [])


@pytest.mark.parametrize(("cve", "ecosystem", "name", "end"), [
    # VulnCheck's records as NVD served them on 2026-12-23: default affected, affected from 0
    # below a version, nothing excluded. repomix's has a second row, lessThanOrEqual
    # c748b52, which is a commit, not a version, so it is not read.
    ("CVE-2026-59702", "npm", "repomix", "1.14.1"),
    ("CVE-2026-61462", "npm", "@zereight/mcp-gitlab", "2.1.18"),
    ("CVE-2026-59261", "npm", "openclaw", "2026.5.28"),
])
def test_default_status_affected_ends_where_its_only_ranges_end(cve: str, ecosystem: str, name: str,
                                                                end: str) -> None:
    """Read with the default covering the rest, each reported every release: repomix's
    current 1.19.0 at CRITICAL, so `aak scan` failed on it."""
    (affected,) = nvd_feed._cna_data(_record(cve)["cve"])
    assert affected["defaultStatus"] == "affected"
    assert _ranges(affected["versions"], ecosystem, default="affected") == (
        [{"introduced": "0", "fixed": end}], [])
    (entry,) = nvd_feed.record_entries(_record(cve), nvd_feed.load_package_map())
    assert (entry["ecosystem"], entry["name"], entry["ranges"]) == (ecosystem, name, [{"introduced": "0", "fixed": end}])


@pytest.mark.parametrize(("versions", "expected"), [
    # an end of "*" is open: every release
    ([{"version": "0", "lessThan": "*", "versionType": "semver", "status": "affected"}],
     ([{"introduced": "0"}], [])),
    # no version rows: the default alone, every release
    ([], ([{"introduced": "0"}], [])),
    # one closed range beside an open one: the open one already covers the rest
    ([{"version": "0", "lessThan": "1.0.0", "versionType": "semver", "status": "affected"},
      {"version": "2.0.0", "lessThan": "*", "versionType": "semver", "status": "affected"}],
     ([{"introduced": "0"}, {"introduced": "0", "fixed": "1.0.0"}, {"introduced": "2.0.0"}], [])),
    # a listed release beside a closed range: the default still covers the rest
    ([{"version": "0", "lessThan": "1.0.0", "versionType": "semver", "status": "affected"},
      {"version": "1.5.0", "versionType": "semver", "status": "affected"}],
     ([{"introduced": "0"}, {"introduced": "0", "fixed": "1.0.0"}], ["1.5.0"])),
    # an affected row and an excluded one: unchanged, the gaps around the exclusion
    ([{"version": "0", "lessThan": "1.0.0", "versionType": "semver", "status": "affected"},
      {"version": "2.0.0", "lessThan": "2.4.1", "versionType": "semver", "status": "unaffected"}],
     ([{"introduced": "0", "fixed": "2.0.0"}, {"introduced": "2.4.1"}, {"introduced": "0", "fixed": "1.0.0"}], [])),
])
def test_default_status_affected_still_covers_the_rest_in_every_other_shape(
        versions: list[dict[str, Any]], expected: object) -> None:
    assert _ranges(versions, "npm", default="affected") == expected


@pytest.mark.parametrize("versions", [
    [{"version": "2.4.1", "status": "unaffected"}],
    [{"version": "2.0.0", "lessThanOrEqual": "2.4.0", "versionType": "semver", "status": "unaffected"}],
    [{"version": "abc", "lessThan": "def", "versionType": "git", "status": "unaffected"}],
])
def test_default_status_affected_with_an_exclusion_no_interval_can_state_is_not_read(
        versions: list[dict[str, Any]]) -> None:
    """Reported wider than the CNA wrote it, a hole would become a false finding."""
    assert _ranges(versions, "npm", default="affected") is None


def test_versions_are_read_on_the_registry_s_own_order() -> None:
    (row,), _ = nvd_feed.cna_ranges({"versions": [
        {"version": "1.0.0", "lessThan": "1.13.0", "versionType": "semver", "status": "affected"}]}, "PyPI")
    assert row.admits("1.13.0rc1") and not row.admits("1.13.0")  # PEP 440: a pre-release sorts below its release


# ---- GitHub's comparator text ------------------------------------------------------------------------
# GitHub's CNA writes every range as text in `version` ("< 0.5.0"), never with
# `lessThan`: none of the 5,650 records it published in the 120 days to 2026-10-31.


@pytest.mark.parametrize("text, ecosystem, expected", [
    ("< 0.5.0", "npm", ([{"introduced": "0", "fixed": "0.5.0"}], [])),
    ("<0.5.0", "npm", ([{"introduced": "0", "fixed": "0.5.0"}], [])),
    (">= 2.2.0, < 3.0.1", "npm", ([{"introduced": "2.2.0", "fixed": "3.0.1"}], [])),
    ("<= 1.2", "PyPI", ([{"introduced": "0", "last_affected": "1.2"}], [])),
    (">= 1.0.0, <= 1.15.0", "npm", ([{"introduced": "1.0.0", "last_affected": "1.15.0"}], [])),
    (">= 3.0.0", "npm", ([{"introduced": "3.0.0"}], [])),
    ("= 1.4.2", "npm", ([], ["1.4.2"])),
    ("< 3.0.1-beta", "npm", ([{"introduced": "0", "fixed": "3.0.1-beta"}], [])),
    # `> x` starts at the first version after x, which semver has and PEP 440 does not.
    ("> 3.0.0, < 3.90.0", "npm", ([{"introduced": "3.0.1-0", "fixed": "3.90.0"}], [])),
    ("> 4.0.0-canary.0, < 4.0.0-canary.34", "npm",
     ([{"introduced": "4.0.0-canary.0.0", "fixed": "4.0.0-canary.34"}], [])),
    ("> 1.0", "PyPI", None),
    # Not the grammar, or no release: unread.
    ("1.0 to 1.8.0", "npm", None),
    ("< banana", "npm", None),
    (">= 12.0.0 < 15.5.21", "npm", None),       # no comma, as GitHub wrote it on a few records
    ("> = 1.19.10, < 2.1.3", "npm", None),
    ("< 1.0.0, < 2.0.0", "npm", None),           # two upper bounds
    (">= 2.0.0, < 1.0.0", "npm", None),          # admits nothing
    ("= 1.0.0, < 2.0.0", "npm", None),
    ("<= 1.2", "npm", None),                     # 1.2 is not a semver version
    ("", "npm", None),
    (None, "npm", None),
])
def test_github_s_comparator_text(text: str | None, ecosystem: str, expected: object) -> None:
    read = nvd_feed.comparator_ranges(text, ecosystem)
    got = None if read is None else ([advisory_feed._interval(row) for row in read[0]], read[1])
    assert got == expected


@pytest.mark.parametrize("text, ecosystem, admitted, refused", [
    ("< 0.5.0", "npm", ["0.0.1", "0.4.9", "0.5.0-rc.1"], ["0.5.0", "1.0.0"]),
    ("<= 1.2", "PyPI", ["1.0", "1.2", "1.2.0"], ["1.2.1", "1.3"]),
    ("> 3.0.0, < 3.90.0", "npm", ["3.0.1-0", "3.0.1-alpha", "3.0.1", "3.89.9"], ["3.0.0", "3.0.0+build", "3.90.0"]),
    ("> 4.0.0-canary.0, < 4.0.0-canary.34", "npm",
     ["4.0.0-canary.0.0", "4.0.0-canary.1", "4.0.0-canary.33"], ["4.0.0-canary.0", "4.0.0-canary.34", "4.0.0"]),
])
def test_a_comparator_range_admits_what_its_text_says(text: str, ecosystem: str, admitted: list[str],
                                                      refused: list[str]) -> None:
    (row,), _ = nvd_feed.comparator_ranges(text, ecosystem)  # type: ignore[misc]
    assert [v for v in admitted + refused if row.admits(v)] == admitted


@pytest.mark.parametrize("text", ["1.0 to 1.8.0", "< banana"])
def test_a_mapped_record_whose_text_is_not_the_grammar_is_counted_with_no_range(text: str) -> None:
    tally = nvd_feed.Tally()
    record = _cna(_affected([{"version": text, "status": "affected"}]))
    assert nvd_feed.record_entries(record, nvd_feed.load_package_map(), tally) == []
    assert (tally.mapped, tally.unmapped, tally.no_range) == (0, 0, 1)


def test_github_s_pdf_reader_record_reads_once_a_row_maps_it() -> None:
    """CVE-2026-62264 as NVD served it on 2026-10-31: GitHub's CNA names vendor SylphxAI,
    product pdf-reader-mcp and `>= 2.2.0, < 3.0.1`, no packageURL. The shipped map has
    no row for it, so it is counted unmapped; a row would give [2.2.0, 3.0.1)."""
    tally = nvd_feed.Tally()
    assert nvd_feed.record_entries(_record("CVE-2026-62264"), nvd_feed.load_package_map(), tally) == []
    assert (tally.with_cna, tally.unmapped) == (1, 1)
    row = nvd_feed.MapRow("SylphxAI", "pdf-reader-mcp", "", "npm", "@sylphx/pdf-reader-mcp", "test")
    (entry,) = nvd_feed.record_entries(_record("CVE-2026-62264"), [row])
    assert (entry["name"], entry["ranges"], entry["fixed"], entry["severity"], entry["score"]) == (
        "@sylphx/pdf-reader-mcp", [{"introduced": "2.2.0", "fixed": "3.0.1"}], ["3.0.1"], "HIGH", 7.5)


def test_the_four_records_of_1149_convert_as_they_did() -> None:
    """Reading comparator text changes nothing for records that carry `lessThan`."""
    rows = nvd_feed.load_package_map()
    converted = nvd_feed.merged(entry for cve in LANGFLOW_CVES + (OPEN_CVE,)
                                for entry in nvd_feed.record_entries(_record(cve), rows))
    assert [(e["name"], e["id"], e["ranges"], e["versions"]) for e in converted] == [
        ("langflow", "CVE-2026-104339", [{"introduced": "1.0.0", "last_affected": "1.12.3"}], []),
        ("langflow", "CVE-2026-110186", [{"introduced": "1.0.0", "last_affected": "1.12.8"}], []),
        ("langflow", "CVE-2026-93680", [{"introduced": "1.0.0", "last_affected": "1.12.8"}], []),
        ("@modelcontextprotocol/inspector", OPEN_CVE, [{"introduced": "2.0.0", "fixed": "2.12.0"}], []),
        ("open", OPEN_CVE, [{"introduced": "7.2.0", "fixed": "11.0.0"}], []),
        ("opencode-ai", OPEN_CVE, [{"introduced": "1.0.137", "fixed": "1.18.33"}], []),
    ]


# ---- severity ---------------------------------------------------------------------------------------


def _metric(version: str, kind: str, **data: Any) -> dict[str, Any]:
    return {"source": "x", "type": kind, "cvssData": {"version": version, **data}}


@pytest.mark.parametrize("metrics, expected", [
    ({"cvssMetricV31": [_metric("3.1", "Secondary", vectorString="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")]},
     ("CRITICAL", 9.8, "nvd-cvss3")),
    ({"cvssMetricV31": [_metric("3.1", "Secondary", vectorString="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
                        _metric("3.1", "Primary", vectorString="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H")]},
     ("HIGH", 8.1, "nvd-cvss3")),
    ({"cvssMetricV40": [_metric("4.0", "Secondary", baseSeverity="HIGH")]}, ("HIGH", None, "nvd-label")),
    ({"cvssMetricV40": [_metric("4.0", "Secondary", baseSeverity="LOW")]}, ("MEDIUM", None, "nvd-label")),
    ({"cvssMetricV31": [_metric("3.1", "Primary", vectorString="CVSS:3.1/AV:N")]}, ("MEDIUM", None, "")),
    ({}, ("MEDIUM", None, "")),
    ("nope", ("MEDIUM", None, "")),
])
def test_nvd_severity(metrics: object, expected: tuple[str, float | None, str]) -> None:
    assert nvd_feed.nvd_severity(metrics) == expected


# ---- OSV wins ---------------------------------------------------------------------------------------


_OSV_LANGFLOW = {"id": "GHSA-aaaa-lang-flow", "aliases": ["CVE-2026-110186"], "modified": "m",
                 "database_specific": {"severity": "CRITICAL"}, "affected": [
    {"package": {"ecosystem": "PyPI", "name": "langflow"},
     "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0.0"}, {"fixed": "1.13.0"}]}]}]}


def test_an_nvd_entry_osv_already_lists_is_reported_once_as_osv_s(tmp_path: Path) -> None:
    bundled = json.loads(advisory_feed.BUNDLED_FEED.read_text())
    path = advisory_feed.cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"generated_at": "t", "source": "test",
                                "entries": advisory_feed.advisory_entries(_OSV_LANGFLOW, "PyPI"),
                                "nvd": bundled["nvd"]}))
    _uv_lock(tmp_path, "1.12.8")
    (finding,) = scan(tmp_path)[0]
    group = known_vulns.feed_group(finding)
    assert group is not None
    assert sorted(part.advisory.id for part in group.parts) == ["CVE-2026-93680", "GHSA-aaaa-lang-flow"]
    (osv,) = [part for part in group.parts if "CVE-2026-110186" in part.text]
    assert "GHSA-aaaa-lang-flow (CVE-2026-110186" in osv.text and "fixed in 1.13.0" in osv.text


def test_the_rebuild_drops_an_nvd_entry_osv_already_lists() -> None:
    collector = advisory_feed.Collector()
    collector.add("PyPI", _OSV_LANGFLOW)
    collector.add_nvd(json.loads(advisory_feed.BUNDLED_FEED.read_text())["nvd"],
                      {"field": "lastModified", "start": "2026-07-02T09:00:00Z", "end": "2026-10-30T09:00:00Z",
                       "days": 120})
    written = collector.write(now=NOW)
    assert (written.nvd, written.nvd_twins) == (11, 1)
    data = json.loads(written.path.read_text())
    assert "CVE-2026-110186" not in {e["id"] for e in data["nvd"]}
    assert data["source"].endswith("; NVD's records of CNA version data modified 2026-07-02 to 2026-10-30, "
                                   "where OSV has no record of the CVE")
    assert advisory_feed.load_feed().summary()["nvdWindow"] == "2026-07-02 to 2026-10-30"


# ---- reading NVD --------------------------------------------------------------------------------------


class _Opener:
    """Answers NVD queries from a list of pages, recording each request."""

    def __init__(self, *answers: object) -> None:
        self.answers = list(answers)
        self.requests: list[urllib.request.Request] = []

    def __call__(self, request: urllib.request.Request, timeout: float | None = None) -> io.BytesIO:
        self.requests.append(request)
        answer = self.answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return io.BytesIO(json.dumps(answer).encode())


def _page(vulns: list[dict[str, Any]], total: int, start: int = 0) -> dict[str, Any]:
    return {"resultsPerPage": len(vulns), "startIndex": start, "totalResults": total, "format": "NVD_CVE",
            "version": "2.0", "vulnerabilities": vulns}


def _http_error(code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(nvd_feed.NVD_API, code, "x", {}, None)  # type: ignore[arg-type]


def test_fetch_pages_the_window_and_converts_what_maps() -> None:
    cpe_only = {"cve": {"id": "CVE-2026-90002", "sourceIdentifier": "x", "vulnStatus": "Analyzed"}}
    opener = _Opener(_page([_record("CVE-2026-110186"), cpe_only], 4),
                     _page([_record(OPEN_CVE), _record("CVE-2026-93680")], 4, 2))
    sleeps: list[float] = []
    progress: list[tuple[int, int]] = []
    fetched = nvd_feed.fetch(120, opener=opener, sleep=sleeps.append, now=NOW, page_size=2,
                             progress=lambda done, expected: progress.append((done, expected)))
    assert [(e["name"], e["id"]) for e in fetched.entries] == [
        ("langflow", "CVE-2026-110186"), ("langflow", "CVE-2026-93680"),
        ("@modelcontextprotocol/inspector", OPEN_CVE), ("open", OPEN_CVE), ("opencode-ai", OPEN_CVE)]
    assert (fetched.tally.records, fetched.tally.no_cna, fetched.tally.mapped) == (4, 1, 3)
    assert fetched.window == {"field": "lastModified", "start": "2026-07-02T09:00:00Z", "end": "2026-10-30T09:00:00Z",
                              "days": 120}
    assert fetched.pages == 2 and progress == [(1, 2), (2, 2)] and sleeps == [nvd_feed.REQUEST_INTERVAL]
    first, second = (urllib.parse.parse_qs(urllib.parse.urlsplit(r.full_url).query) for r in opener.requests)
    assert first["lastModStartDate"] == ["2026-07-02T09:00:00.000"]
    assert first["lastModEndDate"] == ["2026-10-30T09:00:00.000"]
    assert (first["startIndex"], second["startIndex"], first["resultsPerPage"]) == (["0"], ["2"], ["2"])
    assert all(r.get_header("Apikey") is None for r in opener.requests)


def test_an_api_key_is_sent_as_a_header_and_shortens_the_pause() -> None:
    opener = _Opener(_page([_record(OPEN_CVE)], 2), _page([_record("CVE-2026-93680")], 2, 1))
    sleeps: list[float] = []
    nvd_feed.fetch(1, api_key="test-nvd-key", opener=opener, sleep=sleeps.append, now=NOW, page_size=1)
    assert [r.get_header("Apikey") for r in opener.requests] == ["test-nvd-key", "test-nvd-key"]
    assert sleeps == [nvd_feed.REQUEST_INTERVAL_WITH_KEY]


@pytest.mark.parametrize("second", [503, 524])
def test_a_rate_limit_or_a_server_error_is_retried_with_a_back_off(second: int) -> None:
    """524 is the proxy in front of NVD timing out, which ended the read until it was listed."""
    opener = _Opener(_http_error(429), _http_error(second), _page([_record(OPEN_CVE)], 1))
    sleeps: list[float] = []
    fetched = nvd_feed.fetch(30, opener=opener, sleep=sleeps.append, now=NOW)
    assert len(fetched.entries) == 3 and sleeps == [nvd_feed.BACKOFF, nvd_feed.BACKOFF * 2]


@pytest.mark.parametrize("answers, message", [
    ([_http_error(404)], "NVD answered HTTP 404"),
    ([urllib.error.URLError("offline")] * nvd_feed.ATTEMPTS, "URLError"),
    ([_http_error(429)] * nvd_feed.ATTEMPTS, "NVD answered HTTP 429"),
    ([{"vulnerabilities": "nope", "totalResults": 1}], "without `vulnerabilities` and `totalResults`"),
    ([{"vulnerabilities": [], "totalResults": True}], "without `vulnerabilities` and `totalResults`"),
    ([[1, 2]] * nvd_feed.ATTEMPTS, "not a JSON object"),
])
def test_an_nvd_that_cannot_be_read_raises(answers: list[object], message: str) -> None:
    with pytest.raises(nvd_feed.NvdUpdateError, match=message):
        nvd_feed.fetch(30, opener=_Opener(*answers), sleep=lambda _s: None, now=NOW)


def test_a_query_that_never_ends_stops_at_the_page_bound(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(nvd_feed, "MAX_PAGES", 3)
    opener = _Opener(*[_page([_record(OPEN_CVE)], 10**9, i) for i in range(5)])
    with pytest.raises(nvd_feed.NvdUpdateError, match="more than 3 pages"):
        nvd_feed.fetch(30, opener=opener, sleep=lambda _s: None, now=NOW, page_size=1)
    assert len(opener.requests) == 3


@pytest.mark.parametrize("days", [0, 121, -1])
def test_the_window_is_nvd_s(days: int) -> None:
    with pytest.raises(ValueError, match="days must be 1 to 120"):
        nvd_feed.fetch(days, opener=_Opener(), now=NOW)


# ---- `aak update` -------------------------------------------------------------------------------------


def _export(records: dict[str, dict[str, Any]]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, record in records.items():
            archive.writestr(f"{name}.json", json.dumps(record))
    return buffer.getvalue()


_OSV_FLAWED = {"id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2026-9002"], "modified": "m",
               "database_specific": {"severity": "HIGH"}, "affected": [
    {"package": {"ecosystem": "PyPI", "name": "aak-flawed"},
     "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]}]}


class _Response(io.BytesIO):
    headers: dict[str, str] = {"Link": ""}


def _osv(request: urllib.request.Request, timeout: float | None = None) -> _Response:
    if request.full_url.endswith("/PyPI/all.zip"):
        return _Response(_export({"GHSA-aaaa-bbbb-cccc": _OSV_FLAWED}))
    if request.full_url.endswith(("/npm/all.zip", "/Go/all.zip", "/crates.io/all.zip", "/Maven/all.zip",
                                  "/NuGet/all.zip", "/RubyGems/all.zip", "/Packagist/all.zip", "/SwiftURL/all.zip")):
        return _Response(_export({}))
    raise AssertionError(request.full_url)


@pytest.fixture
def offline_osv(monkeypatch: pytest.MonkeyPatch) -> None:
    """`aak update`'s other downloads, answered locally."""
    from agent_audit_kit import vuln_db

    monkeypatch.setattr(vuln_db, "update_database", lambda: 7)
    monkeypatch.setattr(malicious_feed.urllib.request, "urlopen", _osv)
    for name in ("GITHUB_TOKEN", "GH_TOKEN", "NVD_API_KEY"):
        monkeypatch.delenv(name, raising=False)


def _cached() -> dict[str, Any]:
    return json.loads(advisory_feed.cache_path().read_text())


def test_aak_update_reads_nvd_into_the_feed(offline_osv: None, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    unmapped = {"cve": {"id": "CVE-2026-90004", "sourceIdentifier": "x", "affected": [{"source": "x", "affectedData": [
        {"vendor": "nobody", "product": "nothing", "versions": [
            {"version": "1.0", "lessThan": "2.0", "versionType": "semver", "status": "affected"}]}]}]}}
    opener = _Opener(_page([_record("CVE-2026-110186"), _record(OPEN_CVE), unmapped], 3))
    monkeypatch.setattr(nvd_feed, "_default_opener", lambda: opener)
    monkeypatch.setenv("NVD_API_KEY", "test-nvd-key-0123")
    result = CliRunner().invoke(cli, ["update", "--nvd-days", "30"])
    assert result.exit_code == 0, result.output
    assert "test-nvd-key-0123" not in result.output and opener.requests[0].get_header("Apikey") == "test-nvd-key-0123"
    assert "NVD: 3 records modified " in result.output
    assert ("3 carry CNA version data: 2 name a package on a registry the feed reads or software a launch row lists (4 package and 0 "
            "launch entries), 1 name none that maps and are dropped") in result.output
    assert "The CNA (vendor, product) pairs most often mapped to nothing: nobody / nothing (1)." in result.output
    assert ("Advisory feed updated: 1 entries for 1 packages (PyPI 1, npm 0, crates.io 0, Go 0, Maven 0, NuGet 0, "
            "RubyGems 0, Packagist 0, SwiftURL 0)") in result.output
    assert "NVD CNA records: 4 package and 0 launch entries, 0 more dropped because OSV already lists their CVE." in (
        result.output)
    data = _cached()
    assert sorted((e["name"], e["id"]) for e in data["nvd"]) == [
        ("@modelcontextprotocol/inspector", OPEN_CVE), ("langflow", "CVE-2026-110186"), ("open", OPEN_CVE),
        ("opencode-ai", OPEN_CVE)]
    assert data["nvd_window"]["days"] == 30 and "OSV advisory records" in data["source"]
    assert "; NVD's records of CNA version data modified " in data["source"]
    _uv_lock(tmp_path, "1.12.8")
    assert _cves(tmp_path) == [(Severity.CRITICAL, "CVE-2026-110186", 2)]  # the cache, not the bundled seed
    console = console_results(run_scan(project_root=tmp_path))
    assert "Advisory feed: cached copy, generated " in console and ", NVD CNA records modified " in console


def test_an_nvd_outage_keeps_the_cached_nvd_entries_and_rebuilds_osv(offline_osv: None,
                                                                      monkeypatch: pytest.MonkeyPatch,
                                                                      tmp_path: Path) -> None:
    window = {"field": "lastModified", "start": "2026-07-01T00:00:00Z", "end": "2026-10-29T00:00:00Z", "days": 120}
    cached_nvd = [e for e in json.loads(advisory_feed.BUNDLED_FEED.read_text())["nvd"] if e["name"] == "open"]
    path = advisory_feed.cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"generated_at": "old", "source": "old", "entries": [], "nvd": cached_nvd,
                                "nvd_window": window}))
    opener = _Opener(*[urllib.error.URLError("offline")] * nvd_feed.ATTEMPTS)
    monkeypatch.setattr(nvd_feed, "_default_opener", lambda: opener)
    result = CliRunner().invoke(cli, ["update"])
    assert result.exit_code == 2, result.output
    assert "NVD read failed: URLError: <urlopen error offline>. The advisory feed is rebuilt from OSV and keeps " \
           "the 1 NVD entries of the cached feed and the 3 launch entries of the bundled feed." in result.output
    assert ("Advisory feed updated: 1 entries for 1 packages (PyPI 1, npm 0, crates.io 0, Go 0, Maven 0, NuGet 0, "
            "RubyGems 0, Packagist 0, SwiftURL 0)") in result.output
    data = _cached()
    assert [e["id"] for e in data["entries"]] == ["GHSA-aaaa-bbbb-cccc"]  # the OSV half, rebuilt
    assert data["nvd"] == cached_nvd and data["nvd_window"] == window
    assert data["source"].endswith("; NVD's records of CNA version data modified 2026-07-01 to 2026-10-29, "
                                   "kept from the previous update, where OSV has no record of the CVE")
    assert len(opener.requests) == nvd_feed.ATTEMPTS
    _package_lock(tmp_path, "10.1.0")
    assert _cves(tmp_path) == [(Severity.HIGH, OPEN_CVE, 7)]


def test_without_a_cached_nvd_list_an_outage_keeps_the_bundled_one(offline_osv: None,
                                                                    monkeypatch: pytest.MonkeyPatch,
                                                                    tmp_path: Path) -> None:
    """A first `aak update` that cannot reach NVD must not hide the bundled entries:
    the file it writes is the one scans read from then on."""
    monkeypatch.setattr(nvd_feed, "_default_opener", lambda: _Opener(_http_error(404)))
    result = CliRunner().invoke(cli, ["update"])
    assert result.exit_code == 2 and "keeps the 12 NVD and 3 launch entries of the bundled feed." in result.output
    bundled = json.loads(advisory_feed.BUNDLED_FEED.read_text())
    assert (_cached()["nvd"], _cached()["launch"]) == (bundled["nvd"], bundled["launch"])
    _uv_lock(tmp_path, "1.12.8")
    assert [cve for _, cve, _ in _cves(tmp_path)] == ["CVE-2026-110186", "CVE-2026-93680"]


def test_nvd_days_0_reads_nothing_and_keeps_what_scans_read(offline_osv: None) -> None:
    result = CliRunner().invoke(cli, ["update", "--nvd-days", "0"])
    assert result.exit_code == 0, result.output
    assert ("NVD not read (--nvd-days 0): the advisory feed keeps the 12 NVD and 3 launch entries of the bundled "
            "feed.") in result.output
    assert (len(_cached()["nvd"]), len(_cached()["launch"])) == (12, 3)


# ---- launch rows: software a project starts ----------------------------------------------------------
# MoLing (a Go binary) and TAKO (an image) are on neither registry, so no package
# row could map their records of 30 Oct 2026; launch rows do (AAK-KNOWN-VULN-002).

LAUNCH_CVES = ("CVE-2026-62863", "CVE-2026-63377", "CVE-2026-63378")


def test_the_launch_rows_name_what_each_repository_says_to_run() -> None:
    """MoLing's README puts `/usr/local/bin/moling` in an MCP config and its go.mod
    declares github.com/gojue/moling; TAKO's docker-compose.yml runs
    fctrid/ai-agent-for-okta, and neither README names anything else. WhoDB's CLI README
    runs `whodb mcp serve` (once `whodb-cli`, still an alias) and pulls
    `clidey/whodb-cli` (tests/test_cve_batch_2026_11_28.py). DB-GPT's compose file and docker guide
    run `eosphorosai/dbgpt-openai` and `eosphorosai/dbgpt`, and AgentDock's README and compose file
    `ghcr.io/uvwt/agentdock` and `agentdockio/agentdock` (tests/test_cve_batch_2026_11_29.py)."""
    assert nvd_feed.load_launch_map() == (
        nvd_feed.LaunchRow("gojue", "moling", "github.com/gojue/moling", ("moling",), ("github.com/gojue/moling",),
                           (), "2026-10-31"),
        nvd_feed.LaunchRow("fctr-id", "okta-ai-agent", "github.com/fctr-id/okta-ai-agent", (), (),
                           ("fctrid/ai-agent-for-okta",), "2026-10-31"),
        nvd_feed.LaunchRow("clidey", "whodb", "github.com/clidey/whodb", ("whodb", "whodb-cli"), (),
                           ("clidey/whodb-cli",), "2026-11-28"),
        nvd_feed.LaunchRow("eosphoros-ai", "DB-GPT", "github.com/eosphoros-ai/db-gpt", (), (),
                           ("eosphorosai/dbgpt-openai", "eosphorosai/dbgpt"), "2026-11-29"),
        nvd_feed.LaunchRow("uvwt", "agentdock", "github.com/uvwt/agentdock", (), (),
                           ("ghcr.io/uvwt/agentdock", "agentdockio/agentdock"), "2026-11-29"),
    )


def test_the_bundled_launch_entries_are_the_fixtures_as_converted() -> None:
    """NVD's three records as served on 2026-10-31, converted with the shipped map."""
    tally = nvd_feed.Tally()
    converted = nvd_feed.merged(entry for cve in LAUNCH_CVES for entry in nvd_feed.record_entries(
        _record(cve), nvd_feed.load_package_map(), tally, nvd_feed.load_launch_map()))
    assert json.loads(advisory_feed.BUNDLED_FEED.read_text())["launch"] == converted
    assert (tally.records, tally.mapped, tally.unmapped, tally.entries, tally.launch) == (3, 3, 0, 3, 3)
    assert [(e["name"], e["id"], e["ranges"], e["fixed"], e["severity"], e["match"]) for e in converted] == [
        ("fctr-id/okta-ai-agent", "CVE-2026-63377", [{"introduced": "0", "fixed": "3.0.1-beta"}], ["3.0.1-beta"],
         "CRITICAL", {"commands": [], "go_modules": [], "images": ["fctrid/ai-agent-for-okta"]}),
        ("fctr-id/okta-ai-agent", "CVE-2026-63378", [{"introduced": "0", "fixed": "3.0.1-beta"}], ["3.0.1-beta"],
         "HIGH", {"commands": [], "go_modules": [], "images": ["fctrid/ai-agent-for-okta"]}),
        ("gojue/moling", "CVE-2026-62863", [{"introduced": "0", "fixed": "0.5.0"}], ["0.5.0"], "CRITICAL",
         {"commands": ["moling"], "go_modules": ["github.com/gojue/moling"], "images": []}),
    ]
    assert {e["ecosystem"] for e in converted} == {advisory_feed.LAUNCH}


def _moling(**fields: Any) -> dict[str, Any]:
    return {"vendor": "gojue", "product": "moling", "versions": [{"version": "< 0.5.0", "status": "affected"}],
            **fields}


@pytest.mark.parametrize("affected, mapped", [
    (_moling(), True),
    (_moling(vendor=" GoJue ", product="MoLing"), True),                 # compared without case or spaces
    (_moling(vendor="someone", repo="https://github.com/gojue/moling.git"), True),   # the repository decides
    (_moling(vendor="someone"), False),                                   # never a name alone
    (_moling(product="moling-desktop"), False),
])
def test_a_launch_row_maps_a_record_as_a_package_row_does(affected: dict[str, Any], mapped: bool) -> None:
    tally = nvd_feed.Tally()
    found = nvd_feed.record_entries(_cna(affected), nvd_feed.load_package_map(), tally, nvd_feed.load_launch_map())
    assert [e["name"] for e in found] == (["gojue/moling"] if mapped else [])
    assert (tally.launch, tally.unmapped) == ((1, 0) if mapped else (0, 1))


def test_a_record_naming_both_a_package_and_launched_software_gives_both() -> None:
    package = {"vendor": "IBM", "product": "Langflow OSS",
               "versions": [{"version": "1.0.0", "lessThan": "1.13.0", "versionType": "semver", "status": "affected"}]}
    found = nvd_feed.record_entries(_cna(package, _moling()), nvd_feed.load_package_map(), None,
                                    nvd_feed.load_launch_map())
    assert [(e["ecosystem"], e["name"], "match" in e) for e in found] == [
        ("PyPI", "langflow", False), (advisory_feed.LAUNCH, "gojue/moling", True)]


def test_without_launch_rows_a_launch_record_is_unmapped_and_its_pair_counted() -> None:
    """The watcher and the bundling of `nvd` pass no launch rows; the PDF Reader record
    maps to no row at all. Pairs that name nothing are not counted."""
    tally = nvd_feed.Tally()
    for cve in ("CVE-2026-62863", "CVE-2026-62264"):
        assert nvd_feed.record_entries(_record(cve), nvd_feed.load_package_map(), tally) == []
    nameless = {"vendor": "n/a", "product": "n/a", "versions": [{"version": "< 1.0.0", "status": "affected"}]}
    assert nvd_feed.record_entries(_cna(nameless), nvd_feed.load_package_map(), tally) == []
    assert tally.unmapped == 3
    assert tally.unmapped_pairs == {("gojue", "moling"): 1, ("SylphxAI", "pdf-reader-mcp"): 1}


def test_the_rebuild_writes_the_launch_list_and_scans_read_it() -> None:
    entries = [e for cve in LAUNCH_CVES for e in nvd_feed.record_entries(
        _record(cve), nvd_feed.load_package_map(), None, nvd_feed.load_launch_map())]
    collector = advisory_feed.Collector()
    collector.add_nvd(entries, {"field": "lastModified", "start": "2026-07-03T09:00:00Z",
                                "end": "2026-10-31T09:00:00Z", "days": 120})
    written = collector.write(now=NOW)
    assert (written.nvd, written.launch) == (0, 3)
    assert [e["id"] for e in _cached()["launch"]] == ["CVE-2026-63377", "CVE-2026-63378", "CVE-2026-62863"]
    feed = advisory_feed.load_feed()
    assert feed.origin == "cached" and not feed.bundled_lists
    assert [(row.advisory.id, row.images, row.commands) for row in feed.launch] == [
        ("CVE-2026-63377", ("fctrid/ai-agent-for-okta",), ()), ("CVE-2026-63378", ("fctrid/ai-agent-for-okta",), ()),
        ("CVE-2026-62863", (), ("moling",))]
    (moling,) = [row for row in feed.launch if row.commands]
    assert moling.advisory.matches("v0.4.0") and moling.advisory.matches("0.4.1-0.20251001000000-abcdef123456")
    assert not moling.advisory.matches("v0.5.0")


@pytest.mark.parametrize("cached, launches, bundled_lists", [
    ({"entries": []}, 3, ("nvd", "launch")),            # written by 0.6.29: no NVD list yet
    ({"entries": [], "nvd": []}, 3, ("launch",)),       # written before launch rows existed
    ({"entries": [], "nvd": [], "launch": []}, 0, ()),  # written by `aak update` now: its lists stand
])
def test_a_cached_feed_reads_the_bundled_list_it_has_no_key_for(cached: dict[str, Any], launches: int,
                                                                bundled_lists: tuple[str, ...]) -> None:
    path = advisory_feed.cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"generated_at": "t", "source": "test", **cached}))
    feed = advisory_feed.load_feed()
    assert (feed.origin, len(feed.launch), feed.bundled_lists) == ("cached", launches, bundled_lists)
    assert feed.summary().get("bundledLists", "") == ", ".join(bundled_lists)


def test_nvd_days_is_bounded_by_nvd_s_window() -> None:
    result = CliRunner().invoke(cli, ["update", "--nvd-days", "121"])
    assert result.exit_code == 2 and "121 is not in the range 0<=x<=120" in result.output


# ---- collectionURL: CVE-2026-120338 (prefab-ui) -------------------------------------------------------


def test_the_prefab_ui_record_names_its_package_by_collection_url_alone() -> None:
    """STEP 0, as NVD served JFrog's record on 2026-11-02: no packageURL, the PyPI
    project page as `collectionURL`, and `packageName`."""
    page = _fixture(PREFAB_CVE)
    assert page["format"] == "NVD_CVE" and page["totalResults"] == 1
    record = page["vulnerabilities"][0]["cve"]
    assert record["sourceIdentifier"] == "reefs@jfrog.com"
    (data,) = [d for block in record["affected"] for d in block["affectedData"]]
    assert "packageURL" not in data
    assert (data["vendor"], data["product"], data["packageName"], data["collectionURL"], data["repo"]) == (
        "PrefectHQ", "prefab-ui", "prefab-ui", "https://pypi.org/project/prefab-ui/", "git://github.com/PrefectHQ/prefab")
    assert data["defaultStatus"] == "unaffected"
    assert data["versions"] == [{"version": "0.14.0", "lessThan": "0.21.0", "versionType": "semver", "status": "affected"}]
    assert nvd_feed.record_packages(_record(PREFAB_CVE), ()) == [("PyPI", "prefab-ui", "collectionURL")]


_SEMVER_1_2 = [{"version": "1.0.0", "lessThan": "2.0.0", "versionType": "semver", "status": "affected"}]


@pytest.mark.parametrize("fields, expected", [
    ({"collectionURL": "https://pypi.org/project/prefab-ui/", "packageName": "prefab-ui"},
     ("PyPI", "prefab-ui", "collectionURL")),
    ({"collectionURL": "https://pypi.org/project/prefab-ui/"}, ("PyPI", "prefab-ui", "collectionURL")),
    ({"collectionURL": "https://pypi.org/project/prefab-ui"}, ("PyPI", "prefab-ui", "collectionURL")),
    ({"collectionURL": "https://pypi.org/project/Prefab_UI/", "packageName": "prefab-ui"},  # PEP 503
     ("PyPI", "prefab-ui", "collectionURL")),
    ({"collectionURL": "https://www.npmjs.com/package/@scope/x"}, ("npm", "@scope/x", "collectionURL")),
    ({"collectionURL": "https://www.npmjs.com/package/%40scope/x", "packageName": "@scope/x"},
     ("npm", "@scope/x", "collectionURL")),
    ({"collectionURL": "https://www.npmjs.com/package/open"}, ("npm", "open", "collectionURL")),
    # The CVE JSON 5 schema's own examples name the registry, and packageName the package.
    ({"collectionURL": "https://pypi.python.org", "packageName": "prefab-ui"}, ("PyPI", "prefab-ui", "collectionURL")),
    ({"collectionURL": "https://registry.npmjs.org", "packageName": "@scope/x"}, ("npm", "@scope/x", "collectionURL")),
])
def test_a_pypi_or_npm_collection_url_maps_without_a_row(fields: dict[str, str], expected: tuple[str, str, str]) -> None:
    affected = {"vendor": "someone", "product": "something", "versions": _SEMVER_1_2, **fields}
    assert nvd_feed.map_package(affected, ()) == expected
    (entry,) = nvd_feed.record_entries(_cna(affected), ())
    assert (entry["ecosystem"], entry["name"], entry["mapped_by"]) == expected


@pytest.mark.parametrize("fields", [
    {"collectionURL": "https://pypi.org/project/prefab-ui/", "packageName": "prefab"},     # disagrees
    {"collectionURL": "https://www.npmjs.com/package/open", "packageName": "Open"},         # npm is exact
    {"collectionURL": "https://registry.npmjs.org"},                                      # a root, no name
    {"collectionURL": "https://pypi.python.org", "packageName": "not a name"},
    {"collectionURL": "https://www.npmjs.com/package/scope/x"},                           # not `@scope/x`
])
def test_a_collection_url_that_does_not_name_one_package_is_unmapped(fields: dict[str, str]) -> None:
    """Never a guess: a page and a packageName that disagree map nothing, and the
    reviewed map is not asked instead, even for IBM's Langflow row."""
    tally = nvd_feed.Tally()
    affected = {"vendor": "IBM", "product": "Langflow OSS", "versions": _SEMVER_1_2, **fields}
    assert nvd_feed.map_package(affected, nvd_feed.load_package_map()) is None
    assert nvd_feed.record_entries(_cna(affected), nvd_feed.load_package_map(), tally) == []
    assert (tally.mapped, tally.unmapped) == (0, 1)


@pytest.mark.parametrize("url", [
    "https://github.com/PrefectHQ/prefab", "https://prefect.io/prefab", "https://crates.io/crates/x",
    "https://pypi.org/project/a/b", "https://pypi.org:8443/project/x", "https://www.npmjs.com/package/x?activeTab=code",
    "ftp://pypi.org/project/x",
])
def test_any_other_collection_url_falls_through_to_the_map(url: str) -> None:
    affected = {"vendor": "someone", "product": "prefab", "collectionURL": url, "packageName": "prefab-ui",
                "versions": _SEMVER_1_2}
    assert nvd_feed.map_package(affected, ()) is None
    langflow = {**affected, "vendor": "IBM", "product": "Langflow OSS"}
    assert nvd_feed.map_package(langflow, nvd_feed.load_package_map()) == ("PyPI", "langflow", "map")


def test_a_packageurl_wins_over_another_package_s_collection_url() -> None:
    affected = {"collectionURL": "https://pypi.org/project/prefab-ui/", "packageName": "prefab-ui",
                "packageURL": "pkg:pypi/lmdeploy", "versions": _SEMVER_1_2}
    assert nvd_feed.map_package(affected, ()) == ("PyPI", "lmdeploy", "packageURL")


@pytest.mark.parametrize("version, fires", [("0.20.2", True), ("0.14.0", True), ("0.21.0", False), ("0.13.9", False)])
def test_a_uv_lock_with_prefab_ui_is_reported_from_the_bundled_feed(tmp_path: Path, version: str, fires: bool) -> None:
    _uv_lock(tmp_path, version, name="prefab-ui")
    findings, _ = scan(tmp_path)
    named = [f for f in findings if PREFAB_CVE in f.evidence]
    assert bool(named) is fires
    if fires:
        (finding,) = named
        assert finding.severity is Severity.CRITICAL and finding.file_path == "uv.lock" and finding.line_number == 2
        assert "0.21.0" in finding.evidence and "NVD CNA record" in finding.evidence


# ---- Go and crates.io -------------------------------------------------------------------------------


@pytest.mark.parametrize("cve, ecosystem, name, row", [
    (MCP_GO_CVE, "Go", "github.com/mark3labs/mcp-go", {"introduced": "v0.48.0", "fixed": "v1.2.1"}),
    (CHATCLI_CVE, "Go", "github.com/diillson/chatcli", {"introduced": "v1.159.0", "fixed": "v1.215.2"}),
    (SURREAL_CVE, "crates.io", "surrealdb", {"introduced": "3.1.0", "fixed": "3.3.0"}),
])
def test_a_go_or_cargo_packageurl_maps_to_its_one_range(cve: str, ecosystem: str, name: str, row: dict[str, str]) -> None:
    (entry,) = nvd_feed.record_entries(_record(cve), nvd_feed.load_package_map())
    assert (entry["ecosystem"], entry["name"], entry["ranges"]) == (ecosystem, name, [row])
    assert entry["fixed"] == [row["fixed"]] and entry["mapped_by"] == "packageURL"


@pytest.mark.parametrize("purl, expected", [
    ("pkg:golang/github.com/mark3labs/mcp-go", ("Go", "github.com/mark3labs/mcp-go")),
    ("pkg:golang/github.com/mark3labs/mcp-go@v1.1.0", ("Go", "github.com/mark3labs/mcp-go")),
    ("pkg:golang/github.com/mark3labs/mcp-go?x=y#sub", ("Go", "github.com/mark3labs/mcp-go")),
    ("pkg:golang/github.com/BurntSushi/toml", ("Go", "github.com/BurntSushi/toml")),
    ("pkg:golang/gopkg.in/yaml.v3", ("Go", "gopkg.in/yaml.v3")),
    ("pkg:golang/github.com/foo/bar/v2", ("Go", "github.com/foo/bar/v2")),
    ("pkg:golang/github.com%2Ffoo%2Fbar", ("Go", "github.com/foo/bar")),
    ("PKG:GOLANG/github.com/foo/bar", ("Go", "github.com/foo/bar")),
    ("pkg:cargo/surrealdb", ("crates.io", "surrealdb")),
    ("pkg:maven/org.apache/log4j", ("Maven", "org.apache:log4j")),
    ("pkg:golang/", None),
    ("pkg:golang/github.com/foo bar", None),
    ("pkg:cargo/two/segments", None),
])
def test_purl_package_reads_go_and_cargo(purl: str, expected: tuple[str, str] | None) -> None:
    assert nvd_feed.purl_package(purl) == expected


@pytest.mark.parametrize("ecosystem, low, high", [
    ("Go", "v1.1.9", "v1.2.1"),
    ("Go", "v1.2.1-rc.1", "v1.2.1"),
    ("Go", "v0.0.0-20261101000000-abcdef123456", "v0.48.0"),
    ("Go", "v1.2.1-0.20261101000000-abcdef123456", "v1.2.1"),
    ("crates.io", "3.2.9", "3.3.0"),
])
def test_go_and_crate_versions_order_as_semver(ecosystem: str, low: str, high: str) -> None:
    low_key, high_key = malicious_feed.version_order(ecosystem, low), malicious_feed.version_order(ecosystem, high)
    assert low_key is not None and high_key is not None and low_key < high_key


def test_incompatible_is_ignored_for_ordering() -> None:
    assert malicious_feed.version_order("Go", "v2.0.0+incompatible") == malicious_feed.version_order("Go", "v2.0.0")


def test_a_go_path_keeps_its_case_where_a_crate_name_folds() -> None:
    assert malicious_feed.canonical_name("Go", "github.com/BurntSushi/toml") == "github.com/BurntSushi/toml"
    assert malicious_feed.canonical_name("crates.io", "Surreal_DB") == "surreal-db"


# ---- Maven and NuGet -------------------------------------------------------------------------


@pytest.mark.parametrize("url, name, expected", [
    ("https://repo.maven.apache.org/maven2", "org.apache.logging.log4j:log4j-core",
     ("Maven", "org.apache.logging.log4j:log4j-core")),
    ("https://repo1.maven.org/maven2/", "io.modelcontextprotocol.sdk:mcp-core",
     ("Maven", "io.modelcontextprotocol.sdk:mcp-core")),
    ("https://repo.maven.apache.org/maven2", None, False),
    ("https://repo.maven.apache.org/maven2", "log4j-core", False),
    ("https://repo.maven.apache.org/other", "a:b", None),
    ("https://api.nuget.org/v3/index.json", "Newtonsoft.Json", ("NuGet", "Newtonsoft.Json")),
    ("https://www.nuget.org/packages/Newtonsoft.Json", None, ("NuGet", "Newtonsoft.Json")),
    ("https://www.nuget.org/packages/Newtonsoft.Json/", "newtonsoft.json", ("NuGet", "newtonsoft.json")),
    ("https://www.nuget.org/packages/Newtonsoft.Json", "System.Text.Json", False),
])
def test_maven_central_and_nuget_collection_urls_name_a_package(url: str, name: str | None, expected: object) -> None:
    assert nvd_feed.collection_package(url, name) == expected


def test_a_maven_record_is_read_in_maven_order_with_its_version_type() -> None:
    versions = [{"version": "2.0-beta9", "lessThan": "2.15.0", "versionType": "maven", "status": "affected"}]
    (entry,) = nvd_feed.record_entries(
        _cna(_affected(versions, packageURL="pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")), ())
    assert (entry["ecosystem"], entry["name"], entry["ranges"]) == (
        "Maven", "org.apache.logging.log4j:log4j-core", [{"introduced": "2.0-beta9", "fixed": "2.15.0"}])
    feed = advisory_feed.parse_feed({"entries": [], "nvd": [entry]}, "cached", Path("a.json"))
    assert [bool(feed.match("Maven", entry["name"], v)) for v in ("2.0-rc1", "2.14.1", "2.15.0", "2.0-alpha1")] == [
        True, True, False, False]


def test_a_nuget_record_reads_github_s_grammar_but_not_a_lower_bound_after_a_version() -> None:
    """`> x` starts at the first version after x, which NuGet (1.2.3.1) and Maven
    (1.2.3-sp) do not have in semver's sense, so neither is read there."""
    assert nvd_feed.comparator_ranges(">= 12.0.0, < 13.0.1", "NuGet") == (
        [nvd_feed.Range("12.0.0", "13.0.1", None, "NuGet")], [])
    assert nvd_feed.comparator_ranges("> 12.0.0", "NuGet") is None
    assert nvd_feed.comparator_ranges("> 2.0", "Maven") is None
    (entry,) = nvd_feed.record_entries(_cna(_affected(
        [{"version": "< 13.0.1", "versionType": "nuget", "status": "affected"}],
        packageURL="pkg:nuget/Newtonsoft.Json")), ())
    assert (entry["ecosystem"], entry["name"], entry["ranges"]) == (
        "NuGet", "Newtonsoft.Json", [{"introduced": "0", "fixed": "13.0.1"}])


# ---- RubyGems, Packagist and Swift -------------------------------------------------------------


@pytest.mark.parametrize("url, name, expected", [
    ("https://rubygems.org", "mcp", ("RubyGems", "mcp")),
    ("https://rubygems.org/gems/omniauth", None, ("RubyGems", "omniauth")),
    ("https://rubygems.org/gems/omniauth/", "omniauth", ("RubyGems", "omniauth")),
    ("https://rubygems.org/gems/omniauth", "OmniAuth", False),
    ("https://rubygems.org", None, False),
    ("https://rubygems.org/downloads/x.gem", None, None),
    ("https://packagist.org", "neuron-core/neuron-ai", ("Packagist", "neuron-core/neuron-ai")),
    ("https://repo.packagist.org", "modx/revolution", ("Packagist", "modx/revolution")),
    ("https://packagist.org/packages/Neuron-Core/neuron-ai", "neuron-core/neuron-ai",
     ("Packagist", "neuron-core/neuron-ai")),
    ("https://packagist.org/packages/neuron-core/neuron-ai", None, ("Packagist", "neuron-core/neuron-ai")),
    ("https://packagist.org/packages/neuron-core/neuron-ai", "neuron-core/other", False),
    ("https://packagist.org", "neuron-ai", False),
])
def test_rubygems_and_packagist_collection_urls_name_a_package(url: str, name: str | None, expected: object) -> None:
    assert nvd_feed.collection_package(url, name) == expected


def test_a_gem_record_is_read_in_gem_order_but_not_a_lower_bound_after_a_version() -> None:
    """`> x` starts at the first version after x, which neither RubyGems (1.2.3.0.1) nor
    Composer (1.2.3-patch) has in semver's sense; a Swift tag is semver, which does."""
    assert nvd_feed.comparator_ranges("> 0.22.0", "RubyGems") is None
    assert nvd_feed.comparator_ranges("> 2.7.1", "Packagist") is None
    assert nvd_feed.comparator_ranges("> 2.12.0, < 2.13.1", "SwiftURL") == (
        [nvd_feed.Range("2.12.1-0", "2.13.1", None, "SwiftURL")], [])
    (entry,) = nvd_feed.record_entries(_cna(_affected(
        [{"version": "2.0.0.pre.rc1", "lessThan": "2.0.0", "versionType": "custom", "status": "affected"}],
        packageURL="pkg:gem/omniauth@2.0.0.rc1")), ())
    assert (entry["ecosystem"], entry["name"], entry["ranges"]) == (
        "RubyGems", "omniauth", [{"introduced": "2.0.0.pre.rc1", "fixed": "2.0.0"}])
    feed = advisory_feed.parse_feed({"entries": [], "nvd": [entry]}, "cached", Path("a.json"))
    assert [bool(feed.match("RubyGems", "omniauth", v)) for v in ("2.0.0.rc1", "2.0.0", "2.0.0.a")] == [
        True, False, False]


def test_a_composer_and_a_swift_record_map_by_packageurl() -> None:
    (php,) = nvd_feed.record_entries(_cna(_affected(
        [{"version": "< 2.7.1-pl", "status": "affected"}], packageURL="pkg:composer/modx/revolution")), ())
    assert (php["ecosystem"], php["name"], php["ranges"]) == (
        "Packagist", "modx/revolution", [{"introduced": "0", "fixed": "2.7.1-pl"}])
    (swift,) = nvd_feed.record_entries(_cna(_affected(
        [{"version": "2.0.0", "lessThan": "2.13.1", "versionType": "semver", "status": "affected"}],
        packageURL="pkg:swift/github.com/apple/swift-nio@2.12.0")), ())
    feed = advisory_feed.parse_feed({"entries": [], "nvd": [php, swift]}, "cached", Path("a.json"))
    assert feed.match("Packagist", "MODX/Revolution", "2.7.1")
    assert not feed.match("Packagist", "modx/revolution", "2.7.1-pl")
    assert feed.match("SwiftURL", "git@github.com:apple/swift-nio.git", "2.12.0")


# ---- step 4: records of GitHub's CNA that name a repository and no package ----------------------------

REGISTRY = FIXTURES / "registry"
DEC_11 = datetime(2026, 12, 11, 10, 30, tzinfo=timezone.utc)
CIRCLECI = "@circleci/mcp-server-circleci"
CIRCLECI_REPO = "github.com/circleci-public/mcp-server-circleci"
CIRCLECI_CVES = ("CVE-2026-95854", "CVE-2026-95855", "CVE-2026-95856", "CVE-2026-95857", "CVE-2026-95858")
CIRCLECI_COPIES = ("@iflow-mcp/mcp-server-circleci", "@mseep/mcp-server-circleci")
ENCLAVE_REPO = "github.com/agentfront/enclave"
ENCLAVE_CVES = ("CVE-2026-103934", "CVE-2026-129310", "CVE-2026-129311", "CVE-2026-85282", "CVE-2026-85283")
AUTHFETCH_CVE = "CVE-2026-77625"
AUTHFETCH_COPY = "@iflow-mcp/ymw0407-auth-fetch-mcp"
SQLITE_CVE = "CVE-2026-77631"
AIM_CVE = "CVE-2026-82400"
AIM_REPO = "github.com/opena2a-org/agent-identity-management"
REPO_ONLY_CVES = CIRCLECI_CVES + ENCLAVE_CVES + (AUTHFETCH_CVE, SQLITE_CVE, AIM_CVE)
#: The repositories whose rows 11 Dec 2026 added: without them the map is main's before it.
ROWS_OF_11_DEC = (CIRCLECI_REPO, ENCLAVE_REPO, AIM_REPO)


def _rows_without(*repos: str) -> tuple[nvd_feed.MapRow, ...]:
    return tuple(row for row in nvd_feed.load_package_map() if row.repo not in repos)


def _npm_url(name: str) -> str:
    return f"{nvd_feed.NPM_REGISTRY}/{name}"


def _pypi_url(name: str) -> str:
    return f"{nvd_feed.PYPI_REGISTRY}/{name}/json"


def _search_url(text: str) -> str:
    return f"{nvd_feed.NPM_REGISTRY}/-/v1/search?text={text}&size={nvd_feed.REGISTRY_SEARCH_SIZE}"


def _not_found(url: str) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(url, 404, "Not Found", {}, None)  # type: ignore[arg-type]


class _Registry:
    """npm and PyPI as they answered on 2026-12-11 (registry/index.json), every request
    kept. `replaced` answers chosen URLs instead: a dict (sent as JSON), a bytes body,
    an exception, or a list of those, answered in turn. A URL that neither holds fails
    the test (KeyError), so no lookup reaches past the recording."""

    def __init__(self, replaced: dict[str, object] | None = None) -> None:
        index = json.loads((REGISTRY / "index.json").read_text())
        self.recorded = {urllib.parse.unquote(row["url"]): row for row in index["answers"]}
        self.replaced = {urllib.parse.unquote(url): answer for url, answer in (replaced or {}).items()}
        self.urls: list[str] = []
        self.requests: list[urllib.request.Request] = []

    def __call__(self, request: urllib.request.Request, timeout: float | None = None) -> io.BytesIO:
        url = urllib.parse.unquote(request.full_url)
        self.urls.append(url)
        self.requests.append(request)
        answer = self.replaced[url] if url in self.replaced else self._recorded(url)
        if isinstance(answer, list):
            answer = answer.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return io.BytesIO(answer if isinstance(answer, bytes) else json.dumps(answer).encode())

    def _recorded(self, url: str) -> object:
        row = self.recorded[url]
        if row["status"] == 404:
            return _not_found(url)
        return gzip.decompress((REGISTRY / row["file"]).read_bytes())


def _fetch(*vulns: dict[str, Any], rows: tuple[nvd_feed.MapRow, ...] | None = None, known: tuple[str, ...] = (),
           registry: _Registry | None = None, lookups: int = nvd_feed.REGISTRY_LOOKUPS,
           sleeps: list[float] | None = None, now: datetime = DEC_11) -> nvd_feed.Fetched:
    """`fetch` over one NVD page of `vulns`, with the map as it was before 11 Dec 2026
    unless `rows` says otherwise, and the recorded registries."""
    return nvd_feed.fetch(2, opener=_Opener(_page(list(vulns), len(vulns))),
                          sleep=sleeps.append if sleeps is not None else (lambda _s: None), now=now,
                          rows=_rows_without(*ROWS_OF_11_DEC) if rows is None else rows, known=known,
                          registry_lookups=lookups, registry_opener=_Registry() if registry is None else registry)


def _converted(cves: tuple[str, ...]) -> list[dict[str, Any]]:
    rows = nvd_feed.load_package_map()
    return nvd_feed.merged(entry for cve in cves for entry in nvd_feed.record_entries(_record(cve), rows))


def _flagged(entries: list[dict[str, Any]], name: str, version: str) -> list[str]:
    feed = advisory_feed.parse_feed({"entries": [], "nvd": entries}, "cached", Path("a.json"))
    return sorted(cve for row in feed.match("npm", name, version) for cve in row.cves)


def _with_range(cve: str, text: str) -> dict[str, Any]:
    """The record with its one affected entry's range replaced (a test's own range)."""
    vuln = _record(cve)
    (affected,) = vuln["cve"]["affected"][0]["affectedData"]
    affected["versions"] = [{"version": text, "status": "affected"}]
    return vuln


def _review(candidates: list[str], cves: list[str], unread: tuple[str, ...] = (),
            folders: dict[str, str] | None = None) -> nvd_feed.Review:
    """A review of npm candidates, each in the folder `folders` names ("" for the root)."""
    return nvd_feed.Review([("npm", name, (folders or {}).get(name, "")) for name in candidates],
                           [("npm", name) for name in unread], cves)


def _aim_at_root() -> dict[str, object]:
    """npm's recorded @opena2a/aim-sdk document with `repository.directory` taken out:
    the one candidate as if it named the repository's root, for the tests that need a
    package to map. The recorded one names `sdk/typescript` and maps nothing."""
    url = _npm_url("@opena2a/aim-sdk")
    doc = json.loads(_Registry()._recorded(url))  # type: ignore[arg-type]
    del doc["repository"]["directory"]
    return {url: doc}


def _route(nvd: _Opener, registry: _Registry) -> Any:
    def opener(request: urllib.request.Request, timeout: float | None = None) -> io.BytesIO:
        return (nvd if request.full_url.startswith(nvd_feed.NVD_API) else registry)(request, timeout)

    return opener


class TestRepositoryOnlyRecords:
    """Records of GitHub's CNA that name a repository (vendor = owner, product = name)
    and no package. On main they map to nothing: CircleCI's five MCP-server CVEs of
    9 and 10 Dec 2026, Enclave's five sandbox escapes and AIM's SDK flaw reached no
    feed until GitHub reviewed each GHSA. 11 Dec adds a reviewed row for each, and a
    fourth mapping step in `aak update`: npm and PyPI are asked which package names
    the repository in its own metadata and has a release in the record's range, and
    exactly one such package maps (how = "registry-repo"). The registries' answers
    are the ones recorded on 2026-12-11 under tests/fixtures/nvd_cna/registry; the
    records are NVD's, saved unedited, except where a test sets its own range."""

    # -- the fixtures ----------------------------------------------------------------------------------

    def test_the_registry_recordings_are_the_answers_unedited(self) -> None:
        index = json.loads((REGISTRY / "index.json").read_text())
        assert index["read"] == "2026-12-11"
        files = set()
        for row in index["answers"]:
            if row["status"] == 404:
                assert row["file"] is None
                continue
            body = gzip.decompress((REGISTRY / row["file"]).read_bytes())
            assert (len(body), hashlib.sha256(body).hexdigest()) == (row["bytes"], row["sha256"])
            assert isinstance(json.loads(body), dict)
            files.add(row["file"])
        assert files == {path.name for path in REGISTRY.glob("*.gz")}

    def test_the_records_name_a_repository_and_no_package_and_main_s_map_drops_them(self) -> None:
        for cve in REPO_ONLY_CVES:
            record = _fixture(cve)["vulnerabilities"][0]["cve"]
            assert (record["id"], record["sourceIdentifier"]) == (cve, nvd_feed.GITHUB_CNA)
            (affected,) = [data for block in record["affected"] for data in block["affectedData"]]
            assert not {"packageURL", "collectionURL", "packageName", "repo"} & set(affected)
            assert nvd_feed.github_repo(affected) is not None
            assert nvd_feed.record_packages(_record(cve), _rows_without(*ROWS_OF_11_DEC)) == []

    # -- the reviewed rows of 11 Dec ---------------------------------------------------------------------

    def test_the_new_rows_map_each_repository_s_records_and_enclave_s_to_both_names(self) -> None:
        rows = nvd_feed.load_package_map()
        assert {cve: nvd_feed.record_packages(_record(cve), rows) for cve in REPO_ONLY_CVES} == {
            **{cve: [("npm", CIRCLECI, "map")] for cve in CIRCLECI_CVES},
            **{cve: [("npm", "@enclave-vm/core", "map"), ("npm", "enclave-vm", "map")] for cve in ENCLAVE_CVES},
            AIM_CVE: [("npm", "@opena2a/aim-sdk", "map")],
            AUTHFETCH_CVE: [], SQLITE_CVE: [],
        }
        (affected,) = _record(ENCLAVE_CVES[0])["cve"]["affected"][0]["affectedData"]
        assert nvd_feed.map_package(affected, rows) == ("npm", "@enclave-vm/core", "map")

    @pytest.mark.parametrize("version, expected", [
        ("0.19.0", ["CVE-2026-95857", "CVE-2026-95858"]),
        ("0.19.1", ["CVE-2026-95858"]),
        ("0.19.2", []),
        # No release is in all five: -95856 ends below 0.16.1, where -95858 starts.
        ("0.16.0", ["CVE-2026-95854", "CVE-2026-95855", "CVE-2026-95856", "CVE-2026-95857"]),
        ("0.16.1", ["CVE-2026-95854", "CVE-2026-95855", "CVE-2026-95857", "CVE-2026-95858"]),
    ])
    def test_circleci_s_server_is_judged_by_github_s_ranges(self, version: str, expected: list[str]) -> None:
        assert _flagged(_converted(CIRCLECI_CVES), CIRCLECI, version) == expected

    @pytest.mark.parametrize("name, version, expected", [
        ("@enclave-vm/core", "2.14.0", list(ENCLAVE_CVES)),
        ("@enclave-vm/core", "2.18.0", ["CVE-2026-129310", "CVE-2026-129311"]),
        ("@enclave-vm/core", "2.19.0", []),
        ("enclave-vm", "2.7.0", list(ENCLAVE_CVES)),
        ("enclave", "0.11.2", []),  # npm's `enclave` is eanplatter/enclave's
    ])
    def test_enclave_s_two_names_are_judged_by_github_s_ranges(self, name: str, version: str,
                                                               expected: list[str]) -> None:
        assert _flagged(_converted(ENCLAVE_CVES), name, version) == expected

    def test_enclave_s_severities_are_its_cna_s(self) -> None:
        feed = advisory_feed.parse_feed({"entries": [], "nvd": _converted(ENCLAVE_CVES)}, "cached", Path("a.json"))
        assert {row.cves[0]: row.severity for row in feed.match("npm", "@enclave-vm/core", "2.18.0")} == {
            "CVE-2026-129310": "HIGH", "CVE-2026-129311": "CRITICAL"}

    @pytest.mark.parametrize("version, expected", [("1.0.2", [AIM_CVE]), ("1.0.3", []), ("0.9.9", [])])
    def test_aim_s_typescript_sdk_is_judged_by_github_s_range(self, version: str, expected: list[str]) -> None:
        assert _flagged(_converted((AIM_CVE,)), "@opena2a/aim-sdk", version) == expected

    # -- step 4, the registries --------------------------------------------------------------------------

    def test_without_its_row_circleci_s_one_package_in_range_maps_and_the_rest_are_printed(self) -> None:
        """Three npm packages name CircleCI-Public/mcp-server-circleci; two are copies
        under other scopes (@iflow-mcp 0.14.1 and 0.14.2, @mseep 0.1.10). Only
        @circleci has a release from 0.16.1, so -95858 maps; the other four records'
        ranges reach the copies' releases and are printed for review."""
        registry = _Registry()
        sleeps: list[float] = []
        fetched = _fetch(*(_record(cve) for cve in CIRCLECI_CVES), registry=registry, sleeps=sleeps)
        assert [(e["name"], e["id"], e["mapped_by"]) for e in fetched.entries] == [
            (CIRCLECI, "CVE-2026-95858", "registry-repo")]
        assert registry.urls == [_npm_url("mcp-server-circleci"), _pypi_url("mcp-server-circleci"),
                                 _search_url("mcp-server-circleci"), _npm_url(CIRCLECI),
                                 *(_npm_url(name) for name in CIRCLECI_COPIES)]
        assert sleeps == [nvd_feed.REGISTRY_INTERVAL] * 5  # one request a second, the first unpaced
        assert all(r.get_header("User-agent").startswith("agent-audit-kit/") for r in registry.requests)
        found = fetched.tally.registry
        assert found is not None
        assert (found.records, found.osv_listed, found.pairs, found.cached, found.read, found.failed,
                found.deferred, found.requests) == (5, 0, 1, 0, 1, 0, 0, 6)
        assert (found.mapped, found.review, found.unverifiable, found.unread) == (1, 4, 0, 0)
        assert found.reviews == {("CircleCI-Public", "mcp-server-circleci"): _review(
            [CIRCLECI, *CIRCLECI_COPIES], list(CIRCLECI_CVES[:4]))}
        assert fetched.tally.github_unmapped_pairs == Counter({("CircleCI-Public", "mcp-server-circleci"): 4})
        assert (fetched.tally.mapped, fetched.tally.unmapped) == (1, 4)
        assert _flagged(fetched.entries, CIRCLECI, "0.19.1") == ["CVE-2026-95858"]
        assert _flagged(fetched.entries, CIRCLECI, "0.16.0") == []

    def test_two_packages_with_a_release_in_the_range_map_nothing_and_both_are_printed(self) -> None:
        fetched = _fetch(_with_range("CVE-2026-95858", ">= 0.14.0, < 0.15.0"))
        assert fetched.entries == []
        found = fetched.tally.registry
        assert found is not None and (found.mapped, found.review) == (0, 1)
        assert found.reviews == {("CircleCI-Public", "mcp-server-circleci"): _review(
            [CIRCLECI, "@iflow-mcp/mcp-server-circleci"], ["CVE-2026-95858"])}  # not @mseep: 0.1.10 is outside

    def test_auth_fetch_mcp_s_record_is_printed_because_npm_holds_a_copy_in_its_range(self) -> None:
        """The orders expected one candidate here. npm's search (250 results) also
        returns @iflow-mcp/ymw0407-auth-fetch-mcp 3.0.0, published by other maintainers
        with the original's repository field, and 3.0.0 is below 3.0.3: two accepted,
        so the record is printed, not mapped. Its own pin rule reports 3.0.2 already."""
        registry = _Registry()
        fetched = _fetch(_record(AUTHFETCH_CVE), registry=registry)
        assert fetched.entries == []
        assert registry.urls == [_npm_url("auth-fetch-mcp"), _pypi_url("auth-fetch-mcp"),
                                 _search_url("auth-fetch-mcp"), _npm_url(AUTHFETCH_COPY)]
        found = fetched.tally.registry
        assert found is not None and found.reviews == {("ymw0407", "auth-fetch-mcp"): _review(
            ["auth-fetch-mcp", AUTHFETCH_COPY], [AUTHFETCH_CVE])}

    @pytest.mark.parametrize("version, expected", [("3.0.2", [AUTHFETCH_CVE]), ("3.0.3", []), ("3.0.0", [])])
    def test_one_package_in_the_range_maps_auth_fetch_mcp(self, version: str, expected: list[str]) -> None:
        """The same record with a range from 3.0.1, past the copy's one release: only
        auth-fetch-mcp is in range, and it maps."""
        fetched = _fetch(_with_range(AUTHFETCH_CVE, ">= 3.0.1, < 3.0.3"))
        assert [(e["name"], e["mapped_by"]) for e in fetched.entries] == [("auth-fetch-mcp", "registry-repo")]
        assert _flagged(fetched.entries, "auth-fetch-mcp", version) == expected

    def test_without_its_row_aim_s_one_package_in_a_folder_is_printed(self) -> None:
        """npm's @opena2a/aim-sdk is the one package naming the repository, but from
        its `sdk/typescript`: the repository also publishes PyPI's and Maven's SDKs and
        a server, so the record goes to review rather than to the TypeScript SDK."""
        registry = _Registry()
        fetched = _fetch(_record(AIM_CVE), registry=registry)
        assert registry.urls == [_npm_url("agent-identity-management"), _pypi_url("agent-identity-management"),
                                 _search_url("agent-identity-management"), _npm_url("@opena2a/aim-sdk")]
        found = fetched.tally.registry
        assert fetched.entries == [] and found is not None and (found.mapped, found.review) == (0, 1)
        assert found.reviews == {("opena2a-org", "agent-identity-management"): _review(
            ["@opena2a/aim-sdk"], [AIM_CVE], folders={"@opena2a/aim-sdk": "sdk/typescript"})}
        assert fetched.tally.github_unmapped_pairs == Counter({("opena2a-org", "agent-identity-management"): 1})

    @pytest.mark.parametrize("version, expected", [("1.0.2", [AIM_CVE]), ("1.0.3", [])])
    def test_the_same_package_at_the_repository_s_root_maps(self, version: str, expected: list[str]) -> None:
        fetched = _fetch(_record(AIM_CVE), registry=_Registry(_aim_at_root()))
        assert [(e["name"], e["mapped_by"]) for e in fetched.entries] == [("@opena2a/aim-sdk", "registry-repo")]
        assert _flagged(fetched.entries, "@opena2a/aim-sdk", version) == expected
        assert fetched.tally.github_unmapped_pairs == Counter()

    def test_sqlite_mcp_server_is_silent_and_counted_unverifiable(self) -> None:
        """npm's sqlite-mcp-server 1.0.3 names no repository (1.0.0 to 1.0.2 named
        github.com/yourusername/...), PyPI's names stevefordev/sqlite-mcp, and no npm
        package links isaacgounton/sqlite-mcp-server: nothing maps."""
        registry = _Registry()
        fetched = _fetch(_record(SQLITE_CVE), registry=registry)
        assert fetched.entries == []
        assert registry.urls == [_npm_url("sqlite-mcp-server"), _pypi_url("sqlite-mcp-server"),
                                 _search_url("sqlite-mcp-server")]
        found = fetched.tally.registry
        assert found is not None
        assert (found.mapped, found.review, found.unverifiable, found.reviews) == (0, 0, 1, {})
        assert _flagged(fetched.entries, "sqlite-mcp-server", "1.0.3") == []

    def test_without_its_rows_enclave_is_printed_with_the_packages_left_unread(self) -> None:
        """npm's search finds eleven packages linking agentfront/enclave; the first five
        are read (all five have releases in range), the other six are listed unread,
        and npm's `enclave`, which names eanplatter/enclave, is no candidate."""
        fetched = _fetch(*(_record(cve) for cve in ENCLAVE_CVES))
        assert fetched.entries == []
        found = fetched.tally.registry
        assert found is not None and (found.review, found.requests) == (5, 8)
        assert found.reviews == {("agentfront", "enclave"): _review(
            ["@enclave-vm/ast", "@enclave-vm/core", "@enclave-vm/types", "@enclave-vm/browser", "enclave-vm"],
            list(ENCLAVE_CVES),
            ("@enclave-vm/stream", "@enclave-vm/broker", "@enclave-vm/runtime", "@enclave-vm/client",
             "@enclave-vm/react", "ast-guard"), folders={"@enclave-vm/ast": "libs/ast"})}

    def test_a_package_naming_another_repository_is_silent(self) -> None:
        registry = _Registry({_search_url("enclave"): {"objects": []},
                              _pypi_url("enclave"): _not_found(_pypi_url("enclave"))})
        fetched = _fetch(_record("CVE-2026-85282"), registry=registry)
        assert fetched.entries == []
        found = fetched.tally.registry
        assert found is not None
        assert (found.mapped, found.review, found.unverifiable, found.unread, found.reviews) == (0, 0, 0, 0, {})
        assert fetched.tally.github_unmapped_pairs == Counter({("agentfront", "enclave"): 1})
        cached = json.loads(nvd_feed.registry_cache_path().read_text())["pairs"][ENCLAVE_REPO]["candidates"]
        assert [(c["name"], c["repo"], c["versions"]) for c in cached] == [  # its releases are not kept
            ("enclave", "github.com/eanplatter/enclave", [])]

    def test_a_record_osv_lists_is_not_looked_up(self) -> None:
        registry = _Registry()
        fetched = _fetch(_record("CVE-2026-95858"), _record(AIM_CVE), known=("CVE-2026-95858", "GHSA-x"),
                         registry=registry)
        found = fetched.tally.registry
        assert found is not None and (found.osv_listed, found.records, found.pairs) == (1, 1, 1)
        assert not any("circleci" in url for url in registry.urls)
        assert any("agent-identity-management" in url for url in registry.urls)
        assert fetched.tally.github_unmapped_pairs == Counter({("opena2a-org", "agent-identity-management"): 1})
        assert fetched.entries == [] and found.review == 1

    def test_lookups_is_a_bound_the_most_severe_record_first_and_the_rest_wait(self) -> None:
        records = (_record(AIM_CVE), _record("CVE-2026-95858"))  # HIGH 8.1, then CRITICAL 9.0
        first = _fetch(*records, lookups=1)
        found = first.tally.registry
        assert found is not None
        assert (found.pairs, found.read, found.deferred, found.mapped, found.unread) == (2, 1, 1, 1, 1)
        assert [e["id"] for e in first.entries] == ["CVE-2026-95858"]
        registry = _Registry()
        second = _fetch(*records, lookups=1, registry=registry)
        found = second.tally.registry
        assert found is not None
        assert (found.cached, found.read, found.deferred, found.mapped, found.review) == (1, 1, 0, 1, 1)
        assert not any("circleci" in url for url in registry.urls)
        assert [e["id"] for e in second.entries] == ["CVE-2026-95858"]

    def test_one_package_read_with_others_unread_is_a_review_case(self) -> None:
        """Past five search hits the rest go unread; one of them could be in range too."""
        repo_link = "https://github.com/opena2a-org/agent-identity-management"
        hits = ["@opena2a/aim-sdk", *(f"@x{i}/aim" for i in range(5))]
        replaced: dict[str, object] = {_search_url("agent-identity-management"): {"objects": [
            {"package": {"name": name, "links": {"repository": repo_link}}} for name in hits]}}
        replaced.update({_npm_url(name): _not_found(name) for name in hits[1:5]})
        replaced.update(_aim_at_root())
        fetched = _fetch(_record(AIM_CVE), registry=_Registry(replaced))
        found = fetched.tally.registry
        assert fetched.entries == [] and found is not None
        assert found.reviews == {("opena2a-org", "agent-identity-management"): _review(
            ["@opena2a/aim-sdk"], [AIM_CVE], ("@x4/aim",))}

    @pytest.mark.parametrize("at, read", [(249, True), (250, False)])
    def test_npm_s_search_is_read_to_its_250th_result(self, at: int, read: bool) -> None:
        """An answer longer than the 250 results asked for is read to the 250th: a
        package linking the repository at index 249 is read, one at 250 is not."""
        repo_link = "https://github.com/opena2a-org/agent-identity-management"
        others = [{"package": {"name": f"other-{i}", "links": {"repository": "https://github.com/o/r"}}}
                  for i in range(300)]
        others.insert(at, {"package": {"name": "@opena2a/aim-sdk", "links": {"repository": repo_link}}})
        registry = _Registry({_search_url("agent-identity-management"): {"objects": others}})
        found = _fetch(_record(AIM_CVE), registry=registry).tally.registry
        assert found is not None
        assert (_npm_url("@opena2a/aim-sdk") in registry.urls) is read
        assert (found.review, bool(found.reviews)) == ((1, True) if read else (0, False))

    def test_a_cached_candidate_naming_another_repository_is_not_accepted(self) -> None:
        """Even with releases in range (written here into the cache), a package whose
        metadata names another repository never maps."""
        answer = {"read_at": "2026-12-10T00:00:00Z", "unread": [], "candidates": [
            {"ecosystem": "npm", "name": "enclave", "repo": "github.com/eanplatter/enclave", "folder": "",
             "versions": ["0.11.2"]}]}
        path = nvd_feed.registry_cache_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(json.dumps({"schema": nvd_feed.REGISTRY_CACHE_SCHEMA, "pairs": {ENCLAVE_REPO: answer}}).encode())
        registry = _Registry()
        fetched = _fetch(_record("CVE-2026-85282"), registry=registry)
        assert registry.urls == [] and fetched.entries == []

    def test_a_pypi_project_naming_the_repository_maps_with_its_releases_that_have_files(self) -> None:
        pypi = {"info": {"name": "aim-sdk-py", "project_urls": {
            "Website": "https://github.com/opena2a-org/website/tree/main/docs",  # first: another repository's folder
            "Source": "https://github.com/opena2a-org/agent-identity-management",
            "Docs": "https://example.com/docs"}},
            "releases": {"1.0.1": [{"filename": "aim_sdk_py-1.0.1.tar.gz"}], "1.0.2": [], "1.0.4": [{}]}}
        registry = _Registry({_pypi_url("agent-identity-management"): pypi,
                              _search_url("agent-identity-management"): {"objects": []}})
        fetched = _fetch(_record(AIM_CVE), registry=registry)
        assert [(e["ecosystem"], e["name"], e["mapped_by"]) for e in fetched.entries] == [
            ("PyPI", "aim-sdk-py", "registry-repo")]
        nvd_feed.registry_cache_path().unlink()  # else the answer above is reused
        only_empty = _Registry({_pypi_url("agent-identity-management"): {**pypi, "releases": {"1.0.2": []}},
                                _search_url("agent-identity-management"): {"objects": []}})
        assert _fetch(_record(AIM_CVE), registry=only_empty).entries == []  # 1.0.2 has no files: no release

    def test_a_review_line_names_each_package_s_folder(self) -> None:
        from agent_audit_kit.commands import update

        lines = update._registry_lines(_fetch(_record(AIM_CVE)).tally)
        assert ("  opena2a-org / agent-identity-management (CVE-2026-82400): npm @opena2a/aim-sdk "
                "(in sdk/typescript)") in lines

    def test_a_pypi_project_linking_a_folder_of_the_repository_is_printed(self) -> None:
        """A link to `/tree/<ref>/<path>` names a folder, as npm's `directory` does,
        even beside a link to the root."""
        pypi = {"info": {"name": "aim-sdk-py", "home_page": "https://github.com/opena2a-org/agent-identity-management",
                         "project_urls": {"Source": "https://github.com/opena2a-org/agent-identity-management/tree/"
                                                    "main/sdk/python"}},
                "releases": {"1.0.1": [{"filename": "aim_sdk_py-1.0.1.tar.gz"}]}}
        registry = _Registry({_pypi_url("agent-identity-management"): pypi,
                              _search_url("agent-identity-management"): {"objects": []}})
        fetched = _fetch(_record(AIM_CVE), registry=registry)
        found = fetched.tally.registry
        assert fetched.entries == [] and found is not None
        assert found.reviews == {("opena2a-org", "agent-identity-management"): nvd_feed.Review(
            [("PyPI", "aim-sdk-py", "sdk/python")], [], [AIM_CVE])}

    def test_another_cna_s_record_is_never_looked_up(self) -> None:
        vuln = _record(AIM_CVE)
        vuln["cve"]["sourceIdentifier"] = "disclosure@vulncheck.com"
        registry = _Registry()
        fetched = _fetch(vuln, registry=registry)
        assert registry.urls == [] and fetched.entries == []
        assert fetched.tally.registry is not None and fetched.tally.registry.records == 0
        assert fetched.tally.github_unmapped_pairs == Counter()

    def test_a_rejected_record_is_never_looked_up(self) -> None:
        vuln = _record(AIM_CVE)
        vuln["cve"]["vulnStatus"] = "Rejected"
        registry = _Registry()
        assert _fetch(vuln, registry=registry).entries == [] and registry.urls == []

    def test_lookups_0_asks_nothing_and_counts_the_pairs(self) -> None:
        registry = _Registry()
        fetched = _fetch(_record(AIM_CVE), lookups=0, registry=registry)
        assert registry.urls == [] and fetched.entries == [] and fetched.tally.registry is None
        assert fetched.tally.github_unmapped_pairs == Counter({("opena2a-org", "agent-identity-management"): 1})

    # -- the cache and the bounds ------------------------------------------------------------------------

    def test_answers_are_cached_in_aak_home_with_their_read_date(self) -> None:
        _fetch(_record(AIM_CVE))
        path = nvd_feed.registry_cache_path()
        assert path.parent == advisory_feed.cache_path().parent
        data = json.loads(path.read_text())
        assert data["schema"] == "registry-repo-cache-v1" and list(data["pairs"]) == [AIM_REPO]
        answer = data["pairs"][AIM_REPO]
        assert answer["read_at"] == "2026-12-11T10:30:00Z" and answer["unread"] == []
        assert [(c["ecosystem"], c["name"], c["repo"], c["folder"]) for c in answer["candidates"]] == [
            ("npm", "@opena2a/aim-sdk", AIM_REPO, "sdk/typescript")]
        registry = _Registry()
        again = _fetch(_record(AIM_CVE), registry=registry, now=DEC_11 + timedelta(days=30))
        found = again.tally.registry
        assert registry.urls == [] and again.entries == [] and found is not None
        assert (found.cached, found.review) == (1, 1)
        assert found.reviews[("opena2a-org", "agent-identity-management")].candidates == [
            ("npm", "@opena2a/aim-sdk", "sdk/typescript")]
        later = _Registry()
        _fetch(_record(AIM_CVE), registry=later, now=DEC_11 + timedelta(days=30, seconds=1))
        assert len(later.urls) == 4  # past 30 days the repository is read again

    def test_a_failed_read_is_counted_not_cached_and_retried_with_a_back_off(self) -> None:
        sleeps: list[float] = []
        registry = _Registry({_search_url("agent-identity-management"): _http_error(503)})
        fetched = _fetch(_record(AIM_CVE), registry=registry, sleeps=sleeps)
        found = fetched.tally.registry
        assert found is not None
        assert (found.read, found.failed, found.unread, found.mapped, found.requests) == (0, 1, 1, 0, 5)
        interval, backoff = nvd_feed.REGISTRY_INTERVAL, nvd_feed.REGISTRY_BACKOFF
        assert sleeps == [interval, interval, backoff, interval, backoff * 2, interval]
        assert fetched.entries == [] and not nvd_feed.registry_cache_path().exists()

    def test_a_retried_read_that_succeeds_maps(self) -> None:
        url = _search_url("agent-identity-management")
        recorded = gzip.decompress((REGISTRY / "npmsearch__agent-identity-management.json.gz").read_bytes())
        fetched = _fetch(_record(AIM_CVE), registry=_Registry({url: [_http_error(429), recorded], **_aim_at_root()}))
        assert [e["id"] for e in fetched.entries] == [AIM_CVE]

    # Ids given: on Python 3.9 pytest asks an HTTPError with no body for `__name__`,
    # which its tempfile wrapper answers with KeyError, failing collection.
    @pytest.mark.parametrize("answer", [b"<html>", _http_error(400)], ids=["html", "http-400"])
    def test_an_answer_that_is_not_a_document_fails_at_once(self, answer: object) -> None:
        registry = _Registry({_npm_url("@opena2a/aim-sdk"): answer})
        found = _fetch(_record(AIM_CVE), registry=registry).tally.registry
        assert found is not None and (found.failed, found.requests) == (1, 4)

    def test_a_package_document_over_the_byte_bound_is_listed_unread(self) -> None:
        registry = _Registry({_npm_url("@opena2a/aim-sdk"): b" " * (nvd_feed.REGISTRY_MAX_BYTES + 1)})
        fetched = _fetch(_record(AIM_CVE), registry=registry)
        found = fetched.tally.registry
        assert fetched.entries == [] and found is not None
        assert found.reviews == {("opena2a-org", "agent-identity-management"): _review(
            [], [AIM_CVE], ("@opena2a/aim-sdk",))}

    def test_the_byte_bound_is_ten_million_at_its_edge(self) -> None:
        assert nvd_feed.REGISTRY_MAX_BYTES == 10_000_000
        assert len(nvd_feed._read_capped(io.BytesIO(b"x" * 10_000_000))) == 10_000_000
        with pytest.raises(nvd_feed._TooLarge):
            nvd_feed._read_capped(io.BytesIO(b"x" * 10_000_001))

    def test_a_search_over_the_byte_bound_fails_the_repository(self) -> None:
        registry = _Registry({_search_url("agent-identity-management"): b" " * 10_000_001})
        found = _fetch(_record(AIM_CVE), registry=registry).tally.registry
        assert found is not None and (found.failed, found.unread) == (1, 1)

    def test_the_cache_file_bound_is_twenty_million_at_its_edge(self, tmp_path: Path) -> None:
        assert nvd_feed.REGISTRY_CACHE_MAX_BYTES == 20_000_000
        answer = {"read_at": "2026-12-10T00:00:00Z", "candidates": [], "unread": []}
        body = json.dumps({"schema": nvd_feed.REGISTRY_CACHE_SCHEMA, "pairs": {AIM_REPO: answer}}).encode()
        path = tmp_path / "cache.json"
        path.write_bytes(body + b" " * (20_000_000 - len(body)))  # bytes: no newline translation
        assert list(nvd_feed.load_registry_cache(path, DEC_11)) == [AIM_REPO]
        path.write_bytes(body + b" " * (20_000_001 - len(body)))
        assert nvd_feed.load_registry_cache(path, DEC_11) == {}

    def test_a_cache_that_grows_past_its_bound_after_its_size_is_read_is_not_read(
            self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        answer = {"read_at": "2026-12-10T00:00:00Z", "candidates": [], "unread": []}
        body = json.dumps({"schema": nvd_feed.REGISTRY_CACHE_SCHEMA, "pairs": {AIM_REPO: answer}}).encode()
        path = tmp_path / "cache.json"
        path.write_bytes(body + b" " * (20_000_001 - len(body)))
        real = Path.stat

        def stat(self: Path, *args: Any, **kwargs: Any) -> os.stat_result:
            found = real(self, *args, **kwargs)
            if self != path:
                return found
            return os.stat_result((found.st_mode, found.st_ino, found.st_dev, found.st_nlink, found.st_uid,
                                   found.st_gid, len(body), int(found.st_atime), int(found.st_mtime),
                                   int(found.st_ctime)))

        monkeypatch.setattr(Path, "stat", stat)
        assert path.stat().st_size == len(body)
        assert nvd_feed.load_registry_cache(path, DEC_11) == {}

    @pytest.mark.parametrize("pairs, kept", [
        ({AIM_REPO: {"read_at": "2026-12-10T00:00:00Z", "candidates": [], "unread": []}}, [AIM_REPO]),
        ({AIM_REPO: {"read_at": "2026-11-11T10:30:00Z", "candidates": [], "unread": []}}, [AIM_REPO]),  # 30 days
        ({AIM_REPO: {"read_at": "2026-11-11T10:29:59Z", "candidates": [], "unread": []}}, []),
        ({AIM_REPO: {"read_at": "2026-12-12T10:30:00Z", "candidates": [], "unread": []}}, [AIM_REPO]),
        ({AIM_REPO: {"read_at": "2026-12-12T10:30:01Z", "candidates": [], "unread": []}}, []),  # past a day ahead
        ({AIM_REPO: {"read_at": "yesterday", "candidates": [], "unread": []}}, []),
        ({AIM_REPO: {"read_at": "2026-12-10T00:00:00Z", "candidates": [], "unread": 5}}, []),
        ({AIM_REPO: {"read_at": "2026-12-10T00:00:00Z", "candidates": [], "unread": [["npm"]]}}, []),
        ({AIM_REPO: {"read_at": "2026-12-10T00:00:00Z", "unread": [],
                     "candidates": [{"ecosystem": "Go", "name": "x", "repo": "", "folder": ""}]}}, []),
        ({AIM_REPO: {"read_at": "2026-12-10T00:00:00Z", "unread": [],
                     "candidates": [{"ecosystem": "npm", "name": "x", "repo": "", "folder": ""}]}}, [AIM_REPO]),
        ({AIM_REPO: {"read_at": "2026-12-10T00:00:00Z", "unread": [],
                     "candidates": [{"ecosystem": "npm", "name": "x", "repo": ""}]}}, []),  # no folder
        ({AIM_REPO: {"read_at": "2026-12-10T00:00:00Z", "unread": [],
                     "candidates": [{"ecosystem": "npm", "name": "x", "repo": "", "folder": None}]}}, []),
        ([AIM_REPO], []),
    ])
    def test_a_cached_answer_not_of_the_cache_s_shape_or_age_is_dropped(self, tmp_path: Path, pairs: object,
                                                                         kept: list[str]) -> None:
        path = tmp_path / "cache.json"
        path.write_bytes(json.dumps({"schema": nvd_feed.REGISTRY_CACHE_SCHEMA, "pairs": pairs}).encode())
        assert list(nvd_feed.load_registry_cache(path, DEC_11)) == kept

    @pytest.mark.parametrize("body", [b"{", b"[]", b'{"schema": "registry-repo-cache-v0", "pairs": {}}'])
    def test_a_damaged_cache_costs_only_lookups(self, tmp_path: Path, body: bytes) -> None:
        path = tmp_path / "cache.json"
        path.write_bytes(body)
        assert nvd_feed.load_registry_cache(path, DEC_11) == {}
        assert nvd_feed.load_registry_cache(tmp_path, DEC_11) == {}  # a directory

    # -- reading what a package's metadata names ---------------------------------------------------------

    @pytest.mark.parametrize("value, expected", [
        ({"type": "git", "url": "git+https://github.com/CircleCI-Public/mcp-server-circleci.git"}, CIRCLECI_REPO),
        ({"url": "git+https://github.com/opena2a-org/agent-identity-management.git", "directory": "sdk/typescript"},
         AIM_REPO),
        ("https://github.com/agentfront/enclave/tree/main/libs/core", ENCLAVE_REPO),
        ("https://github.com/agentfront/enclave/issues", ENCLAVE_REPO),
        ("github:agentfront/enclave", ENCLAVE_REPO),
        ("agentfront/enclave", ENCLAVE_REPO),
        ("https://gitlab.com/group/sub/project", "gitlab.com/group/sub/project"),
        ("https://github.com/agentfront", ""),
        ({"url": 5}, ""), (None, ""), ("", ""),
    ])
    def test_the_repository_a_package_names(self, value: object, expected: str) -> None:
        assert nvd_feed._repository(value) == expected

    @pytest.mark.parametrize("value, expected", [
        ({"url": "git+https://github.com/opena2a-org/agent-identity-management.git", "directory": "sdk/typescript"},
         "sdk/typescript"),
        ({"url": "git+https://github.com/misskey-dev/misskey.git", "directory": "./packages/misskey-js/"},
         "packages/misskey-js"),
        ({"url": "x", "directory": "libs//core"}, "libs/core"), ({"url": "x", "directory": "sdk\\ts"}, "sdk/ts"),
        ({"url": "x", "directory": "."}, ""), ({"url": "x", "directory": "./"}, ""), ({"url": "x", "directory": "/"}, ""),
        ({"url": "https://github.com/a/b/tree/main/sdk", "directory": ""}, ""),  # `directory` is read first
        ({"url": "https://github.com/a/b/tree/main/sdk", "directory": 5}, "sdk"),
        ({"type": "git", "url": "git+https://github.com/CircleCI-Public/mcp-server-circleci.git"}, ""),
        ("https://github.com/opena2a-org/agent-identity-management/tree/main/sdk/python", "sdk/python"),
        ("https://github.com/agentfront/enclave/tree/main", ""),
        ("https://github.com/agentfront/enclave/tree/main/", ""),
        ("https://github.com/agentfront/enclave/blob/main/libs/core/README.md", ""),
        ("https://gitlab.com/group/project/-/tree/main/sdk", ""), ("https://codeberg.org/o/r/tree/main/sdk", ""),
        ("github:agentfront/enclave", ""), (None, ""), ({"url": 5}, ""), ("", ""),
    ])
    def test_the_folder_a_package_names(self, value: object, expected: str) -> None:
        assert nvd_feed._folder(value) == expected

    @pytest.mark.parametrize("vendor, product, expected", [
        ("CircleCI-Public", "mcp-server-circleci", (CIRCLECI_REPO, "CircleCI-Public", "mcp-server-circleci")),
        (" agentfront ", "enclave", (ENCLAVE_REPO, "agentfront", "enclave")),
        ("Microsoft", "Windows 11 Version 24H2", None),
        ("-owner", "x", None), ("owner", "..", None), ("owner", None, None), ("", "x", None),
    ])
    def test_github_repo(self, vendor: str, product: object, expected: object) -> None:
        assert nvd_feed.github_repo({"vendor": vendor, "product": product}) == expected

    # -- `aak update` --------------------------------------------------------------------------------

    def test_aak_update_prints_github_s_pairs_and_the_review_rows(self, offline_osv: None,
                                                                    monkeypatch: pytest.MonkeyPatch,
                                                                    tmp_path: Path) -> None:
        windows = {"cve": {"id": "CVE-2026-90011", "sourceIdentifier": "secure@microsoft.com", "affected": [
            {"source": "x", "affectedData": [{"vendor": "Microsoft", "product": "Windows 11", "versions": [
                {"version": "10.0.0", "lessThan": "10.0.26100", "versionType": "custom", "status": "affected"}]}]}]}}
        vulns = [*(_record(cve) for cve in CIRCLECI_CVES), _record(AUTHFETCH_CVE), _record(SQLITE_CVE), windows]
        monkeypatch.setattr(nvd_feed, "_default_opener", lambda: _route(_Opener(_page(vulns, 8)), _Registry()))
        without_circleci = _rows_without(CIRCLECI_REPO)
        monkeypatch.setattr(nvd_feed, "load_package_map", lambda path=nvd_feed.PACKAGE_MAP: without_circleci)
        result = CliRunner().invoke(cli, ["update", "--nvd-days", "2"])
        assert result.exit_code == 0, result.output
        lines = result.output.splitlines()
        assert ("Asking npm and PyPI about 3 repositories GitHub's CNA names with no package "
                "(one request a second)...") in lines
        assert ("GitHub's CNA: 7 records name a repository and no package that maps. OSV lists 0 of them; for the "
                "other 7, npm and PyPI were asked about 3 repositories: 0 answered from the cache, 3 read in 13 "
                "requests, 0 could not be read and 0 wait for the next update (--registry-lookups).") in lines
        assert ("Of those 7 records, 1 map to the one package whose own metadata names the repository's root, or "
                "a folder named as the package and the record's product, and has a release in the range "
                "(registry-repo, registry-repo-folder), 5 have several such packages or one in another folder of the "
                "repository, 1 find only packages that name no repository (unverifiable) and 0 wait for their "
                "repository to be read.") in lines
        assert ("GitHub's CNA (vendor, product) pairs mapped to nothing, OSV's CVEs aside: CircleCI-Public / "
                "mcp-server-circleci (4); isaacgounton / sqlite-mcp-server (1); ymw0407 / auth-fetch-mcp (1).") in lines
        review = lines.index("Repositories no package maps alone (several name them and have a release in the "
                             "range, or one does from a folder not named as the record's product), for a reviewed "
                             "row in data/cna_package_map.json:")
        assert lines[review + 1:review + 3] == [
            "  CircleCI-Public / mcp-server-circleci (CVE-2026-95854, CVE-2026-95855, CVE-2026-95856, "
            "CVE-2026-95857): npm @circleci/mcp-server-circleci, npm @iflow-mcp/mcp-server-circleci, "
            "npm @mseep/mcp-server-circleci",
            "  ymw0407 / auth-fetch-mcp (CVE-2026-77625): npm auth-fetch-mcp, npm @iflow-mcp/ymw0407-auth-fetch-mcp",
        ]
        assert "Microsoft / Windows 11 (1)" in result.output  # all CNAs' line, as before
        assert [e["id"] for e in _cached()["nvd"] if e["name"] == CIRCLECI] == ["CVE-2026-95858"]
        (tmp_path / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
            "": {"name": "x"}, f"node_modules/{CIRCLECI}": {"version": "0.19.1"}}}, indent=2))
        findings, _ = scan(tmp_path)
        assert [(f.rule_id, f.severity) for f in findings] == [(RULE, Severity.CRITICAL)]
        assert "CVE-2026-95858" in findings[0].evidence

    def test_aak_update_asks_nothing_about_a_cve_osv_lists(self, offline_osv: None,
                                                          monkeypatch: pytest.MonkeyPatch) -> None:
        listed = _record(AIM_CVE)
        listed["cve"]["id"] = "CVE-2026-9002"  # the CVE the OSV export `_osv` serves aliases
        registry = _Registry()
        monkeypatch.setattr(nvd_feed, "_default_opener", lambda: _route(_Opener(_page([listed], 1)), registry))
        without_aim = _rows_without(AIM_REPO)
        monkeypatch.setattr(nvd_feed, "load_package_map", lambda path=nvd_feed.PACKAGE_MAP: without_aim)
        result = CliRunner().invoke(cli, ["update", "--nvd-days", "2"])
        assert result.exit_code == 0, result.output
        assert registry.urls == []
        assert ("GitHub's CNA: 1 records name a repository and no package that maps. OSV lists 1 of them; for the "
                "other 0, npm and PyPI were asked about 0 repositories") in result.output

    def test_aak_update_with_lookups_0_reads_no_registry(self, offline_osv: None,
                                                        monkeypatch: pytest.MonkeyPatch) -> None:
        nvd = _Opener(_page([_record(SQLITE_CVE)], 1))
        monkeypatch.setattr(nvd_feed, "_default_opener", lambda: nvd)
        result = CliRunner().invoke(cli, ["update", "--nvd-days", "2", "--registry-lookups", "0"])
        assert result.exit_code == 0, result.output
        assert len(nvd.requests) == 1 and "npm and PyPI" not in result.output
        assert ("GitHub's CNA (vendor, product) pairs mapped to nothing, OSV's CVEs aside: "
                "isaacgounton / sqlite-mcp-server (1).") in result.output

    def test_a_registry_outage_does_not_fail_the_update(self, offline_osv: None,
                                                        monkeypatch: pytest.MonkeyPatch) -> None:
        registry = _Registry({_search_url("sqlite-mcp-server"): urllib.error.URLError("offline")})
        monkeypatch.setattr(nvd_feed, "_default_opener",
                            lambda: _route(_Opener(_page([_record(SQLITE_CVE)], 1)), registry))
        result = CliRunner().invoke(cli, ["update", "--nvd-days", "2"])
        assert result.exit_code == 0, result.output
        assert "1 could not be read" in result.output and "1 wait for their repository to be read." in result.output

    def test_the_option_s_default_is_the_module_s_bound(self) -> None:
        from agent_audit_kit.commands import update

        assert update._REGISTRY_LOOKUPS == nvd_feed.REGISTRY_LOOKUPS == 100
        (option,) = [p for p in update.update_cmd.params if p.name == "registry_lookups"]
        assert option.default == nvd_feed.REGISTRY_LOOKUPS
