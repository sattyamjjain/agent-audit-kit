"""2026-12-12 (b): twenty-one records the 12 December work orders name, published 10 to 12 December.

No section had disposed of them and the watcher had filed none. Nineteen are CVEs, two are
GitHub advisories of Convex with no CVE. The section of CHANGELOG.cves.md rules on each:

* three new pins, read in the releases: `AAK-MCP-SHELLSERVER-CVE-2026-85735-001` (PyPI
  `mcp-shell-server` below 1.1.2, the sdists), `AAK-MCP-CHROMEDEVTOOLSAXI-CVE-2026-102343-001`
  (npm `chrome-devtools-axi` below 0.1.27) and `AAK-KANBAN-CVE-2026-62678-001` (npm `kanban` from
  0.1.5 below 0.1.66), the tarballs;
* uv's CVE-2026-149508 joins `AAK-RUNTIME-ADV-004` through a row of data/runtime_advisories.json
  (tests/test_runtime_advisories.py holds the rule's side);
* ten left to the advisory feed: concord-mcp and Enclave, which the bundled feed holds, and
  eight that `aak update` adds from OSV or NVD;
* six reported by nothing, and Open-Generative-AI's desktop app out of scope.

The section also corrects the 2026-12-11 CircleCI rows: OSV published npm records of
GHSA-xv5j-cwgj-22r4 and GHSA-4pxc-9x5p-39fc late on 11 December, and the feed 0.7.3 bundles
holds both. And the bundled malicious-release feed gains @zebbern/hacktricks-mcp
(GHSA-pwmf-wpm2-3jgm, OSV's MAL-2026-21794) through scripts/refresh_bundled_malicious.py.

NVD's API records are saved unedited under tests/fixtures/nvd_cna and OSV's npm and Go records
under tests/fixtures/osv, as the APIs returned them on 2026-12-12. Nothing here touches the
network.
"""

from __future__ import annotations

import importlib.util
import json
import re
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit import advisory_feed, nvd_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.rules.fixable import PIN_TABLE_FIXABLE
from agent_audit_kit.scanners import mcp_cve_pins_2026_07
from agent_audit_kit.scanners import runtime_advisories as ra
from agent_audit_kit.scanners.known_vulns import evidence_cves
from _feed_parts import advisories

HERE = Path(__file__).parent
REPO = HERE.parent
PACKAGE_DIR = REPO / "agent_audit_kit"
NVD_CNA = HERE / "fixtures" / "nvd_cna"
OSV = HERE / "fixtures" / "osv"
CVES = HERE / "fixtures" / "cves"
LIMITS = HERE / "fixtures" / "limitations"
LEDGER = REPO / "CHANGELOG.cves.md"
NOW = datetime(2026, 12, 12, 12, 22, tzinfo=timezone.utc)

SHELL, AXI, KANBAN, UV = "CVE-2026-85735", "CVE-2026-102343", "CVE-2026-62678", "CVE-2026-149508"
CONCORD, ENCLAVE = "CVE-2026-150263", "CVE-2026-129313"
NEZHA_IDS, NEZHA_EXEC, DEJAVU = "CVE-2026-150307", "CVE-2026-150308", "CVE-2026-85991"
SERVICESTACK, OPENLORE, AXIOS = "CVE-2026-149482", "CVE-2026-87001", "CVE-2026-149493"
CONVEX_CORS, CONVEX_REBIND = "GHSA-p8mc-r577-q897", "GHSA-qw8j-4xj7-6f28"
HOMARR, LIGHTSPEED, NEXTCRM = "CVE-2026-72002", "CVE-2026-150496", "CVE-2026-102347"
POSTIZ, FASTCRW, AGENTA = "CVE-2026-150030", "CVE-2026-102288", "CVE-2026-150261"
OPENGENAI = "CVE-2026-147818"

SHELL_RULE = "AAK-MCP-SHELLSERVER-CVE-2026-85735-001"
AXI_RULE = "AAK-MCP-CHROMEDEVTOOLSAXI-CVE-2026-102343-001"
KANBAN_RULE = "AAK-KANBAN-CVE-2026-62678-001"
UV_RULE = "AAK-RUNTIME-ADV-004"
KNOWN = "AAK-KNOWN-VULN-001"
MALICIOUS = "AAK-MALICIOUS-RELEASE-001"
NEW_RULES = (SHELL_RULE, AXI_RULE, KANBAN_RULE)
RULE_OF = {SHELL: SHELL_RULE, AXI: AXI_RULE, KANBAN: KANBAN_RULE}
CAP_ENDING = "a lockfile entry keeps its line at any depth."

BUNDLED_FEED = (CONCORD, ENCLAVE)
AFTER_UPDATE = (NEZHA_IDS, NEZHA_EXEC, DEJAVU, SERVICESTACK, OPENLORE, AXIOS, CONVEX_CORS, CONVEX_REBIND)
NOT_REPORTED = (HOMARR, LIGHTSPEED, NEXTCRM, POSTIZ, FASTCRW, AGENTA)
OUT_OF_SCOPE = (OPENGENAI,)
RECORDS = (*RULE_OF, UV, *BUNDLED_FEED, *AFTER_UPDATE, *NOT_REPORTED, *OUT_OF_SCOPE)
CVE_RECORDS = tuple(r for r in RECORDS if r.startswith("CVE-"))
# OSV's packaged records the feed rows rest on, and the two CircleCI ones the correction names.
OSV_RECORDS = ("GHSA-33x2-jv8j-4cxv", "GHSA-5j8x-q7q6-58j5", CONVEX_CORS, CONVEX_REBIND, "GHSA-x885-hr98-9crg",
               "GHSA-xv5j-cwgj-22r4", "GHSA-4pxc-9x5p-39fc")
# The fifteen the watcher matches with no row: by the `mcp` keyword or its relevance test.
WATCHED = (SHELL, AXI, HOMARR, FASTCRW, NEXTCRM, POSTIZ, AGENTA, CONCORD, ENCLAVE, LIGHTSPEED, NEZHA_EXEC,
           DEJAVU, OPENGENAI, SERVICESTACK, OPENLORE)

NEZHA_GO = "github.com/nezhahq/nezha"
DEJAVU_GO = "github.com/vshulcz/deja-vu"


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _osv(ident: str) -> dict[str, Any]:
    return json.loads((OSV / f"{ident}.json").read_text(encoding="utf-8"))


def _text(cve: str) -> str:
    (text,) = [d["value"] for d in _nvd(cve)["cve"]["descriptions"] if d["lang"] == "en"]
    return text


def _write(root: Path, name: str, text: str) -> Path:
    (root / name).parent.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return root


def _package_json(root: Path, name: str, version: str) -> Path:
    return _write(root, "package.json", json.dumps({"name": "app", "dependencies": {name: version}}))


def _requirements(root: Path, line: str) -> Path:
    return _write(root, "requirements.txt", f"{line}\n")


def _go_mod(root: Path, module: str, version: str) -> Path:
    return _write(root, "go.mod", f"module example.com/app\n\ngo 1.22\n\nrequire {module} v{version}\n")


def _csproj(root: Path, name: str, version: str) -> Path:
    return _write(root, "app.csproj", '<Project Sdk="Microsoft.NET.Sdk">\n  <ItemGroup>\n'
                  f'    <PackageReference Include="{name}" Version="{version}" />\n  </ItemGroup>\n</Project>\n')


def _compose(root: Path, ref: str) -> Path:
    return _write(root, "docker-compose.yml", f"services:\n  app:\n    image: {ref}\n")


def _mcp(root: Path, command: str, *args: str) -> Path:
    return _write(root, ".mcp.json", json.dumps({"mcpServers": {"s": {"command": command, "args": list(args)}}}))


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


# The entry `aak update --ecosystems npm,PyPI,Go,NuGet --nvd-days 3` wrote for CVE-2026-102343 at
# 12:22 UTC on 2026-12-12, after asking npm which package names the repository: the registry
# lookup reads the network, so the test takes the entry it wrote.
AXI_UPDATE_ENTRY: dict[str, Any] = {
    "id": AXI, "aliases": [], "ecosystem": "npm", "name": "chrome-devtools-axi",
    "ranges": [{"introduced": "0", "fixed": "0.1.27"}], "versions": [], "fixed": ["0.1.27"], "severity": "HIGH",
    "score": 8.3, "scored_by": "nvd-cvss3", "modified": "2026-12-12T00:17:51.860",
    "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-102343", "source": "nvd",
    "cna": "security-advisories@github.com", "mapped_by": "registry-repo"}


def _update() -> None:
    """The feed `aak update` writes (HOME is per test) after reading these NVD records and OSV's
    packaged records, each handed to the collector once per registry it names."""
    collector = advisory_feed.Collector()
    for ident in OSV_RECORDS:
        record = _osv(ident)
        for ecosystem in sorted({a["package"]["ecosystem"] for a in record["affected"]}):
            collector.add(ecosystem, record)
    collector.add_nvd([*[e for cve in CVE_RECORDS for e in _entries(cve)], AXI_UPDATE_ENTRY], None)
    collector.write(now=NOW)


def _feed(findings: list[Finding], rule_id: str = KNOWN) -> dict[str, Severity]:
    """The batch's records the feed rule names, at the severity it reports them."""
    named: dict[str, Severity] = {}
    for f in findings:
        if f.rule_id != rule_id:
            continue
        for text, level in advisories(f):
            for ident in (*evidence_cves(text), *(i for i in (CONVEX_CORS, CONVEX_REBIND) if i in text)):
                if ident in RECORDS:
                    named[ident] = level
    return named


def _ids(findings: list[Finding]) -> set[str]:
    return {f.rule_id for f in findings}


# ---- the saved records ----------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "source", "published"), [
    (SHELL, "security-advisories@github.com", "2026-12-11T18:24:21.130"),
    (AXI, "security-advisories@github.com", "2026-12-11T22:18:12.730"),
    (KANBAN, "security-advisories@github.com", "2026-12-10T20:21:30.887"),
    (UV, "disclosure@vulncheck.com", "2026-12-10T15:18:49.237"),
    (CONCORD, "disclosure@vulncheck.com", "2026-12-11T17:20:51.847"),
    (ENCLAVE, "security-advisories@github.com", "2026-12-11T18:22:28.047"),
    (NEZHA_IDS, "disclosure@vulncheck.com", "2026-12-11T20:18:17.940"),
    (NEZHA_EXEC, "disclosure@vulncheck.com", "2026-12-11T20:18:18.503"),
    (DEJAVU, "security-advisories@github.com", "2026-12-10T20:21:34.977"),
    (SERVICESTACK, "disclosure@vulncheck.com", "2026-12-10T15:18:43.803"),
    (OPENLORE, "security-advisories@github.com", "2026-12-10T19:22:03.950"),
    (AXIOS, "disclosure@vulncheck.com", "2026-12-10T15:18:46.033"),
    (HOMARR, "disclosure@vulncheck.com", "2026-12-11T19:18:20.600"),
    (LIGHTSPEED, "secalert@redhat.com", "2026-12-12T00:17:54.110"),
    (NEXTCRM, "security-advisories@github.com", "2026-12-11T23:17:48.080"),
    (POSTIZ, "4cdc9741-f887-419a-a2fd-acbbd2729276", "2026-12-11T03:20:26.323"),
    (FASTCRW, "security-advisories@github.com", "2026-12-11T23:17:46.913"),
    (AGENTA, "disclosure@vulncheck.com", "2026-12-11T17:20:51.437"),
    (OPENGENAI, "disclosure@vulncheck.com", "2026-12-10T19:21:18.673"),
])
def test_the_saved_records(cve: str, source: str, published: str) -> None:
    record = _nvd(cve)["cve"]
    assert (record["id"], record["sourceIdentifier"], record["published"]) == (cve, source, published)


def test_every_cve_record_is_saved() -> None:
    assert len(CVE_RECORDS) == 19 and all(_nvd(cve)["cve"]["id"] == cve for cve in CVE_RECORDS)


@pytest.mark.parametrize(("cve", "opening"), [
    (SHELL, "mcp-shell-server provides an MCP server for allowlisted shell command execution"),
    (AXI, "chrome-devtools-axi is an AXI-compliant wrapper for chrome-devtools-mcp. Prior to 0.1.27"),
    (KANBAN, "Kanban is a local web application for running CLI agents in parallel. Prior to 0.1.66"),
    (UV, "Astral uv 0.1.29 before 0.13.10 extracts ZIP members that use data descriptors"),
    (HOMARR, "Homarr from 1.65.0 prior to 2.5.0 contains a cross-site request forgery vulnerability"),
    (OPENGENAI, "Open-Generative-AI desktop (Electron) through build 2.1.0, prior to commit 33a4c53"),
])
def test_what_the_records_say(cve: str, opening: str) -> None:
    assert _text(cve).startswith(opening)


def test_the_shell_server_record_names_the_git_keys() -> None:
    for text in ("rejects only selected execution-capable git -c configuration keys",
                 "core.fsmonitor and diff.external", "This issue is fixed in 1.1.2."):
        assert text in _text(SHELL), text


@pytest.mark.parametrize("ident", OSV_RECORDS)
def test_the_saved_osv_records(ident: str) -> None:
    record = _osv(ident)
    assert record["id"] == ident and record["modified"].startswith(("2026-12-11", "2026-12-12"))


@pytest.mark.parametrize(("ident", "ecosystem", "name", "events"), [
    ("GHSA-33x2-jv8j-4cxv", "npm", "kanban", [{"introduced": "0"}, {"fixed": "0.1.66"}]),
    ("GHSA-5j8x-q7q6-58j5", "npm", "openlore", [{"introduced": "0"}, {"fixed": "2.1.8"}]),
    (CONVEX_CORS, "npm", "convex", [{"introduced": "1.22.0"}, {"fixed": "1.41.0"}]),
    (CONVEX_REBIND, "npm", "convex", [{"introduced": "1.41.0"}, {"fixed": "1.48.0"}]),
    ("GHSA-x885-hr98-9crg", "Go", DEJAVU_GO, [{"introduced": "0"}, {"fixed": "0.13.0"}]),
    ("GHSA-xv5j-cwgj-22r4", "npm", "@circleci/mcp-server-circleci", [{"introduced": "0.16.1"}, {"fixed": "0.19.2"}]),
    ("GHSA-4pxc-9x5p-39fc", "npm", "@circleci/mcp-server-circleci", [{"introduced": "0"}, {"fixed": "0.19.1"}]),
])
def test_what_osv_packages(ident: str, ecosystem: str, name: str, events: list[dict[str, str]]) -> None:
    (affected,) = _osv(ident)["affected"]
    assert (affected["package"]["ecosystem"], affected["package"]["name"]) == (ecosystem, name)
    (ranged,) = affected["ranges"]
    assert ranged["events"] == events


def test_the_convex_advisories_have_no_cve() -> None:
    for ident in (CONVEX_CORS, CONVEX_REBIND):
        assert not _osv(ident).get("aliases") and _osv(ident)["database_specific"]["severity"] == "HIGH"


def test_osv_published_the_circleci_advisories_late_on_11_december() -> None:
    assert _osv("GHSA-4pxc-9x5p-39fc")["published"] == "2026-12-11T22:23:03Z"
    assert _osv("GHSA-xv5j-cwgj-22r4")["published"] == "2026-12-11T22:26:20Z"
    assert _osv("GHSA-4pxc-9x5p-39fc")["aliases"] == ["CVE-2026-95857"]
    assert _osv("GHSA-xv5j-cwgj-22r4")["aliases"] == ["CVE-2026-95858"]


# ---- what NVD names -------------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "packages"), [
    (UV, [("PyPI", "uv", "packageURL")]),
    (CONCORD, [("npm", "concord-mcp", "packageURL")]),
    (ENCLAVE, [("npm", "@enclave-vm/core", "map"), ("npm", "enclave-vm", "map")]),
    (NEZHA_IDS, [("Go", NEZHA_GO, "packageURL")]), (NEZHA_EXEC, [("Go", NEZHA_GO, "packageURL")]),
    (SERVICESTACK, [("NuGet", "ServiceStack.AI.Chat", "packageURL")]),
    (AXIOS, [("npm", "axios", "packageURL")]),
])
def test_the_records_nvd_maps_to_a_package(cve: str, packages: list[tuple[str, str, str]]) -> None:
    assert nvd_feed.record_packages(_nvd(cve), nvd_feed.load_package_map()) == packages


@pytest.mark.parametrize("cve", [SHELL, AXI, KANBAN, DEJAVU, OPENLORE, HOMARR, LIGHTSPEED, NEXTCRM, POSTIZ,
                                 FASTCRW, AGENTA, OPENGENAI])
def test_the_records_nvd_maps_to_nothing(cve: str) -> None:
    assert nvd_feed.record_packages(_nvd(cve), nvd_feed.load_package_map()) == []
    assert _entries(cve) == []


@pytest.mark.parametrize(("cve", "repository"), [
    (SHELL, ("tumf", "mcp-shell-server")), (AXI, ("kunchenguid", "chrome-devtools-axi")),
    (KANBAN, ("cline", "kanban")), (NEXTCRM, ("pdovhomilja", "nextcrm-app")), (FASTCRW, ("fastcrw", "crw")),
])
def test_aak_update_asks_the_registries_about_github_s_records(cve: str, repository: tuple[str, str]) -> None:
    asks = nvd_feed._registry_asks(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.load_launch_map())
    assert [nvd_feed.github_repo(a)[1:] for a in asks] == [repository]  # type: ignore[index]


@pytest.mark.parametrize("cve", [HOMARR, LIGHTSPEED, POSTIZ, AGENTA, OPENGENAI])
def test_no_registry_lookup_for_the_other_cnas(cve: str) -> None:
    assert nvd_feed._registry_asks(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.load_launch_map()) == []


def test_the_uv_record_gives_the_runtime_row_s_range() -> None:
    (entry,) = _entries(UV)
    assert (entry["ecosystem"], entry["name"], entry["ranges"], entry["severity"]) == (
        "PyPI", "uv", [{"introduced": "0.1.29", "last_affected": "0.13.9"}], "HIGH")
    (row,) = [a for a in json.loads(ra.BUNDLED.read_text())["advisories"] if "CVE-2026-149508" in a["aliases"]]
    assert (row["id"], row["affected_from"], row["fixed_by_line"]) == ("GHSA-vjvj-3m3f-fgmm", "0.1.29", {"0.13": "0.13.10"})
    (v31,) = _nvd(UV)["cve"]["metrics"]["cvssMetricV31"]
    (v40,) = _nvd(UV)["cve"]["metrics"]["cvssMetricV40"]
    assert (v31["cvssData"]["baseScore"], v40["cvssData"]["baseScore"], v31["cvssData"]["baseSeverity"]) == (
        8.8, 8.6, "HIGH")


# ---- the three new rules --------------------------------------------------------------------


def _pins(root: Path, rule_id: str) -> list[str]:
    return [f.rule_id for f in mcp_cve_pins_2026_07.scan(root)[0] if f.rule_id == rule_id]


def _pin_rows(rule_id: str) -> list[Any]:
    return [p for p in mcp_cve_pins_2026_07._PINS if p.rule_id == rule_id]


@pytest.mark.parametrize(("rule_id", "cve"), [(SHELL_RULE, SHELL), (AXI_RULE, AXI), (KANBAN_RULE, KANBAN)])
def test_the_rules(rule_id: str, cve: str) -> None:
    rule = RULES[rule_id]
    assert rule.cve_references == [cve] and rule.severity is Severity.HIGH
    assert rule.limitations.endswith(CAP_ENDING)
    assert rule_id in PIN_TABLE_FIXABLE


def test_the_rules_references() -> None:
    assert RULES[SHELL_RULE].owasp_mcp_references == ["MCP05:2025", "MCP04:2025"]
    assert RULES[AXI_RULE].owasp_mcp_references == ["MCP07:2025", "MCP04:2025"]
    assert RULES[KANBAN_RULE].owasp_mcp_references == [] and "Not an MCP surface" in RULES[KANBAN_RULE].limitations


def test_the_pin_rows() -> None:
    (shell,) = _pin_rows(SHELL_RULE)
    assert (shell.names, shell.introduced, shell.floor, shell.ecosystem, shell.requires_version) == (
        ("mcp-shell-server",), None, (1, 1, 2), "py", True)
    (axi,) = _pin_rows(AXI_RULE)
    assert (axi.names, axi.introduced, axi.floor, axi.ecosystem, axi.requires_version) == (
        ("chrome-devtools-axi",), None, (0, 1, 27), None, True)
    (kanban,) = _pin_rows(KANBAN_RULE)
    assert (kanban.names, kanban.introduced, kanban.floor, kanban.ecosystem, kanban.requires_version) == (
        ("kanban",), (0, 1, 5), (0, 1, 66), "js", True)
    for row in (shell, axi, kanban):
        assert not row.no_release and not row.requires_arg and not row.records and not row.also


@pytest.mark.parametrize(("line", "reported"), [
    ("mcp-shell-server==1.0.0", True), ("mcp-shell-server==1.1.1", True), ("mcp-shell-server>=1.0,<1.2", True),
    ("mcp-shell-server==1.1.2", False), ("mcp-shell-server==1.1.15", False), ("mcp-shell-server", False)])
def test_mcp_shell_server_versions(tmp_path: Path, line: str, reported: bool) -> None:
    assert _pins(_requirements(tmp_path, line), SHELL_RULE) == ([SHELL_RULE] if reported else [])


def test_npm_s_mcp_shell_server_is_another_project(tmp_path: Path) -> None:
    assert _pins(_package_json(tmp_path, "mcp-shell-server", "1.0.1"), SHELL_RULE) == []


@pytest.mark.parametrize(("args", "reported"), [
    (["mcp-shell-server@1.1.1"], True), (["--from", "mcp-shell-server==1.1.1", "mcp-shell-server"], True),
    (["mcp-shell-server@1.1.2"], False), (["mcp-shell-server"], False)])
def test_uvx_launches(tmp_path: Path, args: list[str], reported: bool) -> None:
    assert _pins(_mcp(tmp_path, "uvx", *args), SHELL_RULE) == ([SHELL_RULE] if reported else [])


@pytest.mark.parametrize(("version", "reported"), [
    ("0.1.0", True), ("0.1.26", True), ("^0.1.20", True), ("0.1.27", False), ("0.1.46", False), ("latest", False)])
def test_chrome_devtools_axi_versions(tmp_path: Path, version: str, reported: bool) -> None:
    assert _pins(_package_json(tmp_path, "chrome-devtools-axi", version), AXI_RULE) == (
        [AXI_RULE] if reported else [])


@pytest.mark.parametrize(("version", "reported"), [
    ("0.0.3", False), ("0.1.0", False), ("0.1.4", False), ("0.1.5", True), ("0.1.65", True), ("^0.1.0", True),
    ("0.1.66", False), ("0.1.70", False), ("latest", False)])
def test_kanban_versions(tmp_path: Path, version: str, reported: bool) -> None:
    assert _pins(_package_json(tmp_path, "kanban", version), KANBAN_RULE) == ([KANBAN_RULE] if reported else [])


def test_pypi_s_kanban_is_another_project(tmp_path: Path) -> None:
    assert _pins(_requirements(tmp_path, "kanban==0.1.6"), KANBAN_RULE) == []


@pytest.mark.parametrize(("command", "args", "rule_id", "reported"), [
    ("npx", ["-y", "chrome-devtools-axi@0.1.0"], AXI_RULE, True), ("npx", ["-y", "chrome-devtools-axi"], AXI_RULE, False),
    ("chrome-devtools-axi", [], AXI_RULE, False), ("npx", ["-y", "kanban@0.1.60"], KANBAN_RULE, True),
    ("npx", ["-y", "kanban"], KANBAN_RULE, False), ("kanban", [], KANBAN_RULE, False)])
def test_launches(tmp_path: Path, command: str, args: list[str], rule_id: str, reported: bool) -> None:
    """A launch that states no version, by `npx` or by the command's own name, is not reported."""
    assert _pins(_mcp(tmp_path, command, *args), rule_id) == ([rule_id] if reported else [])


def test_a_lockfile_entry_is_read(tmp_path: Path) -> None:
    root = _write(tmp_path, "package-lock.json", json.dumps({
        "name": "app", "lockfileVersion": 3, "packages": {
            "": {"name": "app"}, "node_modules/kanban": {"version": "0.1.60"},
            "node_modules/chrome-devtools-axi": {"version": "0.1.10"}}}))
    assert _pins(root, KANBAN_RULE) == [KANBAN_RULE] and _pins(root, AXI_RULE) == [AXI_RULE]


def test_a_sub_directory_manifest_is_not_read(tmp_path: Path) -> None:
    root = _write(tmp_path, "packages/app/package.json", json.dumps({"dependencies": {"kanban": "0.1.60"}}))
    assert _pins(root, KANBAN_RULE) == []
    assert "sub-directory manifest" in RULES[KANBAN_RULE].limitations


@pytest.mark.parametrize(("folder", "rule_id"), [
    ("cve-2026-85735-mcp-shell-server", SHELL_RULE), ("cve-2026-102343-chrome-devtools-axi", AXI_RULE),
    ("cve-2026-62678-kanban", KANBAN_RULE)])
def test_cve_fixtures(folder: str, rule_id: str) -> None:
    assert rule_id in _ids(run_scan(CVES / folder / "vulnerable").findings)
    assert rule_id not in _ids(run_scan(CVES / folder / "negative").findings)


@pytest.mark.parametrize("rule_id", NEW_RULES)
def test_limitation_pairs(rule_id: str) -> None:
    def fires(case: str) -> bool:
        return any(f.rule_id == rule_id for f in run_scan(LIMITS / rule_id / case, rules=[rule_id]).findings)
    assert fires("positive") and not fires("blind_spot")


# ---- the advisory feed: bundled -------------------------------------------------------------


@pytest.mark.shipped_feeds
@pytest.mark.parametrize(("kind", "name", "version", "named"), [
    ("npm", "concord-mcp", "0.7.1", {CONCORD: Severity.MEDIUM}), ("npm", "concord-mcp", "0.2.0", {}),
    ("npm", "concord-mcp", "0.7.2", {}), ("npm", "@enclave-vm/core", "2.18.0", {ENCLAVE: Severity.MEDIUM}),
    ("npm", "enclave-vm", "2.18.0", {ENCLAVE: Severity.MEDIUM}), ("npm", "@enclave-vm/core", "2.19.0", {}),
    # The 0.7.6 refresh brought OSV's kanban advisory, which runs from 0 below 0.1.66.
    ("npm", "kanban", "0.1.4", {KANBAN: Severity.HIGH}), ("npm", "kanban", "0.1.66", {}),
    # openlore joined the lane (`AGENT_PACKAGES`) on 26 December.
    ("npm", "openlore", "2.1.7", {OPENLORE: Severity.MEDIUM}), ("npm", "openlore", "2.1.8", {}),
    ("npm", "convex", "1.40.0", {}),
    ("npm", "axios", "1.20.0", {}), ("npm", "chrome-devtools-axi", "0.1.26", {}),
])
def test_the_bundled_feed(tmp_path: Path, kind: str, name: str, version: str, named: dict[str, Severity]) -> None:
    """With no `aak update`: the feed 0.7.3 bundled held concord-mcp and Enclave alone; the one
    0.7.6 bundles adds OSV's kanban advisory, and the 26 December one openlore's."""
    assert _feed(run_scan(_package_json(tmp_path, name, version)).findings) == named


@pytest.mark.shipped_feeds
@pytest.mark.parametrize(("version", "named"), [
    ("0.19.0", {"CVE-2026-95857": Severity.HIGH, "CVE-2026-95858": Severity.CRITICAL}),
    ("0.19.1", {"CVE-2026-95858": Severity.CRITICAL}), ("0.19.2", {})])
def test_the_bundled_feed_holds_the_two_circleci_advisories_osv_published_late(
        tmp_path: Path, version: str, named: dict[str, Severity]) -> None:
    root = _package_json(tmp_path, "@circleci/mcp-server-circleci", version)
    found = {cve: level for f in run_scan(root, rules=[KNOWN]).findings for text, level in advisories(f)
             for cve in evidence_cves(text) if cve in ("CVE-2026-95857", "CVE-2026-95858")}
    assert found == named
    shipped = json.loads((PACKAGE_DIR / "data" / "advisories.json").read_text(encoding="utf-8"))
    assert {e["id"] for e in shipped["entries"]} >= {"GHSA-xv5j-cwgj-22r4", "GHSA-4pxc-9x5p-39fc"}


# ---- the advisory feed after `aak update` ---------------------------------------------------


@pytest.mark.parametrize(("make", "named"), [
    (lambda r: _go_mod(r, NEZHA_GO, "2.7.0"), {NEZHA_IDS: Severity.MEDIUM, NEZHA_EXEC: Severity.MEDIUM}),
    (lambda r: _go_mod(r, NEZHA_GO, "2.8.0"), {}),
    (lambda r: _go_mod(r, DEJAVU_GO, "0.12.0"), {DEJAVU: Severity.MEDIUM}),
    (lambda r: _go_mod(r, DEJAVU_GO, "0.13.0"), {}),
    (lambda r: _csproj(r, "ServiceStack.AI.Chat", "10.5.0"), {SERVICESTACK: Severity.MEDIUM}),
    (lambda r: _csproj(r, "ServiceStack.AI.Chat", "10.6.0"), {}),
    (lambda r: _package_json(r, "openlore", "2.1.7"), {OPENLORE: Severity.MEDIUM}),
    (lambda r: _package_json(r, "openlore", "2.1.8"), {}),
    (lambda r: _package_json(r, "axios", "1.20.0"), {AXIOS: Severity.MEDIUM}),
    (lambda r: _package_json(r, "axios", "0.34.0"), {AXIOS: Severity.MEDIUM}),
    (lambda r: _package_json(r, "axios", "1.21.0"), {}),
    (lambda r: _package_json(r, "convex", "1.40.0"), {CONVEX_CORS: Severity.HIGH}),
    (lambda r: _package_json(r, "convex", "1.47.0"), {CONVEX_REBIND: Severity.HIGH}),
    (lambda r: _package_json(r, "convex", "1.48.0"), {}),
    (lambda r: _package_json(r, "concord-mcp", "0.7.1"), {CONCORD: Severity.MEDIUM}),
    (lambda r: _package_json(r, "@enclave-vm/core", "2.18.0"), {ENCLAVE: Severity.MEDIUM}),
    (lambda r: _requirements(r, "uv==0.13.9"), {UV: Severity.HIGH}),
    (lambda r: _requirements(r, "uv==0.13.10"), {}),
])
def test_after_aak_update(tmp_path: Path, make: Any, named: dict[str, Severity]) -> None:
    _update()
    findings = run_scan(make(tmp_path)).findings
    assert _feed(findings) == named == _feed(run_scan(tmp_path, rules=[KNOWN]).findings)


@pytest.mark.parametrize(("name", "version", "rule_id", "feed_alone"), [
    ("kanban", "0.1.65", KANBAN_RULE, Severity.HIGH), ("kanban", "0.1.5", KANBAN_RULE, Severity.HIGH),
    ("chrome-devtools-axi", "0.1.26", AXI_RULE, Severity.HIGH)])
def test_after_aak_update_the_feed_stands_down_on_the_pins_lines(
        tmp_path: Path, name: str, version: str, rule_id: str, feed_alone: Severity) -> None:
    _update()
    root = _package_json(tmp_path, name, version)
    findings = run_scan(root).findings
    assert rule_id in _ids(findings) and _feed(findings) == {}
    assert set(_feed(run_scan(root, rules=[KNOWN]).findings).values()) == {feed_alone}


@pytest.mark.parametrize("version", ["0.0.3", "0.1.4"])
def test_after_aak_update_the_feed_reports_the_kanban_releases_the_pin_leaves_out(tmp_path: Path,
                                                                                    version: str) -> None:
    _update()
    findings = run_scan(_package_json(tmp_path, "kanban", version)).findings
    assert KANBAN_RULE not in _ids(findings) and _feed(findings) == {KANBAN: Severity.HIGH}


def test_after_aak_update_nothing_more_for_mcp_shell_server(tmp_path: Path) -> None:
    _update()
    findings = run_scan(_requirements(tmp_path, "mcp-shell-server==1.1.1")).findings
    assert SHELL_RULE in _ids(findings) and _feed(findings) == {}
    assert _feed(run_scan(tmp_path, rules=[KNOWN]).findings) == {}


def test_the_uv_runtime_row_reports_a_declared_uv(tmp_path: Path) -> None:
    (finding,) = [f for f in run_scan(_write(tmp_path, ".tool-versions", "uv 0.13.9\n")).findings
                  if f.rule_id == UV_RULE]
    assert finding.severity is Severity.HIGH and UV in finding.evidence


# ---- the records reported by nothing --------------------------------------------------------


def _naming(findings: list[Finding], cve: str) -> list[Finding]:
    return [f for f in findings if cve in f.evidence or (f.rule_id in RULES and cve in RULES[f.rule_id].cve_references)]


@pytest.mark.parametrize(("cve", "make"), [
    (HOMARR, lambda r: _compose(r, "ghcr.io/homarr-labs/homarr:v2.4.1")),
    (POSTIZ, lambda r: _compose(r, "ghcr.io/gitroomhq/postiz-app:v2.25.0")),
    (POSTIZ, lambda r: _compose(r, "ghcr.io/gitroomhq/postiz-app:v2.26.3")),
    (AGENTA, lambda r: _compose(r, "ghcr.io/agenta-ai/agenta-api:v0.133.2")),
    (AGENTA, lambda r: _requirements(r, "agenta==0.133.2")),
    (NEZHA_EXEC, lambda r: _compose(r, "ghcr.io/nezhahq/nezha:v2.7.0")),
    (NEZHA_IDS, lambda r: _compose(r, "ghcr.io/nezhahq/nezha:v2.7.0")),
])
def test_nothing_names_them_even_after_aak_update(tmp_path: Path, cve: str, make: Any) -> None:
    _update()
    assert _naming(run_scan(make(tmp_path)).findings, cve) == []


@pytest.mark.parametrize("cve", [*NOT_REPORTED, *OUT_OF_SCOPE])
def test_no_rule_names_them(cve: str) -> None:
    assert not [r for r, rule in RULES.items() if cve in rule.cve_references]


def test_the_postiz_image_rule_stops_at_v2_26_1() -> None:
    from agent_audit_kit.scanners import container_image_pins
    (row,) = [p for p in container_image_pins._PINS if p.rule_id == "AAK-MCP-POSTIZ-CVE-2026-141281-001"]
    assert (row.introduced, row.floor) == ((1, 65, 1), (2, 26, 1)) and POSTIZ not in row.cves


# ---- the malicious-release feed -------------------------------------------------------------


def test_the_bundled_malicious_feed_holds_the_hacktricks_package() -> None:
    data = json.loads((PACKAGE_DIR / "data" / "malicious_releases.json").read_text(encoding="utf-8"))
    (entry,) = [e for e in data["entries"] if e["name"] == "@zebbern/hacktricks-mcp"]
    assert (entry["id"], entry["aliases"], entry["ecosystem"], entry["versions"]) == (
        "MAL-2026-21794", ["GHSA-pwmf-wpm2-3jgm"], "npm", ["0.3.2"])
    assert entry["url"] == "https://osv.dev/vulnerability/MAL-2026-21794"
    # The refresh that added the entry ran at 12:24:35 UTC on 2026-12-12, and every later one keeps it;
    # a refresh that keeps nothing moves only checked_at.
    assert data["checked_at"] >= data["generated_at"] >= "2026-12-12T12:24:35Z"


@pytest.mark.parametrize(("version", "reported"), [("0.3.2", True), ("0.3.1", False)])
def test_the_hacktricks_release_is_reported_offline(tmp_path: Path, version: str, reported: bool) -> None:
    findings = run_scan(_package_json(tmp_path, "@zebbern/hacktricks-mcp", version)).findings
    hits = [f for f in findings if f.rule_id == MALICIOUS and "MAL-2026-21794" in f.evidence]
    assert bool(hits) is reported
    assert all(f.severity is Severity.CRITICAL for f in hits)


def test_the_lane_admits_the_hacktricks_package_by_its_mcp_token() -> None:
    spec = importlib.util.spec_from_file_location("refresh_bundled_malicious_1212b",
                                                  REPO / "scripts" / "refresh_bundled_malicious.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    match = module.agent_lane("npm", "@zebbern/hacktricks-mcp")
    assert match is not None and "mcp" in str(match)


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1212b", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # measures the dedup, not the cap
    return module


def _dry_run(w: Any, ledger: Path, state: Path) -> list[str]:
    """NVD's keyword feed and its package source serve the nineteen saved records. No issue is
    read (`owner_repo=None`): the ledger alone decides."""
    records = [_nvd(cve) for cve in CVE_RECORDS]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: records,
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": records}]),
    )
    return sorted(entry["id"] for entry in found)


_HEADING = re.compile(r"\n## 2026-12-12 \((?:unreleased|v\d+\.\d+\.\d+)\): 21 records")
_LABEL = re.compile(r"\((?:unreleased|v\d+\.\d+\.\d+)\)")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")
_DATED = re.compile(r"\n## (\d{4}-\d{2}-\d{2}) ")


def _cut(*headings: re.Pattern[str]) -> str:
    text = LEDGER.read_text(encoding="utf-8")
    for heading in headings:
        start = heading.search(text)
        assert start
        end = text.index("\n## ", start.start() + 1)
        text = text[:start.start()] + text[end:]
    return text


def test_the_watcher_files_none(tmp_path: Path) -> None:
    w = _watcher()
    w.CHANGELOG_PATH = LEDGER
    assert set(CVE_RECORDS) <= w._already_tracked()
    assert _dry_run(w, LEDGER, tmp_path / "state.json") == []


def test_without_this_section_the_watcher_files_the_fifteen_it_matches(tmp_path: Path) -> None:
    (tmp_path / "ledger.md").write_text(_cut(_HEADING), encoding="utf-8")
    assert _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json") == sorted(WATCHED)


def test_the_four_it_leaves_match_neither_its_keywords_nor_its_relevance_test() -> None:
    w = _watcher()
    for cve in sorted(set(CVE_RECORDS) - set(WATCHED)):
        assert not w.is_relevant(_text(cve)), cve
    assert sorted(set(CVE_RECORDS) - set(WATCHED)) == sorted([UV, NEZHA_IDS, KANBAN, AXIOS])


# ---- the ledger -----------------------------------------------------------------------------


def _section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    return text[match.start():text.index("\n## ", match.start() + 1)]


def _rows() -> list[str]:
    return [line for line in _section().splitlines() if line.startswith(("| CVE-", "| GHSA-"))]


def _row(record: str) -> str:
    (row,) = [line for line in _rows() if line.startswith(f"| {record} ")]
    return row


def _score(record: str) -> str:
    """NVD's first CVSS 3.1 score, or its CVSS 4.0 score where the record has no other; GitHub's
    CVSS 4.0 for the Convex advisories, which have no NVD record."""
    if record == CONVEX_CORS:
        return "8.7 (4.0)"
    if record == CONVEX_REBIND:
        return "7.7 (4.0)"
    metrics = _nvd(record)["cve"]["metrics"]
    if metrics.get("cvssMetricV31"):
        return str(metrics["cvssMetricV31"][0]["cvssData"]["baseScore"])
    return f"{metrics['cvssMetricV40'][0]['cvssData']['baseScore']} (4.0)"


def test_the_rows_are_the_records_and_no_others() -> None:
    assert sorted(line.split(" | ")[0][2:] for line in _rows()) == sorted(RECORDS)


@pytest.mark.parametrize("record", RECORDS)
def test_each_row(record: str) -> None:
    row = _row(record)
    assert row.startswith(f"| {record} | {_score(record)} | ") and row.rstrip().endswith("| not filed |")
    if record in RULE_OF:
        assert f"| **New pin** `{RULE_OF[record]}` (HIGH): " in row
    elif record == UV:
        assert f"| **Joins** `{UV_RULE}` (CRITICAL) through a new row of data/runtime_advisories.json" in row
    elif record in (*BUNDLED_FEED, *AFTER_UPDATE):
        assert f"| **Advisory feed**: `{KNOWN}` reports " in row and "No pin" in row
    elif record in NOT_REPORTED:
        assert "| **Not reported**: " in row and "out of scope" not in row.lower()
    else:
        assert "| **Out of scope**, non-pinnable" in row


def test_the_rows_run_by_score() -> None:
    scores = [float(line.split(" | ")[1].split()[0]) for line in _rows()]
    assert scores == sorted(scores, reverse=True)


def test_the_bundled_rows_say_so() -> None:
    for record in BUNDLED_FEED:
        assert "in the bundled feed and after `aak update`" in _row(record)
    for record in AFTER_UPDATE:
        assert "after `aak update`" in _row(record) and "bundled" not in _row(record)


def test_the_headings() -> None:
    headings = [line for line in _section().splitlines() if line.startswith("### ")]
    assert headings == [
        f"### {SHELL} (not filed): new pin", f"### {AXI} (not filed): new pin", f"### {KANBAN} (not filed): new pin",
        f"### {UV} (not filed): joins the uv and pnpm rule",
        f"### {CONCORD} (not filed): left to the advisory feed", f"### {ENCLAVE} (not filed): left to the advisory feed",
        f"### {NEZHA_IDS} and {NEZHA_EXEC} (not filed): left to the advisory feed",
        f"### {DEJAVU} (not filed): left to the advisory feed",
        f"### {SERVICESTACK} (not filed): left to the advisory feed",
        f"### {OPENLORE} (not filed): left to the advisory feed", f"### {AXIOS} (not filed): left to the advisory feed",
        f"### {CONVEX_CORS} and {CONVEX_REBIND} (no CVE): left to the advisory feed",
        f"### {HOMARR} (not filed): not reported", f"### {LIGHTSPEED} (not filed): not reported",
        f"### {NEXTCRM} (not filed): not reported", f"### {POSTIZ} (not filed): not reported",
        f"### {FASTCRW} (not filed): not reported", f"### {AGENTA} (not filed): not reported",
        f"### {OPENGENAI} (not filed): out of scope",
    ]


def test_the_title_counts_the_outcomes() -> None:
    assert _LABEL.sub("(LABEL)", _section().splitlines()[1], count=1) == (
        "## 2026-12-12 (LABEL): 21 records the watcher has not filed, 3 pinned by new rules, uv's joined to its "
        "runtime rule, 10 left to the advisory feed, 6 not reported, 1 out of scope, 3 new rules")
    assert (len(RULE_OF), len(BUNDLED_FEED) + len(AFTER_UPDATE), len(NOT_REPORTED), len(OUT_OF_SCOPE)) == (3, 10, 6, 1)
    named = {rule_id for line in _rows() for rule_id in RULES if f"`{rule_id}`" in line}
    assert named == {*NEW_RULES, UV_RULE, KNOWN}


# The records' own advisories the section names besides the twenty-one.
_GHSAS = {"GHSA-56qh-7rgp-wfgr", "GHSA-x439-jhfh-v9x2", "GHSA-33x2-jv8j-4cxv", "GHSA-vjvj-3m3f-fgmm",
          "GHSA-5hp9-7522-fv96", "GHSA-59m8-2mwm-q7wr", "GHSA-8wph-pwrm-7r32", "GHSA-x885-hr98-9crg",
          "GHSA-m228-3j37-cgf5", "GHSA-5j8x-q7q6-58j5", "GHSA-wwgw-vggh-5g74", "GHSA-vq6p-3qj5-p666",
          "GHSA-qq8c-fch4-cxq7"}


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    """Any id the ledger names is never filed, so the section names its records, their own
    advisories, and nothing an earlier section disposed (whose dry-run tests would then miss it)."""
    assert set(_IDS.findall(_section())) == {*RECORDS, *_GHSAS}


def test_the_section_states_what_was_read() -> None:
    section = " ".join(_section().split())
    for text in ("1.1.1 (2026-07-02) rejects only `alias.*=!`, `core.pager` and `core.sshCommand`",
                 "npm's `mcp-shell-server` (1.0.0 and 1.0.1, naming no repository) is another project",
                 "0.1.0, the first (2026-03-27), and 0.1.26 serve `/call` with no check",
                 "found that `chrome-devtools-axi` names the repository's root, and mapped the record",
                 "cline's 0.1.0 and 0.1.4 have no `runCommand`, 0.1.5 (2026-03-10) adds it",
                 "npm's 0.0.1 to 0.0.3 (2013) are mcollina's earlier `kanban`",
                 "uv 0.13.10's release notes list the fix (PR 23332)",
                 "`aak update --ecosystems npm,PyPI,Go,NuGet --nvd-days 3` wrote from an empty home at 12:22 UTC",
                 "with this section it files none, and without it the fifteen whose text or package it matches",
                 "`aak update` prints it for review and maps nothing",
                 "v2.1.0 (2026-12-01) is the newest release and the fix, commit 33a4c53, is in none"):
        assert text in section, text


def test_the_section_sits_at_the_top_of_the_ledger() -> None:
    """Above the v0.7.3 2026-12-12 section; any section above it is dated 2026-12-12 or later."""
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    assert all(m.group(1) >= "2026-12-12" for m in _DATED.finditer(text) if m.start() < match.start())
    older = re.compile(r"\n## 2026-12-12 \((?:unreleased|v\d+\.\d+\.\d+)\): 9 records").search(text)
    assert older and match.start() < older.start()


# ---- the CircleCI correction ----------------------------------------------------------------


_BATCH_1211 = re.compile(r"\n## 2026-12-11 \((?:unreleased|v\d+\.\d+\.\d+)\): 3 records filed as #1404 to #1406")


def test_the_circleci_rows_are_corrected() -> None:
    text = LEDGER.read_text(encoding="utf-8")
    start = _BATCH_1211.search(text)
    assert start
    section = text[start.start():text.index("\n## ", start.start() + 1)]
    for cve, ghsa, at in (("CVE-2026-95858", "GHSA-xv5j-cwgj-22r4", "22:26"), ("CVE-2026-95857", "GHSA-4pxc-9x5p-39fc",
                                                                                "22:23")):
        (row,) = [line for line in section.splitlines() if line.startswith(f"| {cve} ")]
        assert "OSV holds no npm record" not in row
        assert f"Corrected 2026-12-12: OSV published {ghsa} for the package at {at} UTC on 2026-12-11" in row
        assert "the feed 0.7.3 bundles holds it, so it is reported without `aak update` too, measured" in row
    prose = " ".join(section.split())
    assert "OSV holds only CVE records" not in prose and "The bundled feed holds none of the five" not in prose
    assert "Corrected on 2026-12-12: OSV published npm records of GHSA-4pxc-9x5p-39fc and GHSA-xv5j-cwgj-22r4" in prose
    assert "(`api.osv.dev` answered 404 for both)" in prose   # the dated measurement stays


def test_no_ledger_line_says_osv_holds_no_npm_record_of_the_two() -> None:
    for line in LEDGER.read_text(encoding="utf-8").splitlines():
        if "GHSA-xv5j-cwgj-22r4" in line or "GHSA-4pxc-9x5p-39fc" in line or "CVE-2026-95857 |" in line \
                or "CVE-2026-95858 |" in line:
            assert "OSV holds no npm record" not in line, line


# ---- the latency page and CHANGELOG.md --------------------------------------------------------


def _latency() -> Any:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1212b", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_latency_page_reads_the_section() -> None:
    shipped, out_of_scope = _latency().parse_ledger(LEDGER.read_text(encoding="utf-8"))
    page = (REPO / "docs" / "cve-latency.md").read_text(encoding="utf-8")
    for cve in CVE_RECORDS:
        if cve in OUT_OF_SCOPE:
            assert cve in out_of_scope and cve not in shipped
            continue
        assert shipped[cve][0] == date(2026, 12, 12) and cve not in out_of_scope, cve
        assert len([line for line in page.splitlines() if line.startswith(f"| {cve} |")]) == 1, cve


def test_the_published_dates_come_from_the_saved_records() -> None:
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    for cve in CVE_RECORDS:
        assert published[cve] == _nvd(cve)["cve"]["published"], cve


def _unreleased() -> list[str]:
    # Up to 0.7.3's heading, as the earlier batch tests read up to 0.7.2's: the release that
    # ships these lines moves them under its own heading, and they must still be found there.
    text = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    return text[text.index("## [Unreleased]"):text.index("## [0.7.3]")].splitlines()


def test_the_changelog_names_the_new_rules_and_the_rest() -> None:
    lines = _unreleased()
    (pins,) = [line for line in lines if SHELL_RULE in line]
    assert AXI_RULE in pins and KANBAN_RULE in pins
    (rest,) = [line for line in lines if line.startswith("- 17 more records need no new rule")]
    for record in (*BUNDLED_FEED, *AFTER_UPDATE, *NOT_REPORTED, *OUT_OF_SCOPE):
        assert record in rest, record
    (uv,) = [line for line in lines if UV in line]
    assert uv.startswith("- AAK-RUNTIME-ADV-004 reports uv from 0.1.29 below 0.13.10 for CVE-2026-149508")
