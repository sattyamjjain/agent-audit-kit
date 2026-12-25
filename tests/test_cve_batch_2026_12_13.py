"""2026-12-13: the five records the watcher filed as #1432 to #1436.

The section of CHANGELOG.cves.md rules on each:

* the Quarkus MCP server's resource-template backtracking (CVE-2026-149279, #1432) gets a new
  pin in the JVM table, `AAK-MCP-QUARKUSMCP-CVE-2026-149279-001` (MEDIUM): Maven
  `io.quarkiverse.mcp` from 1.0.0.Alpha3 below 1.10.9, from 1.11.0 below 2.0.5, and at 2.1.0,
  read in the `quarkus-mcp-server-core` sources jars;
* Letta's legacy `compose.yaml` (CVE-2026-150649, #1433) is reported by the new compose rule
  `AAK-DB-DEFAULT-CRED-001` (CRITICAL; tests/test_database_default_creds.py measures it) and
  by the advisory feed after `aak update`;
* Better Auth's email OTP and passkey records (CVE-2026-150673, CVE-2026-150674 and
  CVE-2026-150676, #1434 to #1436) are left to the advisory feed, and the floors these records
  were titled against stay.

NVD's API records are saved unedited under tests/fixtures/nvd_cna and OSV's records of the four
feed CVEs under tests/fixtures/osv, as the APIs returned them on 2026-12-13. The Quarkus fixtures
under tests/fixtures/cves/cve-2026-149279-quarkus-mcp are the declarations the project's HTTP
quickstart and BOM guide give at the 2.1.0 and 2.1.1 tags. Nothing here touches the network.
"""

from __future__ import annotations

import importlib.util
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit import advisory_feed, nvd_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import jvm_mcp_sdk_pins as jvm
from agent_audit_kit.scanners import mcp_cve_pins_2026_07
from agent_audit_kit.scanners.known_vulns import evidence_cves
from _feed_parts import advisories

HERE = Path(__file__).parent
REPO = HERE.parent
NVD_CNA = HERE / "fixtures" / "nvd_cna"
OSV = HERE / "fixtures" / "osv"
QUARKUS_FIXTURES = HERE / "fixtures" / "cves" / "cve-2026-149279-quarkus-mcp"
LEDGER = REPO / "CHANGELOG.cves.md"
NOW = datetime(2026, 12, 13, 5, 0, tzinfo=timezone.utc)

QUARKUS, LETTA = "CVE-2026-149279", "CVE-2026-150649"
EMAIL_CHANGE, EMAIL_RESET, PASSKEY = "CVE-2026-150673", "CVE-2026-150674", "CVE-2026-150676"
FEED_RECORDS = (LETTA, EMAIL_CHANGE, EMAIL_RESET, PASSKEY)
RECORDS = (QUARKUS, *FEED_RECORDS)
ISSUE = {QUARKUS: 1432, LETTA: 1433, EMAIL_CHANGE: 1434, EMAIL_RESET: 1435, PASSKEY: 1436}

QUARKUS_RULE = "AAK-MCP-QUARKUSMCP-CVE-2026-149279-001"
LETTA_RULE = "AAK-MCP-LETTA-CVE-2025-51482-001"
COMPOSE_RULE = "AAK-DB-DEFAULT-CRED-001"
LETTA_COMPOSE = HERE / "fixtures" / "cves" / "cve-2026-150649-letta-compose"
BETTERAUTH_RULE = "AAK-MCP-BETTERAUTH-CVE-2026-53512-001"
KNOWN = "AAK-KNOWN-VULN-001"
GROUP = "io.quarkiverse.mcp"


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _osv(cve: str) -> dict[str, Any]:
    return json.loads((OSV / f"{cve}.json").read_text(encoding="utf-8"))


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


def _gradle(root: Path, artifact: str, version: str) -> Path:
    return _write(root, "build.gradle", f'dependencies {{\n    implementation "{GROUP}:{artifact}:{version}"\n}}\n')


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def _update() -> None:
    """The feed `aak update` writes (HOME is per test) from these NVD records: OSV holds the four
    with git ranges alone, so NVD's entries are the ones it keeps."""
    collector = advisory_feed.Collector()
    collector.add_nvd([e for cve in FEED_RECORDS for e in _entries(cve)], None)
    collector.write(now=NOW)


def _feed(findings: list[Finding]) -> dict[str, Severity]:
    """The batch's records the feed rule names, at the severity it reports them."""
    named: dict[str, Severity] = {}
    for f in findings:
        if f.rule_id == KNOWN:
            for text, level in advisories(f):
                for cve in evidence_cves(text):
                    if cve in RECORDS:
                        named[cve] = level
    return named


def _ids(findings: list[Finding]) -> set[str]:
    return {f.rule_id for f in findings}


# ---- the saved records ----------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "source", "published"), [
    (QUARKUS, "secalert@redhat.com", "2026-12-10T10:17:32.490"),
    (LETTA, "disclosure@vulncheck.com", "2026-12-12T17:19:23.550"),
    (EMAIL_CHANGE, "disclosure@vulncheck.com", "2026-12-12T17:19:28.217"),
    (EMAIL_RESET, "disclosure@vulncheck.com", "2026-12-12T17:19:28.417"),
    (PASSKEY, "disclosure@vulncheck.com", "2026-12-12T17:19:28.790"),
])
def test_the_saved_records(cve: str, source: str, published: str) -> None:
    record = _nvd(cve)["cve"]
    assert (record["id"], record["sourceIdentifier"], record["published"]) == (cve, source, published)


@pytest.mark.parametrize(("cve", "opening"), [
    (QUARKUS, "The URI of every registered resource template in the Quarkus MCP server "
              "(io.quarkiverse.mcp:quarkus-mcp-server-core) is compiled into a regular expression"),
    (LETTA, "Letta through 0.16.8 contains an insecure default configuration in compose.yaml"),
    (EMAIL_CHANGE, "better-auth 1.5.0 before 1.7.16 and 1.8.0-beta.0 before 1.8.0-beta.5 contains a "
                   "verification bypass in the emailOTP plugin's change-email flow"),
    (EMAIL_RESET, "better-auth 1.3.7 before 1.7.16 and 1.8.0-beta.0 before 1.8.0-beta.5 contains an "
                  "authentication bypass vulnerability in the emailOTP plugin"),
    (PASSKEY, "Better Auth passkey plugin 1.4.0-beta.16 before 1.7.16, 1.8.0-beta.0 before 1.8.0-beta.5, "
              "and 1.2.0-beta.18 before 1.4.0 fails to enforce user verification"),
])
def test_what_the_records_say(cve: str, opening: str) -> None:
    assert _text(cve).startswith(opening)


def test_the_quarkus_record_names_its_exposure_and_no_version() -> None:
    text = _text(QUARKUS)
    for part in ("ships in every release from 1.0.0.Alpha3 onwards",
                 "Applications exposing the server only over stdio, or behind authentication, are not directly exposed"):
        assert part in text, part
    (affected,) = _nvd(QUARKUS)["cve"]["affected"]
    (data,) = affected["affectedData"]
    assert data["packageName"] == "quarkus-mcp-server-core" and "versions" not in data


@pytest.mark.parametrize(("cve", "score", "version"), [
    (QUARKUS, 5.3, "3.1"), (LETTA, 9.8, "3.1"), (EMAIL_CHANGE, 3.1, "3.1"), (EMAIL_RESET, 7.4, "3.1"),
    (PASSKEY, 4.8, "3.1"),
])
def test_the_scores(cve: str, score: float, version: str) -> None:
    (metric,) = _nvd(cve)["cve"]["metrics"]["cvssMetricV31"]
    assert (metric["cvssData"]["baseScore"], metric["cvssData"]["version"]) == (score, version)


def test_red_hat_s_score_is_the_quarkus_record_s_only_one() -> None:
    metrics = _nvd(QUARKUS)["cve"]["metrics"]
    assert [m["type"] for m in metrics["cvssMetricV31"]] == ["Secondary"] and "cvssMetricV40" not in metrics


@pytest.mark.parametrize("cve", FEED_RECORDS)
def test_osv_holds_the_feed_records_with_git_ranges_alone(cve: str) -> None:
    record = _osv(cve)
    assert record["id"] == cve and record["modified"].startswith("2026-12-12")
    for affected in record["affected"]:
        assert "package" not in affected and {r["type"] for r in affected["ranges"]} == {"GIT"}


def test_osv_names_the_earlier_better_auth_records_as_aliases() -> None:
    """VulnCheck split each advisory into several CVEs; the 2026-11-26 section disposed the
    earlier ones, so this section names none of them."""
    assert set(_osv(EMAIL_CHANGE)["aliases"]) == {"CVE-2026-134314", EMAIL_RESET, "GHSA-2f9c-7xj7-gh55"}
    assert set(_osv(PASSKEY)["aliases"]) == {"CVE-2026-134320", "GHSA-gv75-j3v8-3crm"}


# ---- what NVD names -------------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "packages"), [
    (LETTA, [("PyPI", "letta", "packageURL")]),
    (EMAIL_CHANGE, [("npm", "better-auth", "packageURL")]),
    (EMAIL_RESET, [("npm", "better-auth", "packageURL")]),
    (PASSKEY, [("npm", "@better-auth/passkey", "packageURL"), ("npm", "better-auth", "packageURL")]),
])
def test_the_records_nvd_maps_to_a_package(cve: str, packages: list[tuple[str, str, str]]) -> None:
    assert nvd_feed.record_packages(_nvd(cve), nvd_feed.load_package_map()) == packages


def test_the_quarkus_record_maps_to_nothing() -> None:
    assert nvd_feed.record_packages(_nvd(QUARKUS), nvd_feed.load_package_map()) == []
    assert _entries(QUARKUS) == []


@pytest.mark.parametrize(("cve", "rows"), [
    (LETTA, [("PyPI", "letta", [{"introduced": "0", "last_affected": "0.16.8"}], "CRITICAL")]),
    (EMAIL_CHANGE, [("npm", "better-auth", [{"introduced": "1.5.0", "fixed": "1.7.16"},
                                            {"introduced": "1.8.0-beta.0", "fixed": "1.8.0-beta.5"}], "MEDIUM")]),
    (EMAIL_RESET, [("npm", "better-auth", [{"introduced": "1.3.7", "fixed": "1.7.16"},
                                           {"introduced": "1.8.0-beta.0", "fixed": "1.8.0-beta.5"}], "HIGH")]),
    (PASSKEY, [("npm", "@better-auth/passkey", [{"introduced": "1.4.0-beta.16", "fixed": "1.7.16"},
                                                {"introduced": "1.8.0-beta.0", "fixed": "1.8.0-beta.5"}], "MEDIUM"),
               ("npm", "better-auth", [{"introduced": "1.2.0-beta.18", "fixed": "1.4.0"}], "MEDIUM")]),
])
def test_the_entries_aak_update_writes(cve: str, rows: list[tuple[str, str, list[dict[str, str]], str]]) -> None:
    assert [(e["ecosystem"], e["name"], e["ranges"], e["severity"]) for e in _entries(cve)] == rows


# ---- the new rule ---------------------------------------------------------------------------


def test_the_rule() -> None:
    rule = RULES[QUARKUS_RULE]
    assert rule.cve_references == [QUARKUS] and rule.severity is Severity.MEDIUM
    assert rule.category.value == "supply-chain" and rule.aicm_references
    assert rule.limitations.endswith("or a `version.ref` to a catalog outside the scanned tree is not read.")


def test_the_pin_row() -> None:
    (pin,) = [p for p in jvm._PINS if p.rule_id == QUARKUS_RULE]
    assert pin.group == GROUP and pin.bom == "quarkus-mcp-server-bom"
    assert set(pin.artifacts) == {"quarkus-mcp-server-core", "quarkus-mcp-server-http", "quarkus-mcp-server-sse",
                                  "quarkus-mcp-server-websocket"}
    assert pin.ranges == (((1, 0, 0), (1, 10, 9)), ((1, 11, 0), (2, 0, 5)), ((2, 1, 0), (2, 1, 1)))


def test_the_quickstart_and_the_bom_guide_fire_at_2_1_0() -> None:
    findings = [f for f in jvm.scan(QUARKUS_FIXTURES / "vulnerable")[0] if f.rule_id == QUARKUS_RULE]
    assert {(f.file_path, f.line_number) for f in findings} == {("pom.xml", 23), ("quickstart/pom.xml", 12)}
    bom, quickstart = sorted(findings, key=lambda f: f.file_path)
    assert "`io.quarkiverse.mcp:quarkus-mcp-server-http` resolves to 2.1.0 through `quarkus-mcp-server-bom`" in bom.evidence
    assert "`io.quarkiverse.mcp:quarkus-mcp-server-http` resolves to 2.1.0 in pom.xml" in quickstart.evidence


def test_the_same_declarations_at_2_1_1_are_silent() -> None:
    assert jvm.scan(QUARKUS_FIXTURES / "negative")[0] == []


@pytest.mark.parametrize(("version", "fires"), [
    ("1.0.0.Alpha2", True),     # no resource templates, but reads as 1.0.0 (a stated limitation)
    ("1.0.0.Alpha3", True),     # templates arrive, with the pattern
    ("1.0.0", True),
    ("1.10.8", True),
    ("1.10.9", False),          # the 1.10.x fix
    ("1.11.0", True),           # 1.11 to 1.13 have no fixed release
    ("1.13.2", True),
    ("2.0.0.Beta1", True),
    ("2.0.4", True),
    ("2.0.5", False),           # the 2.0.x fix
    ("2.1.0.CR1", True),        # reads as 2.1.0
    ("2.1.0", True),
    ("2.1.1", False),           # the 2.1.x fix
    ("2.1.2", False),
    ("3.0.0.Alpha1", False),    # affected, but reads as 3.0.0 (a stated limitation)
])
def test_version_boundaries(tmp_path: Path, version: str, fires: bool) -> None:
    findings = jvm.scan(_gradle(tmp_path, "quarkus-mcp-server-http", version))[0]
    assert (QUARKUS_RULE in _ids(findings)) is fires


@pytest.mark.parametrize(("artifact", "fires"), [
    ("quarkus-mcp-server-core", True), ("quarkus-mcp-server-http", True), ("quarkus-mcp-server-websocket", True),
    ("quarkus-mcp-server-sse", True),        # relocates to -http
    ("quarkus-mcp-server-stdio", False),     # the record: a stdio-only server is not exposed
    ("quarkus-mcp-server-sse-client", False), ("quarkus-mcp-server-hibernate-validator", False),
])
def test_artifacts(tmp_path: Path, artifact: str, fires: bool) -> None:
    findings = jvm.scan(_gradle(tmp_path, artifact, "2.1.0"))[0]
    assert (QUARKUS_RULE in _ids(findings)) is fires


def test_another_group_is_not_read(tmp_path: Path) -> None:
    root = _write(tmp_path, "build.gradle",
                  'dependencies {\n    implementation "io.quarkus:quarkus-mcp-server-http:2.1.0"\n}\n')
    assert jvm.scan(root)[0] == []


def test_a_maven_property_resolves(tmp_path: Path) -> None:
    root = _write(tmp_path, "pom.xml", (
        "<project>\n  <properties>\n    <mcp.version>2.0.4</mcp.version>\n  </properties>\n"
        "  <dependencies>\n    <dependency>\n      <groupId>io.quarkiverse.mcp</groupId>\n"
        "      <artifactId>quarkus-mcp-server-websocket</artifactId>\n      <version>${mcp.version}</version>\n"
        "    </dependency>\n  </dependencies>\n</project>\n"))
    (finding,) = jvm.scan(root)[0]
    assert finding.rule_id == QUARKUS_RULE and finding.line_number == 8 and "resolves to 2.0.4" in finding.evidence


def test_the_rule_fires_through_run_scan() -> None:
    findings = run_scan(QUARKUS_FIXTURES / "vulnerable").findings
    assert [f.severity for f in findings if f.rule_id == QUARKUS_RULE] == [Severity.MEDIUM, Severity.MEDIUM]


# ---- the advisory feed after `aak update` ---------------------------------------------------


@pytest.mark.parametrize(("make", "named"), [
    (lambda r: _requirements(r, "letta==0.16.5"), {LETTA: Severity.CRITICAL}),
    (lambda r: _requirements(r, "letta==0.16.8"), {LETTA: Severity.CRITICAL}),
    (lambda r: _requirements(r, "letta==0.32.13"), {}),
    (lambda r: _requirements(r, "letta==0.34.12"), {}),
    (lambda r: _package_json(r, "better-auth", "1.2.0-beta.17"), {}),
    (lambda r: _package_json(r, "better-auth", "1.2.0-beta.18"), {PASSKEY: Severity.MEDIUM}),
    (lambda r: _package_json(r, "better-auth", "1.3.6"), {PASSKEY: Severity.MEDIUM}),
    (lambda r: _package_json(r, "better-auth", "1.3.7"), {EMAIL_RESET: Severity.HIGH, PASSKEY: Severity.MEDIUM}),
    (lambda r: _package_json(r, "better-auth", "1.3.34"), {EMAIL_RESET: Severity.HIGH, PASSKEY: Severity.MEDIUM}),
    (lambda r: _package_json(r, "better-auth", "1.4.0"), {EMAIL_RESET: Severity.HIGH}),
    (lambda r: _package_json(r, "better-auth", "1.4.99"), {EMAIL_RESET: Severity.HIGH}),
    (lambda r: _package_json(r, "better-auth", "1.5.0"), {EMAIL_RESET: Severity.HIGH, EMAIL_CHANGE: Severity.LOW}),
    (lambda r: _package_json(r, "better-auth", "1.7.15"), {EMAIL_RESET: Severity.HIGH, EMAIL_CHANGE: Severity.LOW}),
    (lambda r: _package_json(r, "better-auth", "1.7.16"), {}),
    (lambda r: _package_json(r, "better-auth", "1.8.0-beta.0"),
     {EMAIL_RESET: Severity.HIGH, EMAIL_CHANGE: Severity.LOW}),
    (lambda r: _package_json(r, "better-auth", "1.8.0-beta.4"),
     {EMAIL_RESET: Severity.HIGH, EMAIL_CHANGE: Severity.LOW}),
    (lambda r: _package_json(r, "better-auth", "1.8.0-beta.5"), {}),
    (lambda r: _package_json(r, "@better-auth/passkey", "1.4.0-beta.15"), {}),
    (lambda r: _package_json(r, "@better-auth/passkey", "1.4.0-beta.16"), {PASSKEY: Severity.MEDIUM}),
    (lambda r: _package_json(r, "@better-auth/passkey", "1.7.15"), {PASSKEY: Severity.MEDIUM}),
    (lambda r: _package_json(r, "@better-auth/passkey", "1.7.16"), {}),
    (lambda r: _package_json(r, "@better-auth/passkey", "1.8.0-beta.4"), {PASSKEY: Severity.MEDIUM}),
    (lambda r: _package_json(r, "@better-auth/passkey", "1.8.0-beta.5"), {}),
])
def test_after_aak_update(tmp_path: Path, make: Any, named: dict[str, Severity]) -> None:
    """The email-change record scores 3.1, so it reports at LOW."""
    _update()
    findings = run_scan(make(tmp_path)).findings
    assert _feed(findings) == named == _feed(run_scan(tmp_path, rules=[KNOWN]).findings)


@pytest.mark.parametrize(("make", "rule_id", "named"), [
    (lambda r: _requirements(r, "letta==0.16.4"), LETTA_RULE, {LETTA: Severity.CRITICAL}),
    (lambda r: _package_json(r, "better-auth", "1.6.12"), BETTERAUTH_RULE,
     {EMAIL_RESET: Severity.HIGH, EMAIL_CHANGE: Severity.LOW}),
])
def test_below_the_floors_the_pin_reports_beside_the_feed(tmp_path: Path, make: Any, rule_id: str,
                                                          named: dict[str, Severity]) -> None:
    """A feed finding stands down only for a finding that names its CVE, and the pins name
    their own records."""
    _update()
    findings = run_scan(make(tmp_path)).findings
    assert rule_id in _ids(findings) and _feed(findings) == named


@pytest.mark.parametrize(("make"), [
    lambda r: _requirements(r, "letta==0.16.8"),
    lambda r: _package_json(r, "better-auth", "1.7.15"),
    lambda r: _package_json(r, "@better-auth/passkey", "1.7.15"),
])
def test_the_bundled_feed_holds_none_of_them(tmp_path: Path, make: Any) -> None:
    assert _feed(run_scan(make(tmp_path)).findings) == {}


@pytest.mark.parametrize(("pin_rule", "floor"), [(LETTA_RULE, (0, 16, 5)), (BETTERAUTH_RULE, (1, 6, 13))])
def test_the_floors_stay(pin_rule: str, floor: tuple[int, int, int]) -> None:
    rows = [p for p in mcp_cve_pins_2026_07._PINS if p.rule_id == pin_rule]
    assert [p.floor for p in rows] == [floor]
    assert not set(FEED_RECORDS) & set(RULES[pin_rule].cve_references)


@pytest.mark.parametrize("cve", FEED_RECORDS)
def test_only_the_compose_rule_names_a_feed_record(cve: str) -> None:
    named = [r for r, rule in RULES.items() if cve in rule.cve_references]
    assert named == ([COMPOSE_RULE] if cve == LETTA else [])


def test_only_the_new_compose_rule_reports_letta_s_compose_file(tmp_path: Path) -> None:
    """The 0.16.8 tag's compose.yaml, cut to the database service the record names: 0.7.4
    reported nothing on it."""
    root = _write(tmp_path, "compose.yaml", (
        "services:\n  letta_db:\n    image: ankane/pgvector:v0.5.1\n    environment:\n"
        "      - POSTGRES_USER=${LETTA_PG_USER:-letta}\n      - POSTGRES_PASSWORD=${LETTA_PG_PASSWORD:-letta}\n"
        "      - POSTGRES_DB=${LETTA_PG_DB:-letta}\n    ports:\n      - \"${LETTA_PG_PORT:-5432}:5432\"\n"
        "  letta_server:\n    image: letta/letta:latest\n"))
    assert [(f.rule_id, f.severity, f.line_number) for f in run_scan(root).findings] == [
        (COMPOSE_RULE, Severity.CRITICAL, 9)]


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1213", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # measures the dedup, not the cap
    return module


def _dry_run(w: Any, ledger: Path, state: Path) -> list[str]:
    """NVD's keyword feed and its package source serve the five saved records. No issue is read
    (`owner_repo=None`): the ledger alone decides."""
    records = [_nvd(cve) for cve in RECORDS]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: records,
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": records}]),
    )
    return sorted(entry["id"] for entry in found)


_HEADING = re.compile(r"\n## 2026-12-13 \((?:unreleased|v\d+\.\d+\.\d+)\): 5 records")
_LABEL = re.compile(r"\((?:unreleased|v\d+\.\d+\.\d+)\)")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")


def _section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    return text[match.start():text.index("\n## ", match.start() + 1)]


def _without_section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    return text[:match.start()] + text[text.index("\n## ", match.start() + 1):]


def test_the_watcher_files_none(tmp_path: Path) -> None:
    w = _watcher()
    w.CHANGELOG_PATH = LEDGER
    assert set(RECORDS) <= w._already_tracked()
    assert _dry_run(w, LEDGER, tmp_path / "state.json") == []


def test_without_this_section_the_watcher_files_all_five(tmp_path: Path) -> None:
    (tmp_path / "ledger.md").write_text(_without_section(), encoding="utf-8")
    assert _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json") == sorted(RECORDS)


# ---- the ledger -----------------------------------------------------------------------------


def _rows() -> list[str]:
    return [line for line in _section().splitlines() if line.startswith("| CVE-")]


def _row(record: str) -> str:
    (row,) = [line for line in _rows() if line.startswith(f"| {record} ")]
    return row


def test_the_rows_are_the_records_and_no_others() -> None:
    assert sorted(line.split(" | ")[0][2:] for line in _rows()) == sorted(RECORDS)


@pytest.mark.parametrize("record", RECORDS)
def test_each_row_names_its_issue_and_score(record: str) -> None:
    cells = _row(record).split(" | ")
    (metric,) = _nvd(record)["cve"]["metrics"]["cvssMetricV31"]
    assert cells[1] == str(metric["cvssData"]["baseScore"])
    assert cells[-1].rstrip(" |") == f"#{ISSUE[record]}"


def test_the_rows_run_from_the_highest_score() -> None:
    scores = [float(line.split(" | ")[1]) for line in _rows()]
    assert scores == sorted(scores, reverse=True)


@pytest.mark.parametrize("record", FEED_RECORDS)
def test_the_feed_rows_say_after_aak_update_and_no_pin(record: str) -> None:
    row = _row(record)
    assert "**Advisory feed, after `aak update`**" in row and f"`{KNOWN}`" in row and "measured" in row
    assert "out of scope" not in row


def test_the_new_pin_row() -> None:
    row = _row(QUARKUS)
    assert f"**New pin** `{QUARKUS_RULE}` (MEDIUM)" in row and "read in the sources jars" in row


def test_the_letta_row_names_the_new_compose_rule_first() -> None:
    row = _row(LETTA)
    assert row.index(f"**New rule** `{COMPOSE_RULE}` (CRITICAL)") < row.index("**Advisory feed")


def test_the_new_compose_rule_reports_letta_s_file_and_not_the_one_before_the_fallbacks() -> None:
    (finding,) = run_scan(project_root=LETTA_COMPOSE / "vulnerable", rules=[COMPOSE_RULE]).findings
    assert (finding.severity, finding.file_path, finding.line_number) == (Severity.CRITICAL, "compose.yaml", 17)
    assert run_scan(project_root=LETTA_COMPOSE / "negative", rules=[COMPOSE_RULE]).findings == []
    assert RULES[COMPOSE_RULE].cve_references == [LETTA]


def test_the_headings() -> None:
    headings = [line for line in _section().splitlines() if line.startswith("### ")]
    assert headings == [
        f"### {QUARKUS} (#1432): new pin",
        f"### {LETTA} (#1433, `pin floor stale`): new rule",
        f"### {EMAIL_CHANGE} (#1434), {EMAIL_RESET} (#1435) and {PASSKEY} (#1436): left to the advisory feed",
    ]


def test_the_title_counts_the_outcomes() -> None:
    assert _LABEL.sub("(LABEL)", _section().splitlines()[1], count=1) == (
        "## 2026-12-13 (LABEL): 5 records, filed as #1432 to #1436, 1 pinned by a new rule, 1 reported by a new "
        "compose rule, 3 left to the advisory feed, 2 new rules")
    named = {rule_id for line in _rows() for rule_id in RULES if f"`{rule_id}`" in line}
    assert named == {QUARKUS_RULE, COMPOSE_RULE, KNOWN}


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    """Any id the ledger names is never filed, so the section names its records and their own
    advisories, and not the earlier Better Auth records OSV gives as aliases. The two floors it
    keeps are named too, inside their rule ids: earlier sections disposed those records."""
    assert set(_IDS.findall(_section())) == {*RECORDS, "GHSA-2f9c-7xj7-gh55", "GHSA-gv75-j3v8-3crm",
                                             "CVE-2025-51482", "CVE-2026-53512"}


def test_the_section_states_what_was_read() -> None:
    section = " ".join(_section().split())
    for text in ("1.0.0.Alpha2 has no resource templates, 1.0.0.Alpha3 builds the pattern",
                 "The 1.11 to 1.13 lines have no fixed release",
                 "3.0.0.Alpha1 reads as 3.0.0 and is not reported, and 1.0.0.Alpha2 reads as 1.0.0 and is",
                 "0.16.8, the repository's last, sets `POSTGRES_PASSWORD=${LETTA_PG_PASSWORD:-letta}`",
                 "the commit that archived the repository on 2026-08-16 removed the file",
                 "PyPI's `letta` from 0.32.13 is Letta Code",
                 "0.7.4 reported nothing on the 0.16.8 `compose.yaml`, measured",
                 "It reports the 0.16.8 file on its ports line at CRITICAL, and stays quiet on the file at "
                 "416ed3fad9 (2024-04-22)",
                 "CVSS 4.0 9.3, CWE-1392",
                 "a feed finding stands down only for a finding that names its CVE",
                 "with this section it files none, and without it all five"):
        assert text in section, text
