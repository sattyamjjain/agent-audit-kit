"""2026-12-08 batch, group c: four records the CVE watcher had not filed.

* CVE-2026-140424 and CVE-2026-137308 (markdownify-mcp, npm `mcp-markdownify-server`): a
  prefix test let a path in a sibling of an allowed directory through, and the URL checks let
  host names through. Both say below 1.2.0, a GitHub release npm never had; npm's first fixed
  release is 2.0.0. AAK-MCP-MARKDOWNIFY-CVE-2026-140424-001, HIGH, below 2.0.0.
* CVE-2026-67534 (`frontmcp install` wrote outside ~/.frontmcp/apps/, fixed in 1.5.7) and
  CVE-2026-67533 (`@frontmcp/adapters`' spec poller fetched with no SSRF guard, fixed in
  1.5.6) join AAK-MCP-FRONTMCP-CVE-2026-67531-001 (HIGH, below 1.5.7).

NVD's API records are saved unedited under tests/fixtures/nvd_cna, and OSV's record of
GHSA-8q49-2h5h-434x under tests/fixtures/osv, as the APIs returned them on 2026-12-08 (IST).
`CHANGELOG.cves.md` holds the reasoning. Nothing here touches the network.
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
from agent_audit_kit.autofix.dependency_pins import TABLE_RULES
from agent_audit_kit.engine import run_scan
from agent_audit_kit.fix import _apply_fix
from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.rules.fixable import PIN_TABLE_FIXABLE
from agent_audit_kit.scanners import container_image_pins, mcp_cve_pins_2026_07
from agent_audit_kit.scanners.known_vulns import evidence_cves

HERE = Path(__file__).parent
REPO = HERE.parent
CVES = HERE / "fixtures" / "cves"
NVD_CNA = HERE / "fixtures" / "nvd_cna"
OSV = HERE / "fixtures" / "osv"
LEDGER = REPO / "CHANGELOG.cves.md"
KNOWN = "AAK-KNOWN-VULN-001"
CAP_ENDING = "a lockfile entry keeps its line at any depth."
NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)

ALLOWLIST, SSRF = "CVE-2026-140424", "CVE-2026-137308"
MARKDOWNIFY = (ALLOWLIST, SSRF)
INSTALL, POLLER = "CVE-2026-67534", "CVE-2026-67533"
FRONTMCP = (INSTALL, POLLER)
POLLER_GHSA = "GHSA-8q49-2h5h-434x"

PIN = "AAK-MCP-MARKDOWNIFY-CVE-2026-140424-001"
MARKDOWNIFY_MEDIUM = "AAK-MCP-MARKDOWNIFY-CVE-2026-145358-001"
FRONTMCP_PIN = "AAK-MCP-FRONTMCP-CVE-2026-67531-001"
PACKAGE = "mcp-markdownify-server"
ADAPTERS = "@frontmcp/adapters"

# record -> the issue the watcher filed it under; every record here was disposed before filing.
ISSUES: dict[str, str] = {cve: "not filed" for cve in (*MARKDOWNIFY, *FRONTMCP)}


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _text(cve: str) -> str:
    (text,) = [d["value"] for d in _nvd(cve)["cve"]["descriptions"] if d["lang"] == "en"]
    return text


def _osv(ident: str) -> dict[str, Any]:
    return json.loads((OSV / f"{ident}.json").read_text(encoding="utf-8"))


def _write(root: Path, name: str, text: str) -> Path:
    (root / name).parent.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return root


def _pin_ids(root: Path) -> list[str]:
    return [f.rule_id for f in mcp_cve_pins_2026_07.scan(root)[0]]


def _package_json(root: Path, name: str, version: str) -> Path:
    return _write(root, "package.json", json.dumps({"dependencies": {name: version}}, indent=2))


def _mcp(root: Path, command: str, *args: str) -> Path:
    return _write(root, ".mcp.json", json.dumps({"mcpServers": {"s": {"command": command, "args": list(args)}}}, indent=2))


def _npm_lock(root: Path, name: str, version: str) -> Path:
    return _write(root, "package-lock.json", json.dumps({
        "name": "x", "lockfileVersion": 3,
        "packages": {"": {"dependencies": {name: version}}, f"node_modules/{name}": {"version": version}}}, indent=2))


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def _update() -> advisory_feed.Written:
    """The feed `aak update` writes (HOME is per test): OSV's npm export, here holding its
    record of GHSA-8q49-2h5h-434x, and NVD's records of the four. Only the markdownify
    records name a registry package; OSV holds no record of CVE-2026-67534, and its records
    of the markdownify pair carry git ranges alone."""
    collector = advisory_feed.Collector()
    collector.add("npm", _osv(POLLER_GHSA))
    collector.add_nvd([e for cve in ISSUES for e in _entries(cve)], None)
    return collector.write(now=NOW)


def _known(findings: list[Finding]) -> list[Finding]:
    return [f for f in findings if f.rule_id == KNOWN]


def _feed(findings: list[Finding]) -> dict[str, Severity]:
    return {cve: f.severity for f in _known(findings) for cve in evidence_cves(f.evidence)}


def _rule_ids(root: Path) -> set[str]:
    return {f.rule_id for f in run_scan(root).findings}


def _names_cve(cve: str) -> list[str]:
    return [rule_id for rule_id, rule in RULES.items() if cve in rule.cve_references]


# ---- the saved records ----------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "source", "opening"), [
    (ALLOWLIST, "disclosure@vulncheck.com",
     "markdownify-mcp before 1.2.0 contains a path traversal vulnerability in isWithinDirectory()"),
    (SSRF, "disclosure@vulncheck.com",
     "markdownify-mcp before 1.2.0 contains a server-side request forgery vulnerability"),
    (INSTALL, "security-advisories@github.com", "FrontMCP is a TypeScript-first framework for the Model "
     "Context Protocol (MCP). Prior to 1.5.7, frontmcp install <source> reads a fetched package's"),
    (POLLER, "security-advisories@github.com", "FrontMCP is a TypeScript-first framework for the Model "
     "Context Protocol (MCP). Prior to 1.5.6, the OpenAPI adapter's OpenApiSpecPoller.doFetch()"),
])
def test_saved_records(cve: str, source: str, opening: str) -> None:
    record = _nvd(cve)["cve"]
    assert record["id"] == cve and record["sourceIdentifier"] == source
    assert _text(cve).startswith(opening)


@pytest.mark.parametrize(("cve", "metric", "score", "band"), [
    (ALLOWLIST, "cvssMetricV31", 7.5, "HIGH"), (SSRF, "cvssMetricV31", 7.4, "HIGH"),
    (INSTALL, "cvssMetricV40", 8.4, "HIGH"), (POLLER, "cvssMetricV31", 5.9, "MEDIUM"),
])
def test_scores_decide_each_band(cve: str, metric: str, score: float, band: str) -> None:
    (data,) = [m["cvssData"] for m in _nvd(cve)["cve"]["metrics"][metric]]
    assert (data["baseScore"], data["baseSeverity"]) == (score, band)


def test_the_install_record_has_only_a_cvss_4_score() -> None:
    assert [k for k in _nvd(INSTALL)["cve"]["metrics"] if k.startswith("cvssMetric")] == ["cvssMetricV40"]


@pytest.mark.parametrize(("cve", "reference"), [
    (ALLOWLIST, "https://github.com/zcaceres/markdownify-mcp/security/advisories/GHSA-wp59-q6fv-34rx"),
    (ALLOWLIST, "https://github.com/zcaceres/markdownify-mcp/releases/tag/v1.2.0"),
    (SSRF, "https://github.com/zcaceres/markdownify-mcp/security/advisories/GHSA-pxwh-pcrm-vrm3"),
    (SSRF, "https://github.com/zcaceres/markdownify-mcp/releases/tag/v1.2.0"),
    (INSTALL, "https://github.com/agentfront/frontmcp/security/advisories/GHSA-h8wf-g76c-wjwg"),
    (INSTALL, "https://github.com/agentfront/frontmcp/releases/tag/v1.5.7"),
    (POLLER, "https://github.com/agentfront/frontmcp/security/advisories/GHSA-8q49-2h5h-434x"),
    (POLLER, "https://github.com/agentfront/frontmcp/releases/tag/v1.5.6"),
])
def test_records_cite_the_vendor_source(cve: str, reference: str) -> None:
    assert reference in [r["url"] for r in _nvd(cve)["cve"]["references"]]


@pytest.mark.parametrize(("cve", "packages"), [
    (ALLOWLIST, [("npm", PACKAGE, "packageURL")]),
    (SSRF, [("npm", PACKAGE, "packageURL")]),
    (INSTALL, []),   # vendor and product only
    (POLLER, []),
])
def test_which_registry_package_each_record_names(cve: str, packages: list[tuple[str, str, str]]) -> None:
    assert nvd_feed.record_packages(_nvd(cve), nvd_feed.load_package_map()) == packages


def test_the_record_ranges() -> None:
    for cve in MARKDOWNIFY:
        assert [(e["name"], e["ranges"], e["severity"]) for e in _entries(cve)] == [
            (PACKAGE, [{"introduced": "0", "fixed": "1.2.0"}], "HIGH")]
    for cve in FRONTMCP:
        assert _entries(cve) == []


def test_osv_s_record_of_the_poller_advisory_now_names_its_cve() -> None:
    record = _osv(POLLER_GHSA)
    assert record["id"] == POLLER_GHSA and record["aliases"] == [POLLER]
    (affected,) = record["affected"]
    assert affected["package"] == {"name": ADAPTERS, "ecosystem": "npm", "purl": "pkg:npm/%40frontmcp/adapters"}
    assert affected["ranges"][0]["events"] == [{"introduced": "0"}, {"fixed": "1.5.6"}]


# ---- the new rule, its row and fixtures -----------------------------------------------------


def test_rule_metadata() -> None:
    rule = RULES[PIN]
    assert rule.cve_references == [ALLOWLIST, SSRF]
    assert rule.severity is Severity.HIGH
    assert rule.owasp_mcp_references == ["MCP05:2025", "MCP04:2025"]
    assert rule.owasp_agentic_references == ["ASI02", "ASI04"]
    assert rule.adversa_references == ["ADV-PATH-01", "ADV-SSRF-02"]
    assert "STA-08" in rule.aicm_references
    assert "2026-12-08" in rule.limitations
    assert "<" not in rule.title and ">" not in rule.title
    assert "GHSA-wp59-q6fv-34rx" in rule.description and "GHSA-pxwh-pcrm-vrm3" in rule.description
    assert PIN in PIN_TABLE_FIXABLE


def test_the_limitation_states_the_floor_and_the_neighbour() -> None:
    limitations = RULES[PIN].limitations
    assert limitations.endswith(CAP_ENDING)
    assert "the MCP configs AAK-SUPPLY-001 reads" in limitations
    assert "since npm has no 1.2.0; the floor is 2.0.0 so that `aak fix` pins a release npm serves" in limitations
    assert "an install of the GitHub v1.2.0 tag, which carries the fixes and states 1.2.0, is reported" in limitations
    assert "`mcp/markdownify` image, whose only tag was `latest` on 2026-12-08, is not read" in limitations
    assert f"Every release it reports also fires {MARKDOWNIFY_MEDIUM}" in limitations


def test_fixture_pair() -> None:
    vulnerable = [f for f in run_scan(CVES / "cve-2026-140424-markdownify-mcp" / "vulnerable").findings
                  if f.rule_id == PIN]
    assert len(vulnerable) == 1 and vulnerable[0].line_number is not None
    assert vulnerable[0].severity is Severity.HIGH
    assert PIN not in _rule_ids(CVES / "cve-2026-140424-markdownify-mcp" / "negative")


def test_pin_row() -> None:
    rows = [(p.names, p.floor, p.introduced, p.also, p.requires_version, p.ecosystem, p.requires_arg, p.fix_label)
            for p in mcp_cve_pins_2026_07._PINS if p.rule_id == PIN]
    assert rows == [((PACKAGE,), (2, 0, 0), None, (), True, "js", None,
                     "2.0.0 (the records' 1.2.0 was never published to npm)")]
    assert not [p for p in container_image_pins._PINS if p.rule_id == PIN]


@pytest.mark.parametrize("cve", sorted(ISSUES))
def test_each_record_is_named_by_one_rule(cve: str) -> None:
    assert _names_cve(cve) == [PIN if cve in MARKDOWNIFY else FRONTMCP_PIN]


# ---- markdownify-mcp, CVE-2026-140424 and CVE-2026-137308 -----------------------------------


@pytest.mark.parametrize(("version", "fires"), [
    ("0.0.1", True),     # no path or URL check at all
    ("1.0.0", True),     # prefix test on get-markdown-file, `private-ip` on the host name
    ("1.0.4", True),
    ("1.1.0", True),     # the prefix test on every local tool; the last npm release before the fix
    ("1.2.0", True),     # the GitHub tag npm never had: reported, a stated limitation
    ("2.0.0", False),    # `path.relative`, `realpathOrAncestor`, a `BlockList`; `latest` on 2026-12-08
    ("^1.0.0", True),
    ("~1.1.0", True),
    (">=2.0.0", False),
    ("*", False),        # a stated version required
])
def test_package_json(tmp_path: Path, version: str, fires: bool) -> None:
    assert (PIN in _pin_ids(_package_json(tmp_path, PACKAGE, version))) is fires


def test_launches_lockfile_and_other_registries(tmp_path: Path) -> None:
    assert PIN in _pin_ids(_mcp(tmp_path / "a", "npx", "-y", f"{PACKAGE}@1.1.0"))
    assert PIN not in _pin_ids(_mcp(tmp_path / "b", "npx", "-y", PACKAGE))
    assert PIN not in _pin_ids(_mcp(tmp_path / "c", "node", "/opt/markdownify-mcp/dist/index.js"))
    assert PIN in _pin_ids(_npm_lock(tmp_path / "d", PACKAGE, "1.0.4"))
    assert PIN not in _pin_ids(_npm_lock(tmp_path / "e", PACKAGE, "2.0.0"))
    assert PIN not in _pin_ids(_write(tmp_path / "f", "requirements.txt", f"{PACKAGE}==1.1.0\n"))


def test_the_catalog_image_is_not_read(tmp_path: Path) -> None:
    compose = _write(tmp_path, "docker-compose.yml", "services:\n  md:\n    image: mcp/markdownify:latest\n")
    assert not [f for f in run_scan(compose).findings if "MARKDOWNIFY" in f.rule_id]


@pytest.mark.parametrize("version", ["0.0.1", "1.0.0", "1.0.4", "1.1.0"])
def test_every_release_it_reports_fires_the_medium_rule_too(tmp_path: Path, version: str) -> None:
    found = _pin_ids(_package_json(tmp_path, PACKAGE, version))
    assert found.count(PIN) == 1 and found.count(MARKDOWNIFY_MEDIUM) == 1


def test_aak_fix_pins_a_release_npm_serves(tmp_path: Path) -> None:
    assert PIN in TABLE_RULES
    root = _package_json(tmp_path, PACKAGE, "1.1.0")
    (found,) = [f for f in mcp_cve_pins_2026_07.scan(root)[0] if f.rule_id == PIN]
    action = _apply_fix(root, PIN, found.file_path, False, finding=found)
    assert action is not None and action.writes
    assert json.loads((root / "package.json").read_text(encoding="utf-8"))["dependencies"] == {PACKAGE: "2.0.0"}
    assert PIN not in _pin_ids(root)


# ---- FrontMCP: two records join the CVE-2026-67531 rule -------------------------------------


def test_the_two_records_join_the_frontmcp_rule() -> None:
    rule = RULES[FRONTMCP_PIN]
    assert rule.cve_references == ["CVE-2026-67531", "CVE-2026-59973", INSTALL, POLLER]
    assert rule.severity is Severity.HIGH
    for text in (INSTALL, POLLER, "GHSA-h8wf-g76c-wjwg", POLLER_GHSA, "`assertValidPluginName`",
                 "`isPluginContainedPath`", "1.0.0-beta.1", "`safeFetch`"):
        assert text in rule.description
    limitations = rule.limitations
    assert "`@frontmcp/adapters` 1.5.6, which carries the poller fix, is still reported" in limitations
    assert f"{POLLER} is MEDIUM and is reported at this rule's HIGH" in limitations
    assert "AAK-KNOWN-VULN-001 reports the advisory at MEDIUM beside this rule" in limitations
    assert "a feed that `aak update` writes from that record names the CVE and stands down" in limitations
    assert f"{INSTALL} names a product alone and OSV holds no record of it" in limitations
    assert limitations.endswith(CAP_ENDING)


def test_the_frontmcp_row_does_not_move() -> None:
    # The rule also has a row for `@frontmcp/plugin-codecall` since the 2026-12-08 follow-ups
    # (group d); this is the row the two joined records ride.
    (row,) = [p for p in mcp_cve_pins_2026_07._PINS if p.rule_id == FRONTMCP_PIN and "frontmcp" in p.names]
    assert (row.names, row.floor, row.introduced, row.requires_version) == (
        ("frontmcp", ADAPTERS), (1, 5, 7), None, False)


@pytest.mark.parametrize(("name", "version", "fires"), [
    ("frontmcp", "0.10.0", True),     # `install` arrives
    ("frontmcp", "1.5.6", True),      # the manifest's name joined unchecked
    ("frontmcp", "1.5.7", False),     # `assertValidPluginName`, `isPluginContainedPath`
    ("frontmcp", "1.15.2", False),    # `latest` on 2026-12-08
    (ADAPTERS, "1.0.0", True),        # the poller arrives (1.0.0-beta.1)
    (ADAPTERS, "1.5.5", True),        # polls with fetch()
    (ADAPTERS, "1.5.6", True),        # polls with safeFetch; one floor for both names, stated
    (ADAPTERS, "1.5.7", False),
])
def test_frontmcp_pin_measures_the_joined_records(tmp_path: Path, name: str, version: str, fires: bool) -> None:
    assert (FRONTMCP_PIN in _pin_ids(_package_json(tmp_path, name, version))) is fires


@pytest.mark.parametrize(("fixture", "cve"), [
    ("cve-2026-67534-frontmcp", INSTALL), ("cve-2026-67533-frontmcp-adapters", POLLER)])
def test_frontmcp_fixture_pairs(fixture: str, cve: str) -> None:
    (finding,) = [f for f in run_scan(CVES / fixture / "vulnerable").findings if f.rule_id == FRONTMCP_PIN]
    assert cve in finding.cve_references and finding.severity is Severity.HIGH
    assert finding.line_number is not None
    assert FRONTMCP_PIN not in _rule_ids(CVES / fixture / "negative")


# ---- the advisory feed ----------------------------------------------------------------------


# The feed bundled with 0.7.0 was built at 06:43Z on 7 Dec; OSV's record of the poller advisory
# was modified to name CVE-2026-67533 at 19:45Z, so that feed lists the advisory with no CVE id.
# The tests read a frozen bundled feed, not the shipped one (conftest.py), so the entry as 0.7.0
# carries it is modelled here: OSV's saved record with its alias taken off.
FEED_0_7_0_BUILT = "2026-12-07T06:43:26Z"


def _update_with_the_record_as_0_7_0_saw_it() -> None:
    record = dict(_osv(POLLER_GHSA), aliases=[])
    collector = advisory_feed.Collector()
    collector.add("npm", record)
    collector.write(now=NOW)


def test_osv_named_the_cve_after_0_7_0_s_feed_was_built() -> None:
    assert _osv(POLLER_GHSA)["modified"] > FEED_0_7_0_BUILT > _osv(POLLER_GHSA)["published"]


def test_an_entry_with_no_cve_id_reports_beside_the_rule(tmp_path: Path) -> None:
    """What the limitation states for the feed 0.7.0 bundles: the stand-down reads CVE ids,
    so an advisory listed by its GHSA id alone is reported on the rule's own line."""
    _update_with_the_record_as_0_7_0_saw_it()
    findings = run_scan(_npm_lock(tmp_path, ADAPTERS, "1.5.5")).findings
    (pin,) = [f for f in findings if f.rule_id == FRONTMCP_PIN]
    (known,) = [f for f in _known(findings) if POLLER_GHSA in f.evidence]
    assert known.severity is Severity.MEDIUM and evidence_cves(known.evidence) == frozenset()
    assert known.line_number == pin.line_number


def test_aak_update_writes_the_osv_and_nvd_entries() -> None:
    written = _update()
    assert written.nvd == 2 and written.nvd_twins == 0
    cached = json.loads(advisory_feed.cache_path().read_text(encoding="utf-8"))
    assert sorted({e["id"] for e in cached["nvd"]}) == sorted(MARKDOWNIFY)
    (poller,) = [e for e in cached["entries"] if e["id"] == POLLER_GHSA]
    assert poller["aliases"] == [POLLER]


@pytest.mark.parametrize(("make", "cve", "pin"), [
    (lambda root: _npm_lock(root, PACKAGE, "1.1.0"), ALLOWLIST, PIN),
    (lambda root: _npm_lock(root, PACKAGE, "0.0.1"), SSRF, PIN),
    (lambda root: _npm_lock(root, ADAPTERS, "1.5.5"), POLLER, FRONTMCP_PIN),
])
def test_after_aak_update_the_feed_stands_down_where_the_pin_reports(
        tmp_path: Path, make: Any, cve: str, pin: str) -> None:
    _update()
    findings = run_scan(make(tmp_path)).findings
    assert pin in {f.rule_id for f in findings}
    assert cve not in _feed(findings)


@pytest.mark.parametrize(("make", "cve", "pin", "band"), [
    (lambda root: _npm_lock(root, PACKAGE, "1.0.0"), ALLOWLIST, PIN, Severity.HIGH),
    (lambda root: _npm_lock(root, PACKAGE, "1.0.4"), SSRF, PIN, Severity.HIGH),
    (lambda root: _npm_lock(root, ADAPTERS, "1.2.0"), POLLER, FRONTMCP_PIN, Severity.MEDIUM),
])
def test_after_aak_update_the_feed_reports_a_record_when_its_pin_is_left_out(
        tmp_path: Path, make: Any, cve: str, pin: str, band: Severity) -> None:
    """Not vacuous: with the pin excluded, the feed reports the record on the same line."""
    _update()
    assert _feed(run_scan(make(tmp_path), exclude_rules=[pin]).findings).get(cve) is band


@pytest.mark.parametrize(("make", "cve"), [
    (lambda root: _npm_lock(root, PACKAGE, "2.0.0"), ALLOWLIST),
    (lambda root: _npm_lock(root, PACKAGE, "2.0.0"), SSRF),
    (lambda root: _npm_lock(root, PACKAGE, "1.2.0"), SSRF),   # the feed takes the record's 1.2.0 as fixed
    (lambda root: _npm_lock(root, ADAPTERS, "1.5.6"), POLLER),
    (lambda root: _npm_lock(root, "frontmcp", "1.5.6"), INSTALL),   # nothing adds it
])
def test_after_aak_update_the_feed_is_silent_outside_the_record(tmp_path: Path, make: Any, cve: str) -> None:
    _update()
    assert cve not in _feed(run_scan(make(tmp_path)).findings)


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1208_c", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # the cap would hold back all but five; this measures the dedup
    return module


def _dry_run(w: Any, ledger: Path, state: Path) -> list[str]:
    records = [_nvd(cve) for cve in sorted(ISSUES)]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: records,
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": records}]),
    )
    return sorted(entry["id"] for entry in found)


def test_the_watcher_files_none_of_the_four(tmp_path: Path) -> None:
    w = _watcher()
    w.CHANGELOG_PATH = LEDGER
    assert set(ISSUES) <= w._already_tracked()
    assert _dry_run(w, LEDGER, tmp_path / "state.json") == []


def test_without_this_section_the_watcher_would_file_all_four(tmp_path: Path) -> None:
    """Not vacuous: the dry run, on the ledger with this section cut out, files each record."""
    text = LEDGER.read_text(encoding="utf-8")
    start = _HEADING.search(text)
    assert start
    end = text.index("\n## ", start.start() + 1)
    (tmp_path / "ledger.md").write_text(text[:start.start()] + text[end:], encoding="utf-8")
    assert _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json") == sorted(ISSUES)


# ---- the ledger -----------------------------------------------------------------------------

# The section's heading, under whatever label it carries: `(unreleased)` until a release
# relabels it `(vX.Y.Z)`, so a release cut does not break the batch's own tests.
_LABEL = re.compile(r"\((?:unreleased|v\d+\.\d+\.\d+)\)")
_HEADING = re.compile(r"\n## 2026-12-08 \((?:unreleased|v\d+\.\d+\.\d+)\): 4 records the watcher has not filed, "
                      r"two FrontMCP records joined")
_GROUP_A = re.compile(r"\n## 2026-12-08 \((?:unreleased|v\d+\.\d+\.\d+)\): 8 records the watcher has not filed")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")


def _ledger_section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match, "the 2026-12-08 group c section is missing"
    start = match.start()
    end = text.index("\n## ", start + 1)
    return text[start:end]


def _ledger_section_rows() -> list[str]:
    return [line for line in _ledger_section().splitlines() if line.startswith("| CVE-")]


@pytest.mark.parametrize(("cve", "issue"), sorted(ISSUES.items()))
def test_every_record_has_one_ledger_row(cve: str, issue: str) -> None:
    rows = [line for line in _ledger_section_rows() if line.startswith(f"| {cve} ")]
    assert len(rows) == 1 and rows[0].rstrip().endswith(f"| {issue} |")
    assert "out of scope" not in rows[0].lower()
    if cve == ALLOWLIST:
        assert f"**New pin** `{PIN}` (HIGH): below 2.0.0" in rows[0]
    elif cve == SSRF:
        assert f"The same pin, `{PIN}` (HIGH): below 2.0.0" in rows[0]
    else:
        assert f"Joins `{FRONTMCP_PIN}` (HIGH)" in rows[0]


def test_the_section_rows_are_these_records_and_no_others() -> None:
    assert sorted(line.split(" | ")[0][2:] for line in _ledger_section_rows()) == sorted(ISSUES)


@pytest.mark.parametrize("cve", sorted(ISSUES))
def test_every_record_is_saved_and_has_its_heading(cve: str) -> None:
    assert _nvd(cve)["cve"]["id"] == cve
    headings = [line for line in _ledger_section().splitlines() if line.startswith("### ")]
    shown = f"{cve} ({ISSUES[cve]})" if ISSUES[cve] != "not filed" else "(not filed)"
    assert [h for h in headings if cve in h and shown in h]


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    """Any id the ledger names is never filed, so a sibling mentioned here would lose its
    issue, and another section's own record would stop proving that section's dry run (the
    group a section cuts itself out and expects its markdownify record filed). The v1.2.0
    release notes name two more advisories whose CVEs were still requested; they stay out.
    The precedents are named by section, and the one other id is inside the FrontMCP rule's
    id, ledgered since 2026-08-06."""
    named = set(_IDS.findall(_ledger_section()))
    assert named == {
        *ISSUES, "CVE-2026-67531",
        "GHSA-wp59-q6fv-34rx", "GHSA-pxwh-pcrm-vrm3", "GHSA-h8wf-g76c-wjwg", POLLER_GHSA,
    }
    rest = LEDGER.read_text(encoding="utf-8").replace(_ledger_section(), "")
    assert "CVE-2026-67531" in rest


def test_the_title_counts_the_outcomes() -> None:
    assert _LABEL.sub("(LABEL)", _ledger_section().splitlines()[1]) == (
        "## 2026-12-08 (LABEL): 4 records the watcher has not filed, two FrontMCP records joined to one rule, "
        "two markdownify-mcp records pinned together, 1 new rule")
    named = {rule_id for line in _ledger_section_rows() for rule_id in RULES if f"`{rule_id}`" in line}
    assert named == {PIN, FRONTMCP_PIN}


def test_the_latency_page_reads_four_shipped() -> None:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1208_c", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    shipped, out_of_scope = module.parse_ledger(LEDGER.read_text(encoding="utf-8"))
    for cve in ISSUES:
        assert shipped[cve][0].isoformat() == "2026-12-08"
        assert cve not in out_of_scope
    assert shipped["CVE-2026-67531"][0].isoformat() < "2026-12-08"   # the join re-dates nothing


def test_the_section_sits_above_group_a_s() -> None:
    text = LEDGER.read_text(encoding="utf-8")
    match, group_a = _HEADING.search(text), _GROUP_A.search(text)
    assert match and group_a and match.start() < group_a.start()


def test_the_changelog_line_sits_under_unreleased() -> None:
    text = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    unreleased, released = text.index("## [Unreleased]"), text.index("## [0.7.0]")
    for name in (PIN, *ISSUES):
        assert unreleased < text.index(name) < released
