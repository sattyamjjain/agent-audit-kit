"""2026-12-16: the 44 records a dry run of the watcher with its caps lifted found, all published on
15 December; it had filed five as #1462 to #1466.

* mcp-atlassian (PyPI, and its GHCR image), 36 records with fixes in eight releases from 0.23.1 to
  0.24.9: eight new rules, one per fix release; the records fixed in 0.24.1 join the
  CVE-2026-124503 rule and those fixed in 0.24.9 the CVE-2026-149066 rule, each named from the
  first release whose sdist ships its code; three off the MCP path are left to the advisory feed.
* ORBIT (Docker Hub `schmitech/orbit-*`): one new image rule for both records, over two tag spans,
  since the fixed 2.3.1 sorts below the affected 2.19.1.
* context-mode: two records join its rule from 0.9.18.
* Okta's MCP server (PyPI `okta-mcp-server`): a new pin below 1.1.9.
* Network-AI: two records off its MCP path, already in the bundled advisory feed.
* Eclipse Theia: out of scope, a whole-app flaw MCP shares.

NVD's API records are saved unedited under tests/fixtures/nvd_cna, as the API returned them on
2026-12-16. Nothing here touches the network.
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
from agent_audit_kit.models import Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import container_image_pins, known_vulns, mcp_cve_pins_2026_07
from agent_audit_kit.scanners.known_vulns import evidence_cves
from _feed_parts import advisories

HERE = Path(__file__).parent
REPO = HERE.parent
NVD_CNA = HERE / "fixtures" / "nvd_cna"
CVES = HERE / "fixtures" / "cves"
LEDGER = REPO / "CHANGELOG.cves.md"
NOW = datetime(2026, 12, 16, 6, 0, tzinfo=timezone.utc)
CAP_ENDING = "a lockfile entry keeps its line at any depth."
KNOWN = "AAK-KNOWN-VULN-001"
IMAGE = "ghcr.io/sooperset/mcp-atlassian"


def _r(n: str) -> str:
    return f"AAK-MCP-ATLASSIAN-CVE-2026-{n}-001"


def _c(*numbers: int) -> tuple[str, ...]:
    return tuple(f"CVE-2026-{n}" for n in numbers)


# The new mcp-atlassian rules: rule -> (severity, introduced, floor, the records with their starts).
ATL_RULES: dict[str, tuple[Severity, tuple[int, int, int], tuple[int, int, int], tuple[tuple[str, str], ...]]] = {
    _r("152979"): (Severity.CRITICAL, (0, 22, 0), (0, 23, 1), (("CVE-2026-152979", "0.22.0"),)),
    _r("152952"): (Severity.CRITICAL, (0, 13, 1), (0, 24, 1), (("CVE-2026-152952", "0.13.1"),)),
    _r("152967"): (Severity.HIGH, (0, 22, 0), (0, 24, 0), (("CVE-2026-152967", "0.22.0"),)),
    _r("152950"): (Severity.LOW, (0, 3, 1), (0, 24, 2), (("CVE-2026-152950", "0.3.1"),)),
    _r("152944"): (Severity.HIGH, (0, 1, 2), (0, 24, 5), (
        ("CVE-2026-152944", "0.1.2"), ("CVE-2026-152945", "0.2.3"), ("CVE-2026-152948", "0.3.1"),
        ("CVE-2026-152947", "0.13.1"), ("CVE-2026-152949", "0.15.0"), ("CVE-2026-152946", "0.21.0"))),
    _r("152943"): (Severity.MEDIUM, (0, 24, 5), (0, 24, 6), (("CVE-2026-152943", "0.24.5"),)),
    _r("152937"): (Severity.MEDIUM, (0, 1, 12), (0, 24, 7), (("CVE-2026-152937", "0.1.12"),)),
    _r("152936"): (Severity.MEDIUM, (0, 1, 12), (0, 24, 8), (
        ("CVE-2026-152935", "0.1.12"), ("CVE-2026-152933", "0.3.1"), ("CVE-2026-152932", "0.11.0"),
        ("CVE-2026-152669", "0.11.0"), ("CVE-2026-152931", "0.23.0"), ("CVE-2026-152936", "0.23.0"),
        ("CVE-2026-152938", "0.24.5"), ("CVE-2026-152934", "0.24.7"))),
}
UPLOAD_RULE, IDS_RULE = _r("124503"), _r("149066")
UPLOAD_JOINED = (("CVE-2026-152975", "0.3.1"), ("CVE-2026-152962", "0.4.0"), ("CVE-2026-152977", "0.7.0"),
                 ("CVE-2026-152961", "0.11.3"), ("CVE-2026-152964", "0.13.1"), ("CVE-2026-152978", "0.17.0"),
                 ("CVE-2026-152966", "0.22.0"), ("CVE-2026-152976", "0.22.0"), ("CVE-2026-152963", "0.22.1"),
                 ("CVE-2026-152965", "0.23.0"), ("CVE-2026-152951", "0.23.1"))
IDS_JOINED = (("CVE-2026-152929", "0.24.1"), ("CVE-2026-152930", "0.24.8"))
ATL_FEED = _c(152960, 152968, 152969)
ATL_PINNED = tuple(cve for _s, _i, _f, records in ATL_RULES.values() for cve, _ in records)
ATLASSIAN = (*ATL_PINNED, *(c for c, _ in UPLOAD_JOINED), *(c for c, _ in IDS_JOINED), *ATL_FEED)

ORBIT, ORBIT_OPERATOR = "CVE-2026-152634", "CVE-2026-152636"
ORBIT_RULE = "AAK-MCP-ORBIT-CVE-2026-152634-001"
ORBIT_IMAGES = tuple(f"schmitech/orbit-{name}" for name in ("openai", "gemini", "openrouter", "cohere", "ollama"))
CTX = _c(150231, 150232)
CTX_RULE = "AAK-MCP-CONTEXTMODE-CVE-2026-147799-001"
OKTA, OKTA_RULE = "CVE-2026-135413", "AAK-MCP-OKTA-CVE-2026-135413-001"
NETWORKAI = _c(64623, 64622)
THEIA = "CVE-2026-135219"
RECORDS = (*ATLASSIAN, ORBIT, ORBIT_OPERATOR, *CTX, OKTA, *NETWORKAI, THEIA)
ISSUES = {"CVE-2026-152979": "#1462", "CVE-2026-152952": "#1463", ORBIT: "#1464", "CVE-2026-64623": "#1465",
          "CVE-2026-152975": "#1466"}
NEW_RULES = (*ATL_RULES, ORBIT_RULE, OKTA_RULE)


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _text(cve: str) -> str:
    (text,) = [d["value"] for d in _nvd(cve)["cve"]["descriptions"] if d["lang"] == "en"]
    return text


def _write(root: Path, name: str, text: str) -> Path:
    (root / name).parent.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return root


def _ver(text: str) -> tuple[int, int, int]:
    major, minor, patch = (int(part) for part in text.split("."))
    return major, minor, patch


def _pins(root: Path) -> list[Any]:
    return mcp_cve_pins_2026_07.scan(root)[0] + container_image_pins.scan(root)[0]


def _ids(root: Path) -> set[str]:
    return {f.rule_id for f in _pins(root)}


def _named(root: Path, rule_id: str) -> set[str]:
    (finding,) = [f for f in _pins(root) if f.rule_id == rule_id]
    return set(evidence_cves(finding.evidence))


def _requirements(tmp_path: Path, line: str) -> Path:
    return _write(tmp_path, "requirements.txt", line + "\n")


def _compose(tmp_path: Path, ref: str) -> Path:
    return _write(tmp_path, "docker-compose.yml", f"services:\n  app:\n    image: {ref}\n")


# ---- the saved records ----------------------------------------------------------------------


def test_every_record_is_saved_and_published_on_15_december() -> None:
    assert len(RECORDS) == len(set(RECORDS)) == 44
    for cve in RECORDS:
        record = _nvd(cve)["cve"]
        assert record["id"] == cve
        published = record["published"][:10]
        # Network-AI's two NVD records date from July; their advisories reached OSV on 15 December.
        assert published == ("2026-07-20" if cve in NETWORKAI else "2026-12-15"), cve


def test_each_row_gives_the_record_s_cvss_3_1_score() -> None:
    rows = _rows()
    for cve in RECORDS:
        (v31,) = [m for m in _nvd(cve)["cve"]["metrics"]["cvssMetricV31"]
                  if m["source"] == _nvd(cve)["cve"]["sourceIdentifier"]]
        assert f"| {cve} | {v31['cvssData']['baseScore']:.1f} |" in rows[cve], cve


@pytest.mark.parametrize(("cve", "words"), [
    ("CVE-2026-152979", ("from 0.22.0 before 0.23.1", "/sse and /messages", "ALLOW_GLOBAL_CRED_FALLBACK")),
    ("CVE-2026-152952", ("before 0.24.1", "attachment_id", "confluence_download_attachment")),
    ("CVE-2026-152943", ("mcp-atlassian 0.24.5 contains",)),
    ("CVE-2026-152669", ("up to 0.24.7", "add_comment")),
    ("CVE-2026-152930", ("from 0.24.8 before 0.24.9", "_PairScanner")),
    (ORBIT, ("before 2.23.1", "/mcp", "MCPHostValidationMiddleware")),
    (ORBIT_OPERATOR, ("through 2.23.2", "/admin/mcp/servers")),
    ("CVE-2026-150231", ("before 2.0.0", "ctx_execute")),
    ("CVE-2026-150232", ("before 2.0.0", "permissions.deny")),
    (OKTA, ("okta-mcp-server", "System Log")),
    (THEIA, ("1.65.0 up to but not including 1.78.0", "security.workspace.trust.enabled")),
])
def test_what_each_record_says(cve: str, words: tuple[str, ...]) -> None:
    for word in words:
        assert word in _text(cve), (cve, word)


# ---- what `aak update` adds -----------------------------------------------------------------


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def test_nvd_names_the_packages_by_package_url() -> None:
    package_map = nvd_feed.load_package_map()
    for cve in ATLASSIAN:
        expected = [] if cve == "CVE-2026-152669" else [("PyPI", "mcp-atlassian", "packageURL")]
        assert nvd_feed.record_packages(_nvd(cve), package_map) == expected, cve
    for cve in CTX:
        assert nvd_feed.record_packages(_nvd(cve), package_map) == [("npm", "context-mode", "packageURL")], cve
    for cve in NETWORKAI:
        assert nvd_feed.record_packages(_nvd(cve), package_map) == [("npm", "network-ai", "packageURL")], cve
    for cve in (ORBIT, ORBIT_OPERATOR, OKTA, THEIA):
        assert nvd_feed.record_packages(_nvd(cve), package_map) == [] and _entries(cve) == [], cve


def _update() -> None:
    collector = advisory_feed.Collector()
    collector.add_nvd([e for cve in RECORDS for e in _entries(cve)], None)
    collector.write(now=NOW)


def _feed(root: Path) -> dict[str, str]:
    """CVE -> the level AAK-KNOWN-VULN-001 reports it at, after the stand-down passes."""
    out: dict[str, str] = {}
    for f in run_scan(project_root=root).findings:
        if f.rule_id == KNOWN:
            for text, level in advisories(f):
                for cve in evidence_cves(text):
                    out[cve] = level.name
    return out


@pytest.mark.parametrize(("version", "named"), [("0.21.1", False), ("0.24.0", True), ("0.24.1", False)])
def test_after_aak_update_the_three_off_path_records_are_reported(tmp_path: Path, version: str, named: bool) -> None:
    _update()
    found = _feed(_requirements(tmp_path, f"mcp-atlassian=={version}"))
    expected = {cve for cve in ATL_FEED if version != "0.24.1" and (cve != "CVE-2026-152968" or version == "0.24.0")}
    assert {cve for cve in ATL_FEED if cve in found} == (expected if named or version == "0.21.1" else set())


def test_after_aak_update_the_low_record_reports_once_at_its_rule_s_low(tmp_path: Path) -> None:
    """The feed holds the 3.1 record at MEDIUM, its floor, and stands down on the LOW rule's line."""
    _update()
    root = _requirements(tmp_path, "mcp-atlassian==0.24.1")
    held = [(f, level) for f in known_vulns.scan(root)[0] for text, level in advisories(f)
            if "CVE-2026-152950" in evidence_cves(text)]
    assert [level.name for _f, level in held] == ["MEDIUM"]
    assert "CVE-2026-152950" not in _feed(root)
    pins = [f for f in run_scan(project_root=root).findings if f.rule_id == _r("152950")]
    assert [(f.severity, f.line_number) for f in pins] == [(Severity.LOW, held[0][0].line_number)]


def test_after_aak_update_context_mode_below_2_0_0_is_reported(tmp_path: Path) -> None:
    _update()
    root = _write(tmp_path / "a", "package.json", json.dumps({"dependencies": {"context-mode": "0.9.17"}}))
    assert set(CTX) <= set(_feed(root))
    fixed = _write(tmp_path / "b", "package.json", json.dumps({"dependencies": {"context-mode": "2.0.0"}}))
    assert not set(CTX) & set(_feed(fixed))


@pytest.mark.shipped_feeds
@pytest.mark.parametrize(("version", "named"), [
    ("4.10.0", {"CVE-2026-64623"}), ("5.12.2", set(NETWORKAI)), ("5.13.3", set(NETWORKAI)), ("5.13.4", set())])
def test_the_bundled_feed_reports_network_ai(tmp_path: Path, version: str, named: set[str]) -> None:
    root = _write(tmp_path, "package.json", json.dumps({"dependencies": {"network-ai": version}}))
    assert set(NETWORKAI) & set(_feed(root)) == named


# ---- the rules ------------------------------------------------------------------------------


@pytest.mark.parametrize("rule_id", NEW_RULES)
def test_the_new_rules(rule_id: str) -> None:
    rule = RULES[rule_id]
    assert "<" not in rule.title and rule.limitations
    if rule_id in ATL_RULES:
        severity, _introduced, _floor, records = ATL_RULES[rule_id]
        assert rule.severity is severity and sorted(rule.cve_references) == sorted(cve for cve, _ in records)
        assert rule.limitations.endswith(CAP_ENDING)
    assert RULES[ORBIT_RULE].cve_references == [ORBIT, ORBIT_OPERATOR]
    assert RULES[ORBIT_RULE].severity is Severity.CRITICAL
    assert RULES[OKTA_RULE].cve_references == [OKTA] and RULES[OKTA_RULE].severity is Severity.MEDIUM


def test_the_joined_rules_carry_the_records() -> None:
    assert RULES[UPLOAD_RULE].cve_references == ["CVE-2026-124503", *(c for c, _ in UPLOAD_JOINED)]
    assert RULES[UPLOAD_RULE].severity is Severity.HIGH
    assert RULES[IDS_RULE].cve_references == ["CVE-2026-149066", *(c for c, _ in IDS_JOINED)]
    assert RULES[CTX_RULE].cve_references[-2:] == list(CTX)
    assert "from 0.3.1 below 0.24.1" in RULES[UPLOAD_RULE].title


def test_no_rule_names_the_feed_or_out_of_scope_records() -> None:
    for cve in (*ATL_FEED, *NETWORKAI, THEIA):
        assert not [r for r in RULES.values() if cve in r.cve_references], cve


def _row(rule_id: str) -> Any:
    (row,) = [p for p in mcp_cve_pins_2026_07._PINS if p.rule_id == rule_id]
    return row


def _records(row: Any) -> tuple[tuple[str, str], ...]:
    return tuple((cve, ".".join(map(str, lo))) for cve, lo in row.records)


@pytest.mark.parametrize("rule_id", list(ATL_RULES))
def test_the_mcp_atlassian_pin_rows(rule_id: str) -> None:
    _severity, introduced, floor, records = ATL_RULES[rule_id]
    row = _row(rule_id)
    assert (row.names, row.introduced, row.floor, row.ecosystem, row.requires_version) == (
        ("mcp-atlassian",), introduced, floor, "py", True)
    assert _records(row) == (records if len(records) > 1 else ())


def test_the_joined_rows_start_each_record_at_its_own_release() -> None:
    upload = _row(UPLOAD_RULE)
    assert (upload.introduced, upload.floor) == ((0, 3, 1), (0, 24, 1))
    assert sorted(_records(upload)) == sorted((("CVE-2026-124503", "0.22.0"), *UPLOAD_JOINED))
    ids = _row(IDS_RULE)
    assert (ids.introduced, ids.floor) == (None, (0, 24, 9))
    assert _records(ids) == (("CVE-2026-149066", "0.0.0"), *IDS_JOINED)
    ctx = dict(_records(_row(CTX_RULE)))
    assert (ctx["CVE-2026-150231"], ctx["CVE-2026-150232"]) == ("0.9.18", "0.9.18")
    assert _row(CTX_RULE).floor == (2, 0, 0)


def test_the_okta_row() -> None:
    row = _row(OKTA_RULE)
    assert (row.names, row.introduced, row.floor, row.ecosystem, row.requires_version, row.records) == (
        ("okta-mcp-server",), None, (1, 1, 9), "py", True, ())


def _image_rows(rule_id: str) -> list[Any]:
    return [p for p in container_image_pins._PINS if p.rule_id == rule_id]


@pytest.mark.parametrize("rule_id", list(ATL_RULES))
def test_each_new_mcp_atlassian_rule_has_one_image_row(rule_id: str) -> None:
    _severity, introduced, floor, records = ATL_RULES[rule_id]
    (row,) = _image_rows(rule_id)
    assert (row.image, row.introduced, row.floor, row.floating_affected, row.also) == (
        IMAGE, introduced, floor, False, ())
    assert row.cves == tuple(cve for cve, _ in records)
    assert tuple((cve, ".".join(map(str, lo))) for cve, lo in row.records) == (
        records if len(records) > 1 else ())


def test_the_upload_rule_still_reads_no_image() -> None:
    assert _image_rows(UPLOAD_RULE) == []
    (ids,) = _image_rows(IDS_RULE)
    assert ids.cves == ("CVE-2026-149066", *(c for c, _ in IDS_JOINED))


def test_the_orbit_rows() -> None:
    rows = _image_rows(ORBIT_RULE)
    assert [r.image for r in rows] == list(ORBIT_IMAGES)
    for row in rows:
        assert (row.introduced, row.floor, row.also, row.cves) == (
            (1, 0, 0), (2, 0, 0), (((2, 19, 0), (2, 23, 3)),), (ORBIT, ORBIT_OPERATOR))
        assert row.floating_affected is row.image.endswith("-ollama")


# ---- versions and evidence ------------------------------------------------------------------


def _boundaries() -> list[tuple[str, str, bool]]:
    cases = []
    for rule_id, (_severity, introduced, floor, _records) in ATL_RULES.items():
        lo, hi = ".".join(map(str, introduced)), ".".join(map(str, floor))
        cases += [(rule_id, lo, True), (rule_id, hi, False)]
    return cases + [(_r("152944"), "0.1.1", False), (_r("152979"), "0.21.1", False), (_r("152943"), "0.24.4", False),
                    (_r("152952"), "0.13.0", False), (_r("152936"), "0.1.11", False)]


@pytest.mark.parametrize(("rule_id", "version", "reported"), _boundaries())
def test_the_ranges_on_pypi_and_ghcr(tmp_path: Path, rule_id: str, version: str, reported: bool) -> None:
    assert (rule_id in _ids(_requirements(tmp_path / "pypi", f"mcp-atlassian=={version}"))) is reported
    assert (rule_id in _ids(_compose(tmp_path / "ghcr", f"{IMAGE}:{version}"))) is reported


@pytest.mark.parametrize("rule_id", list(ATL_RULES))
def test_no_version_and_the_fixed_latest_are_not_reported(tmp_path: Path, rule_id: str) -> None:
    assert rule_id not in _ids(_requirements(tmp_path / "a", "mcp-atlassian"))
    for ref in (IMAGE, f"{IMAGE}:latest", f"{IMAGE}:0.24", f"{IMAGE}:0.24.10"):
        assert rule_id not in _ids(_compose(tmp_path / ref.replace(":", "_").replace("/", "_"), ref)), ref


def _starting(records: tuple[tuple[str, str], ...], version: str) -> set[str]:
    return {cve for cve, start in records if _ver(start) <= _ver(version)}


@pytest.mark.parametrize("version", ["0.1.2", "0.3.1", "0.13.1", "0.20.0", "0.22.0", "0.23.1", "0.24.0",
                                     "0.24.4", "0.24.5", "0.24.7", "0.24.8"])
def test_a_finding_names_the_records_its_release_has(tmp_path: Path, version: str) -> None:
    root = _requirements(tmp_path / "pypi", f"mcp-atlassian=={version}")
    image = _compose(tmp_path / "ghcr", f"{IMAGE}:{version}")
    groups = {_r("152944"): ATL_RULES[_r("152944")][3], _r("152936"): ATL_RULES[_r("152936")][3],
              UPLOAD_RULE: (("CVE-2026-124503", "0.22.0"), *UPLOAD_JOINED),
              IDS_RULE: (("CVE-2026-149066", "0.0.0"), *IDS_JOINED)}
    for rule_id, records in groups.items():
        floor = _row(rule_id).floor
        if _ver(version) >= floor or not _starting(records, version):
            continue
        assert _named(root, rule_id) == _starting(records, version), (rule_id, version)
        if rule_id != UPLOAD_RULE and _ver(version) >= (0, 8, 0):
            assert _named(image, rule_id) == _starting(records, version), (rule_id, version)


def test_a_two_part_tag_names_the_records_its_line_has(tmp_path: Path) -> None:
    """`0.23` floats to 0.23.1: the 0.24.8 rule names the records whose code that line ships."""
    records = ATL_RULES[_r("152936")][3]
    assert _named(_compose(tmp_path, f"{IMAGE}:0.23"), _r("152936")) == {
        cve for cve, start in records if _ver(start)[:2] <= (0, 23)}


def test_a_range_names_every_record_a_release_it_admits_has(tmp_path: Path) -> None:
    root = _requirements(tmp_path, "mcp-atlassian>=0.24.5,<0.24.8")
    assert _named(root, _r("152936")) == {cve for cve, _ in ATL_RULES[_r("152936")][3]}


def test_the_okta_pin(tmp_path: Path) -> None:
    assert OKTA_RULE in _ids(_requirements(tmp_path / "a", "okta-mcp-server==1.1.8"))
    assert OKTA_RULE not in _ids(_requirements(tmp_path / "b", "okta-mcp-server==1.1.9"))
    assert OKTA_RULE not in _ids(_requirements(tmp_path / "c", "okta-mcp-server"))
    npm = _write(tmp_path / "d", "package.json", json.dumps({"dependencies": {"okta-mcp-server": "1.1.8"}}))
    assert OKTA_RULE not in _ids(npm)


@pytest.mark.parametrize(("version", "named"), [
    ("0.9.17", None), ("0.9.18", set(CTX)), ("1.0.169", set(CTX)), ("2.0.0", None)])
def test_context_mode_names_the_joined_records_from_0_9_18(tmp_path: Path, version: str, named: set[str] | None) -> None:
    root = _write(tmp_path, "package.json", json.dumps({"dependencies": {"context-mode": version}}))
    if named is None:
        assert CTX_RULE not in _ids(root)
    else:
        assert named <= _named(root, CTX_RULE)


@pytest.mark.parametrize(("ref", "reported"), [
    ("schmitech/orbit-openai:1.0.0", True), ("schmitech/orbit-gemini:1.2.0", True),
    ("schmitech/orbit-openrouter:2.19.1", True), ("schmitech/orbit-cohere:2.23.2", True),
    ("schmitech/orbit-openai:2.3.1", False), ("schmitech/orbit-openai:latest", False),
    ("schmitech/orbit-cohere", False), ("schmitech/orbit-openai:2.23.3", False),
    ("schmitech/orbit-ollama:2.19.1", True), ("schmitech/orbit-ollama:latest", True),
    ("schmitech/orbit-ollama", True), ("schmitech/orbit-gemini:2.19", True), ("schmitech/orbit-gemini:2.3", False),
])
def test_the_orbit_tags(tmp_path: Path, ref: str, reported: bool) -> None:
    root = _compose(tmp_path, ref)
    assert (ORBIT_RULE in _ids(root)) is reported
    if reported:
        assert _named(root, ORBIT_RULE) == {ORBIT, ORBIT_OPERATOR}


# ---- the fixtures ---------------------------------------------------------------------------


FIXTURES = [(f"cve-2026-{rule_id.split('-')[5]}-mcp-atlassian", rule_id) for rule_id in ATL_RULES] + [
    ("cve-2026-135413-okta-mcp-server", OKTA_RULE), ("cve-2026-152634-orbit", ORBIT_RULE)]


@pytest.mark.parametrize(("folder", "rule_id"), FIXTURES)
def test_the_cve_fixtures(folder: str, rule_id: str) -> None:
    vulnerable = [f for f in run_scan(project_root=CVES / folder / "vulnerable").findings if f.rule_id == rule_id]
    expected = {"requirements.txt", "docker-compose.yml"} if "atlassian" in folder else (
        {"requirements.txt"} if "okta" in folder else {"docker-compose.yml"})
    assert {Path(f.file_path).name for f in vulnerable} == expected
    assert all(f.severity is RULES[rule_id].severity for f in vulnerable)
    if folder.endswith("orbit"):
        assert sorted(f.line_number for f in vulnerable) == [3, 5]
    assert rule_id not in {f.rule_id for f in run_scan(project_root=CVES / folder / "negative").findings}


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1216", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # measures the dedup, not the cap
    return module


def _dry_run(w: Any, ledger: Path, state: Path) -> list[str]:
    """NVD's keyword feed and its package source serve the 44 saved records. No issue is read
    (`owner_repo=None`): the ledger alone decides."""
    records = [_nvd(cve) for cve in RECORDS]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: records,
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": records}]),
    )
    return sorted(entry["id"] for entry in found)


_HEADING = re.compile(r"\n## 2026-12-16 \((?:unreleased|v\d+\.\d+\.\d+)\): 44 records")
_LABEL = re.compile(r"\((?:unreleased|v\d+\.\d+\.\d+)\)")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")
_DATED = re.compile(r"\n## (\d{4}-\d{2}-\d{2}) ")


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


def test_without_this_section_the_watcher_files_every_one(tmp_path: Path) -> None:
    (tmp_path / "ledger.md").write_text(_without_section(), encoding="utf-8")
    assert _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json") == sorted(RECORDS)


# ---- the ledger -----------------------------------------------------------------------------


def _rows() -> dict[str, str]:
    return {line.split(" | ")[0][2:]: line for line in _section().splitlines() if line.startswith("| CVE-")}


def test_one_row_per_record_by_score() -> None:
    rows = _rows()
    assert sorted(rows) == sorted(RECORDS)
    scores = [float(row.split(" | ")[1]) for row in rows.values()]
    assert scores == sorted(scores, reverse=True)
    for cve, row in rows.items():
        assert row.rstrip().endswith(f"| {ISSUES.get(cve, 'not filed')} |"), row


def test_the_rows_state_the_rulings() -> None:
    rows = _rows()
    for rule_id, (severity, _i, _f, records) in ATL_RULES.items():
        for cve, start in records:
            assert f"`{rule_id}` ({severity.name})" in rows[cve], cve
            if len(records) > 1:
                assert f"naming this record from {start}," in rows[cve], cve
    # An older rule is named in words: its id embeds an earlier record, which the watcher would
    # then count as named here, and the earlier batch's "without its section" test would fail.
    for cve, start in UPLOAD_JOINED:
        assert f"**Joins** the upload-guard rule of 2026-11-11, named from {start}," in rows[cve], cve
    for cve, start in IDS_JOINED:
        assert f"**Joins** the Confluence-id rule of 2026-12-10, named from {start}," in rows[cve], cve
    for cve in CTX:
        assert "**Joins** the context-mode rule of 2026-12-10, named from 0.9.18," in rows[cve], cve
    for cve in ATL_FEED:
        assert "**Advisory feed, after `aak update`**" in rows[cve] and "off the MCP path" in rows[cve], cve
    for cve in NETWORKAI:
        assert "**Bundled advisory feed**" in rows[cve] and "off the MCP path" in rows[cve], cve
    assert f"`{ORBIT_RULE}` (CRITICAL)" in rows[ORBIT] and f"`{ORBIT_RULE}` (CRITICAL)" in rows[ORBIT_OPERATOR]
    assert f"`{OKTA_RULE}` (MEDIUM)" in rows[OKTA]
    assert "**Out of scope**" in rows[THEIA]
    for cve, row in rows.items():
        assert ("out of scope" in row.lower()) is (cve == THEIA), cve


def test_the_headings() -> None:
    headings = [line for line in _section().splitlines() if line.startswith("### ")]
    assert headings == [
        "### 36 mcp-atlassian records, CVE-2026-152979 (#1462), CVE-2026-152952 (#1463) and CVE-2026-152975 "
        "(#1466) among them: pinned by new rules, joined to two, or left to the advisory feed",
        f"### {ORBIT} (#1464) and {ORBIT_OPERATOR} (not filed): pinned by a new image rule",
        f"### {CTX[0]} and {CTX[1]} (not filed): joined to the context-mode rule",
        f"### {OKTA} (not filed): pinned by a new rule",
        f"### {NETWORKAI[0]} (#1465) and {NETWORKAI[1]} (not filed): reported by the bundled advisory feed",
        f"### {THEIA} (not filed): out of scope",
    ]
    assert len(ATLASSIAN) == 36


def test_the_title_counts_the_outcomes() -> None:
    assert _LABEL.sub("(LABEL)", _section().splitlines()[1], count=1) == (
        "## 2026-12-16 (LABEL): 44 records, 5 filed as #1462 to #1466 and 39 the watcher has not filed, 23 "
        "pinned by new rules, 15 joined to existing rules, 5 left to the advisory feed, 1 out of scope, "
        "10 new rules")
    assert len(ATL_PINNED) + 2 + 1 == 23
    assert len(UPLOAD_JOINED) + len(IDS_JOINED) + len(CTX) == 15


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    """Any id the ledger names is never filed, and an earlier record named here would pass an
    earlier batch's "without its section" test. Besides the 44, the section names only the two
    Network-AI advisories of these records; the rules it joins are named in words."""
    named = set(_IDS.findall(_section()))
    assert named - set(RECORDS) == {"GHSA-3jf7-33vc-hgf4", "GHSA-m4jg-6w3q-gm86"}
    for rule_id in (UPLOAD_RULE, IDS_RULE, CTX_RULE):
        assert rule_id not in _section(), rule_id


def test_the_section_states_what_was_read() -> None:
    section = " ".join(_section().split())
    for text in ("every PyPI sdist of `mcp-atlassian` from 0.1.1 to 0.24.10",
                 "the transport gate 0.22.0 added never matched GET /sse or POST /messages",
                 "which now starts at 0.3.1, the earliest of them",
                 "its NVD record cites b0417334, the 0.22.0 release commit; the fix is 1c501f5a in 0.24.1",
                 "measured on 0.24.0 and not on 0.24.1",
                 "tags 1.0.0, 1.1.0 and 1.2.0 hold server 2.12.1, 2.15.3 and 2.18.4",
                 "the fixed 2.3.1 sorts below the affected 2.19.1, so the range is two spans",
                 "checks non-shell code only from 2.2.5",
                 "1.1.9, published on 15 December, refuses instead",
                 "measured on 5.13.3 and not on 5.13.4",
                 "Reopens if Theia's MCP packages",
                 "with this section it files none"):
        assert text in section, text


def test_the_section_sits_at_the_top_of_the_ledger() -> None:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    assert all(m.group(1) >= "2026-12-16" for m in _DATED.finditer(text) if m.start() < match.start())
    assert match.start() < text.index("\n## 2026-12-15 ")


def _latency() -> Any:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1216", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_latency_page_reads_the_43_as_shipped_and_theia_as_out_of_scope() -> None:
    shipped, out_of_scope = _latency().parse_ledger(LEDGER.read_text(encoding="utf-8"))
    page = (REPO / "docs" / "cve-latency.md").read_text(encoding="utf-8")
    # Network-AI's July records are also listed under "Backlog rows"; count the main table.
    page = page[page.index("\n## Rows"):]
    for cve in RECORDS:
        if cve == THEIA:
            assert cve in out_of_scope
            continue
        assert shipped[cve][0] == date(2026, 12, 16) and cve not in out_of_scope, cve
        assert len([line for line in page.splitlines() if line.startswith(f"| {cve} |")]) == 1, cve


def test_the_published_date_comes_from_the_saved_record() -> None:
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    for cve in RECORDS:
        assert published[cve] == _nvd(cve)["cve"]["published"], cve


def test_the_changelog_names_the_new_rules_and_the_rest() -> None:
    text = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    lines = text[:text.index("## [0.7.7]")].splitlines()
    (atlassian,) = [line for line in lines if _r("152979") in line]
    for rule_id in (*ATL_RULES, UPLOAD_RULE, IDS_RULE):
        assert rule_id in atlassian, rule_id
    (orbit,) = [line for line in lines if line.startswith(f"- {ORBIT_RULE} (CRITICAL)")]
    (okta,) = [line for line in lines if line.startswith(f"- {OKTA_RULE} (MEDIUM)")]
    assert CTX_RULE in okta and all(cve in okta for cve in CTX)
    (rest,) = [line for line in lines if THEIA in line]
    for cve in (*ATL_FEED, *NETWORKAI):
        assert cve in rest, cve
    for line in (atlassian, orbit, okta, rest):
        assert line.endswith("(#1467)"), line
