"""2026-12-17: the 11 records the 17 Dec work order names, published on 16 and 17 December; the
watcher has filed none of them.

Windows-MCP's and concord-mcp's get pins. Kiro CLI's joins AAK-PERM-AUTOAPPROVE-001, which now
treats tar, find, rsync and zip like a shell. Three vLLM records and AxonHub's are left to the
advisory feed, Kiro Crew's and Dify's are reported by nothing, and ARTEX-Ultra's and Google's
hosted Cloud CLI MCP server's are out of scope.

NVD's API records are saved unedited under tests/fixtures/nvd_cna, as the API returned them on
2026-12-17; the two vLLM records NVD does not hold yet are saved from OSV under tests/fixtures/osv.
Nothing here touches the network.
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
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.rules.fixable import PIN_TABLE_FIXABLE
from agent_audit_kit.scanners import mcp_cve_pins_2026_07
from agent_audit_kit.scanners.known_vulns import evidence_cves

HERE = Path(__file__).parent
REPO = HERE.parent
NVD_CNA = HERE / "fixtures" / "nvd_cna"
OSV = HERE / "fixtures" / "osv"
CVES = HERE / "fixtures" / "cves"
LEDGER = REPO / "CHANGELOG.cves.md"
NOW = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)
KNOWN = "AAK-KNOWN-VULN-001"
WINDOWS_RULE = "AAK-MCP-WINDOWSMCP-CVE-2026-154174-001"
CONCORD_RULE = "AAK-MCP-CONCORD-CVE-2026-154435-001"
PERM_RULE = "AAK-PERM-AUTOAPPROVE-001"

WINDOWS, CONCORD, KIRO_CLI, KIRO_CREW, DIFY = (
    "CVE-2026-154174", "CVE-2026-154435", "CVE-2026-152905", "CVE-2026-149931", "CVE-2026-154420")
VLLM_REDOS, AXONHUB, ARTEX, GOOGLE = "CVE-2026-154355", "CVE-2026-154377", "CVE-2026-152984", "CVE-2026-115499"
VLLM_IMAGES, VLLM_TOKENIZER = "CVE-2026-59719", "CVE-2026-59718"
GHSA = {VLLM_IMAGES: "GHSA-v267-gpq6-pvhv", VLLM_TOKENIZER: "GHSA-984c-w4rc-mv87"}
NVD_RECORDS = (WINDOWS, CONCORD, KIRO_CLI, KIRO_CREW, DIFY, VLLM_REDOS, AXONHUB, ARTEX, GOOGLE)
RECORDS = (*NVD_RECORDS, VLLM_IMAGES, VLLM_TOKENIZER)
FEED = (VLLM_REDOS, VLLM_IMAGES, VLLM_TOKENIZER, AXONHUB)
NOT_REPORTED = (KIRO_CREW, DIFY)
OUT_OF_SCOPE = (ARTEX, GOOGLE)


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _osv(ident: str) -> dict[str, Any]:
    return json.loads((OSV / f"{ident}.json").read_text(encoding="utf-8"))


def _text(cve: str) -> str:
    (text,) = [d["value"] for d in _nvd(cve)["cve"]["descriptions"] if d["lang"] == "en"]
    return text


# ---- the saved records ----------------------------------------------------------------------


def test_every_record_is_saved_and_published_on_16_or_17_december() -> None:
    assert len(RECORDS) == len(set(RECORDS)) == 11
    for cve in NVD_RECORDS:
        record = _nvd(cve)["cve"]
        assert record["id"] == cve and record["published"][:10] in ("2026-12-16", "2026-12-17"), cve
    for cve, ghsa in GHSA.items():
        record = _osv(ghsa)
        assert record["id"] == ghsa and record["aliases"] == [cve] and record["published"][:10] == "2026-12-16"


@pytest.mark.parametrize(("cve", "words"), [
    (WINDOWS, ("0.7.5 before 0.8.7", "validate_url()", "requests.get()")),
    (CONCORD, ("0.3.0 before 0.7.1", ".concord.archived-<date>", "agentSessionId")),
    (KIRO_CLI, ("Kiro CLI before 2.18.1", "if the tar command has been trusted")),
    (KIRO_CREW, ("Kiro Crew before 0.8.0", "outside the agent sandbox")),
    (DIFY, ("up to 1.21.0", "check_workspace_member_invite_permission", "awaits acceptance")),
    (VLLM_REDOS, ("0.34.0 through 0.35.0", "sanitize_message()")),
    (AXONHUB, ("before 1.0.0-rc.6", "RequestExecution")),
    (ARTEX, ("through commit e71b3b3", "Guard.postToolUse")),
    (GOOGLE, ("remote MCP server", "patched on 09 October 2026", "no customer action is needed")),
])
def test_what_each_record_says(cve: str, words: tuple[str, ...]) -> None:
    for word in words:
        assert word in _text(cve), (cve, word)


def test_each_row_gives_the_record_s_score() -> None:
    rows = _rows()
    for cve in NVD_RECORDS:
        metrics = _nvd(cve)["cve"]["metrics"]
        v31 = metrics.get("cvssMetricV31") or []
        cell = (f"{v31[0]['cvssData']['baseScore']:.1f}" if v31
                else f"{metrics['cvssMetricV40'][0]['cvssData']['baseScore']:.1f} (4.0)")
        assert f"| {cve} | {cell} |" in rows[cve], cve
    # NVD has no record of these two yet: GitHub's advisory score, a CVSS 4.0 and a 3.1 vector in OSV.
    assert f"| {VLLM_IMAGES} | 8.2 (4.0) |" in rows[VLLM_IMAGES]
    assert f"| {VLLM_TOKENIZER} | 6.5 |" in rows[VLLM_TOKENIZER]
    assert [s["type"] for s in _osv(GHSA[VLLM_IMAGES])["severity"]] == ["CVSS_V4"]
    assert [s["type"] for s in _osv(GHSA[VLLM_TOKENIZER])["severity"]] == ["CVSS_V3"]


# ---- the pins -------------------------------------------------------------------------------


def _fires(tmp_path: Path, rule: str, name: str, text: str) -> bool:
    (tmp_path / name).write_text(text, encoding="utf-8")
    return any(f.rule_id == rule for f in run_scan(project_root=tmp_path, rules=[rule]).findings)


@pytest.mark.parametrize(("version", "fires"), [
    ("0.7.4", False), ("0.7.5", True), ("0.8.6", True), ("0.8.7", False), ("0.9.1", False),
])
def test_windows_mcp_from_0_7_5_below_0_8_7(tmp_path: Path, version: str, fires: bool) -> None:
    assert _fires(tmp_path, WINDOWS_RULE, "requirements.txt", f"windows-mcp=={version}\n") is fires


@pytest.mark.parametrize(("version", "fires"), [
    ("0.3.0", True), ("0.5.0", True), ("0.7.0", True), ("0.7.1", False), ("0.7.2", False),
])
def test_concord_mcp_below_0_7_1(tmp_path: Path, version: str, fires: bool) -> None:
    text = json.dumps({"dependencies": {"concord-mcp": version}})
    assert _fires(tmp_path, CONCORD_RULE, "package.json", text) is fires


def test_a_reference_with_no_version_is_not_reported(tmp_path: Path) -> None:
    assert not _fires(tmp_path, WINDOWS_RULE, "requirements.txt", "windows-mcp\n")


def test_each_name_is_read_on_its_own_registry_only(tmp_path: Path) -> None:
    rows = {pin.rule_id: pin for pin in mcp_cve_pins_2026_07._PINS}
    assert (rows[WINDOWS_RULE].ecosystem, rows[WINDOWS_RULE].floor, rows[WINDOWS_RULE].introduced) == (
        "py", (0, 8, 7), (0, 7, 5))
    assert (rows[CONCORD_RULE].ecosystem, rows[CONCORD_RULE].floor) == ("js", (0, 7, 1))
    assert not _fires(tmp_path, CONCORD_RULE, "requirements.txt", "concord-mcp==0.7.0\n")


@pytest.mark.parametrize(("folder", "rule"), [
    ("cve-2026-154174-windows-mcp", WINDOWS_RULE), ("cve-2026-154435-concord-mcp", CONCORD_RULE),
])
def test_the_fixtures(folder: str, rule: str) -> None:
    for side, fires in (("vulnerable", True), ("negative", False)):
        findings = run_scan(project_root=CVES / folder / side, rules=[rule]).findings
        assert any(f.rule_id == rule for f in findings) is fires, (folder, side)


def test_the_rules_name_their_records_and_aak_fix_raises_them() -> None:
    assert RULES[WINDOWS_RULE].cve_references == [WINDOWS]
    assert RULES[CONCORD_RULE].cve_references == [CONCORD]
    assert {WINDOWS_RULE, CONCORD_RULE} <= PIN_TABLE_FIXABLE
    assert KIRO_CLI in RULES[PERM_RULE].cve_references


# ---- what `aak update` adds -----------------------------------------------------------------


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def test_what_nvd_maps() -> None:
    package_map = nvd_feed.load_package_map()
    assert nvd_feed.record_packages(_nvd(VLLM_REDOS), package_map) == [("PyPI", "vllm", "packageURL")]
    assert nvd_feed.record_packages(_nvd(AXONHUB), package_map) == [("Go", "github.com/looplj/axonhub", "packageURL")]
    assert nvd_feed.record_packages(_nvd(WINDOWS), package_map) == [("PyPI", "windows-mcp", "packageURL")]
    assert nvd_feed.record_packages(_nvd(CONCORD), package_map) == [("npm", "concord-mcp", "packageURL")]
    for cve in (KIRO_CLI, KIRO_CREW, DIFY, ARTEX, GOOGLE):
        assert nvd_feed.record_packages(_nvd(cve), package_map) == [] and _entries(cve) == [], cve


def _feed_with_the_records() -> None:
    """The cached feed `aak update` writes from these records (HOME is per test). The NVD half is
    one batch: `add_nvd` replaces it."""
    collector = advisory_feed.Collector()
    collector.add_nvd(_entries(VLLM_REDOS) + _entries(AXONHUB), None)
    for ghsa in GHSA.values():
        collector.add("PyPI", _osv(ghsa))
    collector.write(now=NOW)


@pytest.mark.parametrize(("name", "text", "cves"), [
    ("requirements.txt", "vllm==0.35.0\n", {VLLM_REDOS}),
    ("requirements.txt", "vllm==0.34.0\n", {VLLM_REDOS}),
    ("requirements.txt", "vllm==0.33.0\n", set()),
    ("requirements.txt", "vllm==0.24.0\n", {VLLM_IMAGES, VLLM_TOKENIZER}),
    ("requirements.txt", "vllm==0.21.0\n", {VLLM_IMAGES}),
    ("requirements.txt", "vllm==0.25.0\n", set()),
    ("go.mod", "module example.invalid/x\n\ngo 1.24\n\nrequire github.com/looplj/axonhub v1.0.0-rc.5\n", {AXONHUB}),
    ("go.mod", "module example.invalid/x\n\ngo 1.24\n\nrequire github.com/looplj/axonhub v1.0.0-rc.6\n", set()),
])
def test_after_aak_update_the_feed_reports_them(tmp_path: Path, name: str, text: str, cves: set[str]) -> None:
    _feed_with_the_records()
    (tmp_path / name).write_text(text, encoding="utf-8")
    findings = run_scan(project_root=tmp_path, rules=[KNOWN]).findings
    assert {cve for f in findings if f.rule_id == KNOWN for cve in evidence_cves(f.evidence)} == cves


def _known(root: Path) -> dict[str, set[str]]:
    """Each CVE AAK-KNOWN-VULN-001 names in a scan of `root`, with the severities it names it at."""
    named: dict[str, set[str]] = {}
    for f in run_scan(project_root=root, rules=[KNOWN]).findings:
        for cve in evidence_cves(f.evidence):
            named.setdefault(cve, set()).add(f.severity.value)
    return named


@pytest.mark.shipped_feeds
@pytest.mark.parametrize(("name", "text", "cves"), [
    ("requirements.txt", "vllm==0.35.0\n", {VLLM_REDOS}),
    ("requirements.txt", "vllm==0.24.0\n", {VLLM_IMAGES, VLLM_TOKENIZER}),
])
def test_the_bundled_feed_reports_the_vllm_records(tmp_path: Path, name: str, text: str, cves: set[str]) -> None:
    (tmp_path / name).write_text(text, encoding="utf-8")
    assert cves <= set(_known(tmp_path))


@pytest.mark.shipped_feeds
def test_the_bundled_feed_keeps_axonhub_out_of_its_lane(tmp_path: Path) -> None:
    (tmp_path / "go.mod").write_text(
        "module example.invalid/x\n\ngo 1.24\n\nrequire github.com/looplj/axonhub v1.0.0-rc.5\n", encoding="utf-8")
    assert AXONHUB not in _known(tmp_path)


@pytest.mark.shipped_feeds
def test_with_the_bundled_feed_windows_mcp_and_concord_mcp_each_report_once() -> None:
    """The feed's entry stands down for a finding at or above its severity on the same line: the
    MEDIUM Windows-MCP rule covers it, and the LOW concord-mcp rule covers the feed's MEDIUM, which
    is only the floor it gives the record's 3.7."""
    windows = run_scan(project_root=CVES / "cve-2026-154174-windows-mcp" / "vulnerable").findings
    assert [f.rule_id for f in windows if WINDOWS in RULES[f.rule_id].cve_references] == [WINDOWS_RULE]
    assert not [f for f in windows if f.rule_id == KNOWN and WINDOWS in evidence_cves(f.evidence)]
    concord = run_scan(project_root=CVES / "cve-2026-154435-concord-mcp" / "vulnerable").findings
    assert [(f.rule_id, f.severity.value) for f in concord if f.rule_id == CONCORD_RULE] == [(CONCORD_RULE, "low")]
    assert not [f for f in concord if f.rule_id == KNOWN and CONCORD in evidence_cves(f.evidence)]


def test_no_rule_names_the_records_left_to_the_feed_or_not_reported() -> None:
    for cve in (*FEED, *NOT_REPORTED, *OUT_OF_SCOPE):
        assert not [r for r in RULES.values() if cve in r.cve_references], cve


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1217", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # measures the dedup, not the cap
    return module


def _dry_run(w: Any, ledger: Path, state: Path) -> list[str]:
    records = [_nvd(cve) for cve in NVD_RECORDS]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: records,
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": records}]),
    )
    return sorted(entry["id"] for entry in found)


_HEADING = re.compile(r"\n## 2026-12-17 \((?:unreleased|v\d+\.\d+\.\d+)\): 11 records")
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


def test_without_this_section_the_watcher_files_those_it_reaches(tmp_path: Path) -> None:
    (tmp_path / "ledger.md").write_text(_without_section(), encoding="utf-8")
    filed = _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json")
    assert filed and set(filed) <= set(NVD_RECORDS)
    w = _watcher()
    for cve in sorted(set(NVD_RECORDS) - set(filed)):
        assert not w.is_relevant(_text(cve)), cve


# ---- the ledger -----------------------------------------------------------------------------


def _rows() -> dict[str, str]:
    return {line.split(" | ")[0][2:]: line for line in _section().splitlines() if line.startswith("| CVE-")}


def test_one_row_per_record_by_score() -> None:
    rows = _rows()
    assert sorted(rows) == sorted(RECORDS)
    scores = [float(row.split(" | ")[1].split()[0]) for row in rows.values()]
    assert scores == sorted(scores, reverse=True)
    for cve, row in rows.items():
        assert row.rstrip().endswith("| not filed |"), row
        assert ("out of scope" in row.lower()) is (cve in OUT_OF_SCOPE), cve
    for cve in NOT_REPORTED:
        assert "**Not reported**" in rows[cve], cve
    for cve in (VLLM_REDOS, VLLM_IMAGES, VLLM_TOKENIZER):
        assert "**Bundled advisory feed**" in rows[cve] and "measured" in rows[cve], cve
    assert "**Advisory feed, after `aak update`**" in rows[AXONHUB] and "measured" in rows[AXONHUB]
    assert f"**New pin** `{WINDOWS_RULE}` (MEDIUM)" in rows[WINDOWS]
    assert f"**New pin** `{CONCORD_RULE}` (LOW)" in rows[CONCORD]
    assert f"**Class-covered** by `{PERM_RULE}`" in rows[KIRO_CLI]


def test_the_headings_and_title() -> None:
    headings = [line for line in _section().splitlines() if line.startswith("### ")]
    assert headings == [
        f"### {WINDOWS} and {CONCORD} (not filed): pinned by new rules",
        f"### {KIRO_CLI} (not filed): class-covered by {PERM_RULE}",
        f"### {VLLM_REDOS}, {VLLM_IMAGES}, {VLLM_TOKENIZER} and {AXONHUB} (not filed): left to the advisory feed",
        f"### {KIRO_CREW} and {DIFY} (not filed): not reported",
        f"### {ARTEX} and {GOOGLE} (not filed): out of scope",
    ]
    assert _LABEL.sub("(LABEL)", _section().splitlines()[1], count=1) == (
        "## 2026-12-17 (LABEL): 11 records the watcher has not filed, 2 pinned by new rules, 1 class-covered "
        "by an existing rule, 4 left to the advisory feed, 2 not reported, 2 out of scope")


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    """vLLM's advisory NVD's record links, for a different range, and OSV's second alias of that
    record stay unnamed: any id here is never filed."""
    named = set(_IDS.findall(_section()))
    assert named - set(GHSA.values()) - {"GHSA-w2p8-4wh4-8cqg", "GHSA-gf66-cjq8-86rv"} == set(RECORDS)


def test_the_section_states_what_was_read() -> None:
    section = " ".join(_section().split())
    for text in ("0.7.4 has no address check, 0.7.5 adds it, 0.8.6 still fetches by name and 0.8.7 pins",
                 "0.3.0 to 0.7.0 ignore only `.concord/` and 0.7.1 adds `.concord.archived-*/`",
                 "Kiro CLI's own version, a binary on the host, is not read",
                 "PyPI's `kirocrew` (1.0.0 and 1.0.1, no project links) is not the project's",
                 "reports concord-mcp's record beside the LOW pin at MEDIUM",
                 "The bundled feed keeps the agent lane, which AxonHub's record is not in",
                 "the fix is an open pull request, there is no fixed release",
                 "projects installed only by `git clone` are out of scope",
                 "Hosted services are out of scope",
                 "with this section it files none"):
        assert text in section, text


def test_the_section_sits_at_the_top_of_the_ledger() -> None:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    assert all(m.group(1) >= "2026-12-17" for m in _DATED.finditer(text) if m.start() < match.start())


def _latency() -> Any:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1217", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_latency_page_reads_two_out_of_scope_and_the_rest_as_shipped() -> None:
    shipped, out_of_scope = _latency().parse_ledger(LEDGER.read_text(encoding="utf-8"))
    for cve in OUT_OF_SCOPE:
        assert cve in out_of_scope and cve not in shipped, cve
    for cve in (*FEED, *NOT_REPORTED, WINDOWS, CONCORD, KIRO_CLI):
        assert shipped[cve][0] == date(2026, 12, 17) and cve not in out_of_scope, cve


def test_the_published_date_comes_from_the_saved_record() -> None:
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    for cve in NVD_RECORDS:
        assert published[cve] == _nvd(cve)["cve"]["published"], cve
    # NVD holds neither vLLM record yet: the page lists them as shipped with no published date.
    assert VLLM_IMAGES not in published and VLLM_TOKENIZER not in published
