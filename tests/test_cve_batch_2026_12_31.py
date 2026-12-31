"""The 31 Dec 2026 ledger section, in CHANGELOG.cves.md: ARTEX's image gets one pin for three records on its
shared browser's MCP tools, and two MCPHub records join the rule whose fix release they share. Three more
ARTEX records and SGLang's two are left to the advisory feed. Ycode, Passenger and capa are out of scope.

NVD's records are saved, unedited, under tests/fixtures/nvd_cna and SGLang's advisories under
tests/fixtures/osv. Nothing here touches the network or the shipped feed.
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
from agent_audit_kit.models import Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.rules.fixable import PIN_TABLE_FIXABLE
from agent_audit_kit.scanners import container_image_pins, mcp_cve_pins_2026_07
from agent_audit_kit.scanners.known_vulns import evidence_ids

HERE = Path(__file__).parent
REPO = HERE.parent
CVES = HERE / "fixtures" / "cves"
LEDGER = REPO / "CHANGELOG.cves.md"
KNOWN = "AAK-KNOWN-VULN-001"
RUN_CODE, FILE_NAME, REDIRECT = "CVE-2026-162819", "CVE-2026-162826", "CVE-2026-162831"
COOKIE, WRAPPED, LLM_KEY = "CVE-2026-147689", "CVE-2026-162816", "CVE-2026-162840"
PROXY_FILE, PROMPT_NAME, SSO = "CVE-2026-162655", "CVE-2026-162657", "CVE-2026-150769"
KEYS, WEIGHTS = "CVE-2026-15977", "CVE-2026-15978"
YCODE, PASSENGER, CAPA = "CVE-2026-162585", "CVE-2026-162452", "CVE-2026-162667"
ARTEX_PIN, MCPHUB_PIN = "AAK-MCP-ARTEX-CVE-2026-162819-001", "AAK-MCP-MCPHUB-CVE-2026-150769-001"
PINNED = {RUN_CODE: ARTEX_PIN, FILE_NAME: ARTEX_PIN, REDIRECT: ARTEX_PIN}
JOINED = {PROXY_FILE: MCPHUB_PIN, PROMPT_NAME: MCPHUB_PIN}
OSV = {KEYS: "GHSA-r8xv-p3w3-58q4", WEIGHTS: "GHSA-cpqq-22v3-2wfm"}
FEED = {COOKIE, WRAPPED, LLM_KEY, *OSV}
OUT = {YCODE, PASSENGER, CAPA}
ROWS = {*PINNED, *JOINED, *FEED, *OUT}
ISSUES = {PASSENGER: 1766, YCODE: 1767, CAPA: 1768, PROXY_FILE: 1769, PROMPT_NAME: 1770, RUN_CODE: 1772,
          FILE_NAME: 1773, COOKIE: 1774, WEIGHTS: 1775, KEYS: 1776}
SCORES = {RUN_CODE: "9.3", FILE_NAME: "9.3", REDIRECT: "6.5", COOKIE: "7.5", WRAPPED: "5.4", LLM_KEY: "5.3",
          PROXY_FILE: "5.5", PROMPT_NAME: "6.5", KEYS: "7.5", WEIGHTS: "7.5", YCODE: "9.8", PASSENGER: "5.3",
          CAPA: "5.5"}
ARTEX_MODULE, MCPHUB_NAME = "github.com/Autumn-27/artex", "@samanhappy/mcphub"
NOW = datetime(2026, 12, 31, 8, tzinfo=timezone.utc)


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((HERE / "fixtures" / "nvd_cna" / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _osv(ghsa: str) -> dict[str, Any]:
    return json.loads((HERE / "fixtures" / "osv" / f"{ghsa}.json").read_text(encoding="utf-8"))


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


@pytest.fixture
def feed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A bundled feed holding what NVD's records and SGLang's advisories map to."""
    path = tmp_path / "feed" / "advisories.json"
    path.parent.mkdir()
    path.write_text(json.dumps({"generated_at": "2026-12-31T04:00:00Z", "source": "test",
                                "entries": [e for ghsa in OSV.values()
                                            for e in advisory_feed.advisory_entries(_osv(ghsa), "PyPI")],
                                "nvd": [e for cve in sorted(ROWS) for e in _entries(cve)],
                                "launch": [], "repo_advisories": []}), encoding="utf-8")
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", path)


def _write(root: Path, name: str, text: str) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return root


def _image(root: Path, image: str) -> Path:
    return _write(root, "compose.yaml", f"services:\n  s:\n    image: {image}\n")


def _npm(root: Path, version: str) -> Path:
    return _write(root, "package.json", json.dumps({"dependencies": {MCPHUB_NAME: version}}))


def _by_feed(root: Path) -> dict[str, set[Severity]]:
    out: dict[str, set[Severity]] = {}
    for f in run_scan(project_root=root, rules=[KNOWN]).findings:
        for i in evidence_ids(f.evidence):
            out.setdefault(i, set()).add(f.severity)
    return out


def test_the_scores_are_the_records_own() -> None:
    for cve in ROWS:
        metrics = _nvd(cve)["cve"]["metrics"]["cvssMetricV31"]
        assert {str(m["cvssData"]["baseScore"]) for m in metrics} == {SCORES[cve]}, cve


# ---- ARTEX ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(("image", "reported"), [
    ("ghcr.io/baarai/artex:0.7.1", False), ("ghcr.io/baarai/artex:v0.7.1", False),
    ("ghcr.io/baarai/artex:0.7.2", True), ("ghcr.io/baarai/artex:v0.7.2", True),
    ("ghcr.io/baarai/artex:0.7.3", False), ("ghcr.io/baarai/artex:v0.7.3", False),
    ("ghcr.io/baarai/artex:latest", False), ("ghcr.io/baarai/artex", False), ("ghcr.io/baarai/artex:0.7", False),
    ("ghcr.io/baarai/artex:${ARTEX_IMAGE_TAG:-0.7.2}", False),  # a stated limitation
    ("ghcr.io/baarai/artex-runner:0.7.2", False), ("baarai/artex:0.7.2", False),
])
def test_artex_image_tags(tmp_path: Path, image: str, reported: bool) -> None:
    found = [f for f in container_image_pins.scan(_image(tmp_path, image))[0] if f.rule_id == ARTEX_PIN]
    assert [f.severity for f in found] == ([Severity.CRITICAL] if reported else [])
    assert all(cve in f.evidence for f in found for cve in PINNED)


@pytest.mark.parametrize(("version", "ids"), [
    ("v0.3.0", set()), ("v0.4.0", {COOKIE, LLM_KEY}), ("v0.6.0", {COOKIE, WRAPPED, LLM_KEY}),
    ("v0.7.0", {WRAPPED, LLM_KEY}), ("v0.7.1", {WRAPPED, LLM_KEY, REDIRECT}),
    ("v0.7.2", {WRAPPED, LLM_KEY, REDIRECT, RUN_CODE, FILE_NAME}), ("v0.7.3", set()),
])
def test_the_feed_reports_the_artex_module(tmp_path: Path, feed: None, version: str, ids: set[str]) -> None:
    root = _write(tmp_path / "p", "go.mod",
                  f"module example.invalid/x\n\ngo 1.24\n\nrequire {ARTEX_MODULE} {version}\n")
    assert set(_by_feed(root)) == ids


# ---- MCPHub --------------------------------------------------------------------------------------


MCPHUB_VERSIONS = [("0.11.10", set()), ("0.11.11", {PROXY_FILE}), ("0.12.0", {PROXY_FILE}),
                   ("0.12.1", {PROXY_FILE, SSO}), ("0.12.5", {PROXY_FILE, SSO}),
                   ("0.12.6", {PROXY_FILE, SSO, PROMPT_NAME}), ("1.3.1", {PROXY_FILE, SSO, PROMPT_NAME}),
                   ("1.3.2", set())]


@pytest.mark.parametrize(("version", "ids"), MCPHUB_VERSIONS)
def test_mcphub_names_the_records_a_release_has(tmp_path: Path, version: str, ids: set[str]) -> None:
    for root in (_npm(tmp_path / "npm", version), _image(tmp_path / "image", f"samanhappy/mcphub:{version}")):
        found = run_scan(project_root=root, rules=[MCPHUB_PIN]).findings
        assert [f.severity for f in found] == ([Severity.HIGH] if ids else [])
        assert {i for f in found for i in _IDS.findall(f.evidence)} == ids


def test_the_feed_finding_stands_down_for_mcphubs_rule(tmp_path: Path, feed: None) -> None:
    root = _npm(tmp_path / "p", "0.12.6")
    assert set(_by_feed(root)) == {PROXY_FILE, PROMPT_NAME}
    assert {f.rule_id for f in run_scan(project_root=root, rules=[KNOWN, MCPHUB_PIN]).findings} == {MCPHUB_PIN}


# ---- SGLang --------------------------------------------------------------------------------------


@pytest.mark.parametrize(("version", "expected"), [
    ("0.3.6", set()), ("0.4.0", {WEIGHTS}), ("0.5.7", {WEIGHTS}), ("0.5.8", {WEIGHTS, KEYS}),
    ("0.5.23", {WEIGHTS, KEYS}), ("1.0.0", set()),
])
def test_the_feed_reports_sglang(tmp_path: Path, feed: None, version: str, expected: set[str]) -> None:
    found = _by_feed(_write(tmp_path / "p", "requirements.txt", f"sglang=={version}\n"))
    assert {i for i in found if i in ROWS} == expected
    assert all(severities == {Severity.CRITICAL} for severities in found.values())  # one finding, GitHub's rating


# ---- fixtures and rules --------------------------------------------------------------------------


@pytest.mark.parametrize(("fixture", "expected"), [
    ("cve-2026-162819-artex", {ARTEX_PIN}), ("cve-2026-162655-mcphub", {MCPHUB_PIN}),
])
def test_fixtures_positive_and_negative(fixture: str, expected: set[str]) -> None:
    for side, rules in (("vulnerable", expected), ("negative", set())):
        found = run_scan(project_root=CVES / fixture / side, rules=[ARTEX_PIN, MCPHUB_PIN]).findings
        assert {f.rule_id for f in found} == rules, side


def test_each_record_is_cited_by_its_rule_alone() -> None:
    rules = {**PINNED, **JOINED}
    for cve in ROWS:
        assert [r.rule_id for r in RULES.values() if cve in r.cve_references] == ([rules[cve]] if cve in rules else []), cve
    assert MCPHUB_PIN in PIN_TABLE_FIXABLE and ARTEX_PIN not in PIN_TABLE_FIXABLE


def test_the_rows_of_the_pin_tables() -> None:
    records = ((PROXY_FILE, (0, 11, 11)), (SSO, (0, 12, 1)), (PROMPT_NAME, (0, 12, 6)))
    (npm,) = [p for p in mcp_cve_pins_2026_07._PINS if p.rule_id == MCPHUB_PIN]
    (hub,) = [p for p in container_image_pins._PINS if p.rule_id == MCPHUB_PIN]
    assert npm.records == hub.records == records and hub.cves == tuple(cve for cve, _start in records)
    assert (npm.introduced, npm.floor) == (hub.introduced, hub.floor) == ((0, 11, 11), (1, 3, 2))
    (artex,) = [p for p in container_image_pins._PINS if p.rule_id == ARTEX_PIN]
    assert (artex.introduced, artex.floor, artex.floating_affected) == ((0, 7, 2), (0, 7, 3), False)


# ---- the ledger and the watcher ------------------------------------------------------------------


_HEADING = re.compile(r"\n## 2026-12-31 \((?:unreleased|v\d+\.\d+\.\d+)\): 13 records, 10 filed as #1766 to #1770 and #1772 to #1776")
_IDS = re.compile(r"\bCVE-\d{4}-\d{4,}\b")


def _split() -> tuple[str, str]:
    """This section, and the ledger without it."""
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    end = text.index("\n## ", match.start() + 1)
    return text[match.start():end], text[:match.start()] + text[end:]


def _osv_http(url: str, payload: Any = None) -> Any:
    if payload is not None:
        return {"results": [{"vulns": [{"id": g, "modified": _osv(g)["modified"]} for g in OSV.values()]}
                            for _query in payload["queries"]]}
    return _osv(url.rstrip("/").rsplit("/", 1)[1])


def _dry_run(ledger: Path, state: Path) -> set[str]:
    """The ids the watcher would file with its cap lifted: NVD's by keyword, SGLang's by package."""
    spec = importlib.util.spec_from_file_location("cve_watcher_1231", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    w: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(w)
    w.MAX_NEW_PER_RUN = 100
    records = [{"cve": _nvd(cve)["cve"]} for cve in sorted(ROWS - set(OSV))]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None, fetcher=lambda _keyword: records,
        osv_source=lambda suppressed: w.osv_records(
            suppressed, packages=[("PyPI", "sglang")], http=_osv_http, scorer=lambda _cve: None,
            ghsa_scorer=lambda _ghsa: None, now=NOW),
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": records}], now=NOW),
        repo_source=lambda _suppressed: [])
    return {str(entry["id"]) for entry in found}


def test_the_watcher_files_these_only_without_the_section(tmp_path: Path) -> None:
    assert _dry_run(LEDGER, tmp_path / "with.json") == set()
    (tmp_path / "ledger.md").write_text(_split()[1], encoding="utf-8")
    assert _dry_run(tmp_path / "ledger.md", tmp_path / "without.json") == ROWS


def test_the_rows() -> None:
    section, rest = _split()
    rows = {line.split(" | ")[0][2:]: line for line in section.splitlines() if line.startswith("| CVE-")}
    assert set(rows) == ROWS == set(_IDS.findall(section)) and not ROWS & set(_IDS.findall(rest))
    for cve, row in rows.items():
        assert row.split(" | ")[1] == SCORES[cve], cve
        assert row.endswith(f"| {f'#{ISSUES[cve]}' if cve in ISSUES else 'not filed'} |"), cve
        assert (f"**New pin** `{ARTEX_PIN}`" if cve in PINNED else "**Joins** the SSO rule" if cve in JOINED
                else "Left to the advisory feed" if cve in FEED else "**Out of scope**") in row, cve
