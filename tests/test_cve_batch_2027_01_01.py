"""The 1 Jan 2027 ledger section, in CHANGELOG.cves.md: StarRocks' MCP server gets a pin; ripgrepy, the MCP
Registry's server and code-review-graph are left to the advisory feed, which now reads code-review-graph's own
advisories; JiuwenSwarm and Kensaku are out of scope, Postiz is not reported and Activepieces is deferred.

NVD's records are saved, unedited, under tests/fixtures/nvd_cna, and code-review-graph's advisories, trimmed,
under tests/fixtures/repo_advisories. Nothing here touches the network or the shipped feed.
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
from agent_audit_kit.scanners.known_vulns import evidence_ids
from _feed_parts import advisories

HERE = Path(__file__).parent
REPO = HERE.parent
CVES = HERE / "fixtures" / "cves"
LEDGER = REPO / "CHANGELOG.cves.md"
KNOWN = "AAK-KNOWN-VULN-001"
STARROCKS = "AAK-MCP-STARROCKS-CVE-2026-163493-001"
CHART, SOCKET = "CVE-2026-163493", "CVE-2026-163655"
RIPGREP, REGISTRY, VIEWER = "CVE-2026-163505", "CVE-2026-163682", "CVE-2026-163754"
KENSAKU, POSTIZ, DEFERRED = "CVE-2026-163758", "CVE-2027-1972", "CVE-2026-162743"
FEED = {RIPGREP, REGISTRY, VIEWER}
OUT_OF_SCOPE = {SOCKET, KENSAKU}
NVD_ROWS = {CHART, POSTIZ, *FEED, *OUT_OF_SCOPE}
ISSUES = {CHART: 1783, RIPGREP: 1784, SOCKET: 1785, REGISTRY: 1787, KENSAKU: 1788, VIEWER: 1789}
SCORES = {CHART: "7.5", SOCKET: "7.8", RIPGREP: "7.0", REGISTRY: "6.8", VIEWER: "5.3", KENSAKU: "5.5", POSTIZ: "5.4"}
GRAPH = "tirth8205/code-review-graph"
#: code-review-graph's advisories of 29 December: the score, the level the feed reports, and the first
#: release the advisory names, where it gives one. Every one but `PATH_READ` is fixed in 2.4.0.1.
PROBE, PROBE_CVE, PATH_READ = "GHSA-3crj-ppw3-9qcp", "CVE-2026-152889", "GHSA-7fw4-2xhw-8m89"
ADVISORIES = {
    PROBE: ("7.8", "high", "2.2.0"), "GHSA-3f7x-vxfm-4x9r": ("7.5", "high", None),
    "GHSA-5h3g-hqq9-42wf": ("7.0", "high", None), "GHSA-36pm-9j93-7h2m": ("5.5", "medium", "2.3.7"),
    PATH_READ: ("5.5", "medium", None), "GHSA-8g6f-57px-5772": ("5.3", "medium", "2.0.0"),
    "GHSA-788v-pfj2-w3m5": ("3.9", "low", "2.3.3"), "GHSA-chjm-935c-cx8p": ("3.1", "low", None),
}
IN_2_4_0 = set(ADVISORIES) - {PATH_READ}
NOW = datetime(2027, 1, 1, 6, tzinfo=timezone.utc)


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((HERE / "fixtures" / "nvd_cna" / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


@pytest.fixture
def feed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A bundled feed holding what NVD's records map to."""
    path = tmp_path / "feed" / "advisories.json"
    path.parent.mkdir()
    path.write_text(json.dumps({"generated_at": "2027-01-01T04:00:00Z", "source": "test", "entries": [],
                                "nvd": [e for cve in sorted(NVD_ROWS) for e in _entries(cve)],
                                "launch": [], "repo_advisories": []}), encoding="utf-8")
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", path)


def _write(root: Path, name: str, text: str) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return root


def _by_feed(root: Path) -> set[str]:
    return {i for f in run_scan(project_root=root, rules=[KNOWN]).findings for i in evidence_ids(f.evidence)}


def test_the_scores_are_the_records_own() -> None:
    for cve in NVD_ROWS:
        metrics = _nvd(cve)["cve"]["metrics"]["cvssMetricV31"]
        assert {float(m["cvssData"]["baseScore"]) for m in metrics} == {float(SCORES[cve])}, cve


@pytest.mark.parametrize(("requirement", "rule"), [
    ("mcp-server-starrocks==0.1.0", None), ("mcp-server-starrocks==0.1.2", STARROCKS),
    ("mcp-server-starrocks==0.1.3", STARROCKS),
    ("mcp-server-starrocks==0.4.0", STARROCKS), ("mcp-server-starrocks>=0.3", STARROCKS),
    ("mcp-server-starrocks==0.5.0", None), ("mcp-server-starrocks", None),
])
def test_the_pin(tmp_path: Path, requirement: str, rule: str | None) -> None:
    found = run_scan(project_root=_write(tmp_path, "requirements.txt", requirement + "\n"),
                     rules=[STARROCKS]).findings
    assert [(f.rule_id, f.severity) for f in found] == ([(rule, Severity.HIGH)] if rule else [])


def test_an_npm_package_of_the_same_name_is_not_reported(tmp_path: Path) -> None:
    root = _write(tmp_path, "package.json", json.dumps({"dependencies": {"mcp-server-starrocks": "0.4.0"}}))
    assert run_scan(project_root=root, rules=[STARROCKS]).findings == []


def test_a_uvx_launch_is_reported(tmp_path: Path) -> None:
    for version, rules in (("0.4.0", [STARROCKS]), ("0.5.0", [])):
        server = {"command": "uvx", "args": [f"mcp-server-starrocks=={version}"]}
        root = _write(tmp_path / version, ".mcp.json", json.dumps({"mcpServers": {"starrocks": server}}))
        assert [f.rule_id for f in run_scan(project_root=root, rules=[STARROCKS]).findings] == rules


@pytest.mark.parametrize(("name", "text", "expected"), [
    ("requirements.txt", "ripgrepy==2.2.0\n", {RIPGREP}), ("requirements.txt", "ripgrepy==2.3.0\n", set()),
    ("requirements.txt", "code-review-graph==1.9.9\n", set()),
    ("requirements.txt", "code-review-graph==2.4.0\n", {VIEWER}),
    ("requirements.txt", "code-review-graph==2.4.0.1\n", set()),
    ("requirements.txt", "mcp-server-starrocks==0.1.0\n", {CHART}),
    ("requirements.txt", "jiuwenswarm==0.2.3\nworkswarm==0.2.10\n", set()),  # the record names no PyPI package
    ("go.mod", "module example.invalid/x\n\nrequire github.com/modelcontextprotocol/registry v1.8.43\n", {REGISTRY}),
    ("go.mod", "module example.invalid/x\n\nrequire github.com/modelcontextprotocol/registry v1.8.44\n", set()),
])
def test_what_the_feed_reports(tmp_path: Path, feed: None, name: str, text: str, expected: set[str]) -> None:
    assert _by_feed(_write(tmp_path / "p", name, text)) == expected


def test_the_feed_finding_stands_down_for_starrocks_rule(tmp_path: Path, feed: None) -> None:
    root = _write(tmp_path / "p", "requirements.txt", "mcp-server-starrocks==0.4.0\n")
    assert _by_feed(root) == {CHART}
    assert {f.rule_id for f in run_scan(project_root=root, rules=[KNOWN, STARROCKS]).findings} == {STARROCKS}


def test_fixtures_positive_and_negative() -> None:
    for side, rules in (("vulnerable", {STARROCKS}), ("negative", set())):
        found = run_scan(project_root=CVES / "cve-2026-163493-starrocks" / side, rules=[STARROCKS]).findings
        assert {f.rule_id for f in found} == rules, side


def test_the_records_rules_cite() -> None:
    def cited(ident: str) -> list[str]:
        return [r.rule_id for r in RULES.values() if ident in (*r.cve_references, *r.incident_references)]

    assert cited(CHART) == [STARROCKS] and STARROCKS in PIN_TABLE_FIXABLE
    (graph_pin,) = cited(PATH_READ)
    assert graph_pin.startswith("AAK-MCP-CODEREVIEWGRAPH-")
    for ident in (NVD_ROWS - {CHART}) | IN_2_4_0 | {PROBE_CVE, DEFERRED}:
        assert cited(ident) == [], ident


# ---- code-review-graph's own advisories -----------------------------------------------------


def _page() -> list[dict[str, Any]]:
    page = HERE / "fixtures" / "repo_advisories" / "tirth8205_code-review-graph_2026-12-29.json"
    data: list[dict[str, Any]] = json.loads(page.read_text(encoding="utf-8"))
    return data


def test_the_advisories_are_the_eight_of_29_december() -> None:
    assert {a["ghsa_id"]: str(a["cvss_severities"]["cvss_v3"]["score"]) for a in _page()} == {
        ghsa: score for ghsa, (score, _level, _start) in ADVISORIES.items()}
    assert {a["published_at"][:10] for a in _page()} == {"2026-12-29"}
    assert {a["ghsa_id"]: a["cve_id"] for a in _page() if a["cve_id"]} == {PROBE: PROBE_CVE}


@pytest.fixture
def graph_feed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A bundled feed holding only the advisories, read through the reviewed source row."""
    rows = [e for a in _page() for e in advisory_feed.repo_advisory_entries(a, GRAPH, advisory_feed.load_repo_sources())]
    assert len(rows) == len(ADVISORIES)
    _write(tmp_path / "feed", "advisories.json", json.dumps({
        "generated_at": "2027-01-01T04:00:00Z", "source": "test", "entries": [], "nvd": [], "launch": [],
        "repo_advisories": rows}))
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", tmp_path / "feed" / "advisories.json")


def _levels(root: Path) -> dict[str, str]:
    """Each advisory AAK-KNOWN-VULN-001 names in a scan of `root`, by GHSA id, with its level. The
    finding names the one that has a CVE by it."""
    return {PROBE if ident == PROBE_CVE else ident: level.value
            for f in run_scan(project_root=root, rules=[KNOWN]).findings
            for text, level in advisories(f) for ident in evidence_ids(text)}


@pytest.mark.parametrize(("version", "named"), [
    ("1.9.9", {g for g, (_s, _l, start) in ADVISORIES.items() if start is None}),
    ("2.3.9", set(ADVISORIES)), ("2.4.0", IN_2_4_0), ("2.4.0.1", set()), ("2.4.1", set()),
])
def test_what_the_repositorys_advisories_report(tmp_path: Path, graph_feed: None, version: str, named: set[str]) -> None:
    root = _write(tmp_path / "p", "requirements.txt", f"code-review-graph=={version}\n")
    assert _levels(root) == {ghsa: ADVISORIES[ghsa][1] for ghsa in named}
    worst = {f.severity for f in run_scan(project_root=root, rules=[KNOWN]).findings}
    assert worst == ({Severity.HIGH} if named else set())


@pytest.mark.parametrize("ghsa", [g for g, (_s, _l, start) in ADVISORIES.items() if start])
def test_an_advisory_that_names_a_first_release_starts_there(tmp_path: Path, graph_feed: None, ghsa: str) -> None:
    start = ADVISORIES[ghsa][2]
    assert start is not None
    major, minor, patch = (int(n) for n in start.split("."))
    before = f"{major}.{minor}.{patch - 1}" if patch else f"{major}.{minor - 1}.9" if minor else f"{major - 1}.9.9"
    for version, named in ((start, True), (before, False)):
        root = _write(tmp_path / version, "requirements.txt", f"code-review-graph=={version}\n")
        assert (ghsa in _levels(root)) is named, version


# ---- the watcher and the ledger -------------------------------------------------------------


_HEADING = re.compile(r"\n## 2027-01-01 \((?:unreleased|v\d+\.\d+\.\d+)\): 16 records, 7 filed as #1782 to #1785 and #1787 to #1789")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")
NAMED = {*NVD_ROWS, DEFERRED, *ADVISORIES, PROBE_CVE}


def _split() -> tuple[str, str]:
    """This section, and the ledger without it."""
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    end = text.index("\n## ", match.start() + 1)
    return text[match.start():end], text[:match.start()] + text[end:]


def _http(url: str, _token: str) -> object:
    return _page() if f"/repos/{GRAPH}/" in url else []


def _dry_run(ledger: Path, state: Path) -> set[str]:
    """The ids the watcher would file with its cap lifted."""
    spec = importlib.util.spec_from_file_location("cve_watcher_0101", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    w: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(w)
    w.MAX_NEW_PER_RUN = 100
    records = [{"cve": _nvd(cve)["cve"]} for cve in sorted({*NVD_ROWS, DEFERRED})]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None, fetcher=lambda _keyword: records,
        osv_source=lambda _suppressed: [],
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": records}], now=NOW),
        repo_source=lambda suppressed: w.repo_advisory_records(suppressed, http=_http, token="t", now=NOW))
    return {str(entry["id"]) for entry in found}


def test_the_watcher_files_these_only_without_the_section(tmp_path: Path) -> None:
    assert _dry_run(LEDGER, tmp_path / "with.json") == set()
    (tmp_path / "ledger.md").write_text(_split()[1], encoding="utf-8")
    assert _dry_run(tmp_path / "ledger.md", tmp_path / "without.json") == NAMED - {PROBE}  # filed by its CVE id


def test_the_rows() -> None:
    section, rest = _split()
    rows = {m.group(1): line for line in section.splitlines() if (m := re.match(r"\| ((?:CVE|GHSA)-[\w-]+)", line))}
    assert set(rows) == NAMED - {DEFERRED, PROBE}
    assert set(_IDS.findall(section)) == NAMED and not NAMED & set(_IDS.findall(rest))
    for cve in NVD_ROWS:
        assert rows[cve].split(" | ")[1] == SCORES[cve], cve
        assert rows[cve].endswith(f"| #{ISSUES[cve]} |" if cve in ISSUES else "| not filed |"), cve
        assert ("**New pin**" if cve == CHART else "**Advisory feed**" if cve in FEED else
                "**Not reported**" if cve == POSTIZ else "**Out of scope**") in rows[cve], cve
    for ghsa, (score, level, start) in ADVISORIES.items():
        row = rows[PROBE_CVE if ghsa == PROBE else ghsa]
        assert row.split(" | ")[1] == score and row.endswith("| not filed |"), ghsa
        said = "**Joins**" if ghsa == PATH_READ else (
            f"AAK-KNOWN-VULN-001 at {level.upper()} {f'from {start} ' if start else ''}below 2.4.0.1;")
        assert said in row, ghsa


def test_the_deferred_record_has_a_target_date_and_no_row() -> None:
    """A row would count the record as answered on the CVE latency page."""
    section, _rest = _split()
    assert f"### {DEFERRED} (#1782): deferred 2026-12-31 (target 2027-01-15)" in section
    assert f"| {DEFERRED}" not in section
