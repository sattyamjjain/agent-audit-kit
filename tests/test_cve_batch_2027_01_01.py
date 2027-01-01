"""The 1 Jan 2027 ledger section, in CHANGELOG.cves.md: StarRocks' MCP server and JiuwenSwarm's sandbox
service get a pin each; ripgrepy, the MCP Registry's server and code-review-graph's graph viewer are left to
the advisory feed, and Kensaku is out of scope.

NVD's records are saved, unedited, under tests/fixtures/nvd_cna. Nothing here touches the network or the
shipped feed.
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

HERE = Path(__file__).parent
REPO = HERE.parent
CVES = HERE / "fixtures" / "cves"
LEDGER = REPO / "CHANGELOG.cves.md"
KNOWN = "AAK-KNOWN-VULN-001"
CHART, SOCKET = "CVE-2026-163493", "CVE-2026-163655"
RIPGREP, REGISTRY, VIEWER = "CVE-2026-163505", "CVE-2026-163682", "CVE-2026-163754"
STARROCKS, JIUWEN = "AAK-MCP-STARROCKS-CVE-2026-163493-001", "AAK-JIUWENSWARM-CVE-2026-163655-001"
PINNED = {CHART: STARROCKS, SOCKET: JIUWEN}
FEED = {RIPGREP, REGISTRY, VIEWER}
KENSAKU = "CVE-2026-163758"
ROWS = {*PINNED, *FEED, KENSAKU}
ISSUES = {CHART: 1783, RIPGREP: 1784, SOCKET: 1785, REGISTRY: 1787, KENSAKU: 1788, VIEWER: 1789}
SCORES = {CHART: "7.5", SOCKET: "7.8", RIPGREP: "7.0", REGISTRY: "6.8", VIEWER: "5.3", KENSAKU: "5.5"}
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
                                "nvd": [e for cve in sorted(ROWS) for e in _entries(cve)],
                                "launch": [], "repo_advisories": []}), encoding="utf-8")
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", path)


def _write(root: Path, name: str, text: str) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return root


def _by_feed(root: Path) -> set[str]:
    return {i for f in run_scan(project_root=root, rules=[KNOWN]).findings for i in evidence_ids(f.evidence)}


def test_the_scores_are_the_records_own() -> None:
    for cve in ROWS:
        metrics = _nvd(cve)["cve"]["metrics"]["cvssMetricV31"]
        assert {float(m["cvssData"]["baseScore"]) for m in metrics} == {float(SCORES[cve])}, cve


@pytest.mark.parametrize(("requirement", "rule"), [
    ("mcp-server-starrocks==0.1.0", None), ("mcp-server-starrocks==0.1.2", STARROCKS),
    ("mcp-server-starrocks==0.4.0", STARROCKS), ("mcp-server-starrocks>=0.3", STARROCKS),
    ("mcp-server-starrocks==0.5.0", None), ("mcp-server-starrocks", None),
    ("jiuwenswarm==0.2.0", None), ("jiuwenswarm==0.2.1b1", JIUWEN), ("jiuwenswarm==0.2.3", JIUWEN),
    ("jiuwenswarm==0.2.4b3.post2", JIUWEN), ("jiuwenswarm", None),
    ("jiuwenswarm==0.2.4b3.post3", JIUWEN),  # a stated limitation: its wheel holds no JiuwenBox
    ("workswarm==0.2.5", JIUWEN), ("workswarm==0.2.7b1", JIUWEN), ("workswarm==0.2.10", JIUWEN),
    ("workswarm==0.2.11", None), ("workswarm", None),
])
def test_the_pins(tmp_path: Path, requirement: str, rule: str | None) -> None:
    found = run_scan(project_root=_write(tmp_path, "requirements.txt", requirement + "\n"),
                     rules=[STARROCKS, JIUWEN]).findings
    assert [(f.rule_id, f.severity) for f in found] == ([(rule, Severity.HIGH)] if rule else [])


def test_an_npm_package_of_the_same_name_is_not_reported(tmp_path: Path) -> None:
    names = {"mcp-server-starrocks": "0.4.0", "jiuwenswarm": "0.2.3", "workswarm": "0.2.10"}
    root = _write(tmp_path, "package.json", json.dumps({"dependencies": names}))
    assert run_scan(project_root=root, rules=[STARROCKS, JIUWEN]).findings == []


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
    ("requirements.txt", "jiuwenswarm==0.2.3\n", set()),  # the record names no PyPI package
    ("go.mod", "module example.invalid/x\n\nrequire github.com/modelcontextprotocol/registry v1.8.43\n", {REGISTRY}),
    ("go.mod", "module example.invalid/x\n\nrequire github.com/modelcontextprotocol/registry v1.8.44\n", set()),
])
def test_what_the_feed_reports(tmp_path: Path, feed: None, name: str, text: str, expected: set[str]) -> None:
    assert _by_feed(_write(tmp_path / "p", name, text)) == expected


def test_the_feed_finding_stands_down_for_starrocks_rule(tmp_path: Path, feed: None) -> None:
    root = _write(tmp_path / "p", "requirements.txt", "mcp-server-starrocks==0.4.0\n")
    assert _by_feed(root) == {CHART}
    assert {f.rule_id for f in run_scan(project_root=root, rules=[KNOWN, STARROCKS]).findings} == {STARROCKS}


@pytest.mark.parametrize(("fixture", "expected"), [
    ("cve-2026-163493-starrocks", {STARROCKS}), ("cve-2026-163655-jiuwenswarm", {JIUWEN}),
])
def test_fixtures_positive_and_negative(fixture: str, expected: set[str]) -> None:
    for side, rules in (("vulnerable", expected), ("negative", set())):
        found = run_scan(project_root=CVES / fixture / side, rules=[STARROCKS, JIUWEN]).findings
        assert {f.rule_id for f in found} == rules, side


def test_each_record_is_cited_by_its_rule_alone() -> None:
    for cve in ROWS:
        assert [r.rule_id for r in RULES.values() if cve in r.cve_references] == ([PINNED[cve]] if cve in PINNED else []), cve
    assert STARROCKS in PIN_TABLE_FIXABLE and JIUWEN not in PIN_TABLE_FIXABLE  # jiuwenswarm has no fixed release


_HEADING = re.compile(r"\n## 2027-01-01 \((?:unreleased|v\d+\.\d+\.\d+)\): 6 records, filed as #1783 to #1785 and #1787 to #1789")
_IDS = re.compile(r"\bCVE-\d{4}-\d{4,}\b")


def _split() -> tuple[str, str]:
    """This section, and the ledger without it."""
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    end = text.index("\n## ", match.start() + 1)
    return text[match.start():end], text[:match.start()] + text[end:]


def _dry_run(ledger: Path, state: Path) -> set[str]:
    """The ids the watcher would file with its cap lifted."""
    spec = importlib.util.spec_from_file_location("cve_watcher_0101", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    w: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(w)
    w.MAX_NEW_PER_RUN = 100
    records = [{"cve": _nvd(cve)["cve"]} for cve in sorted(ROWS)]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None, fetcher=lambda _keyword: records,
        osv_source=lambda _suppressed: [],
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
        assert row.endswith(f"| #{ISSUES[cve]} |"), cve
        assert (f"**New pin** `{PINNED[cve]}`" if cve in PINNED else "Left to the advisory feed" if cve in FEED
                else "**Out of scope**") in row, cve
