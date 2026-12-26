"""The 26 Dec 2026 (e) ledger section, in CHANGELOG.cves.md, and its one new rule.

toolbox-core's shared Google ID token cache (CVE-2026-19202), a record of 22 September the
watcher never filed, and the MCP Inspector's two advisories of 26 December (#1673, #1674).
NVD's record is saved unedited under tests/fixtures/nvd_cna and the advisories, trimmed, under
tests/fixtures/repo_advisories. Nothing here touches the network or the shipped feed.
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
LEDGER = REPO / "CHANGELOG.cves.md"
NOW = datetime(2026, 12, 26, 14, 0, tzinfo=timezone.utc)
KNOWN = "AAK-KNOWN-VULN-001"
TOOLBOX = "CVE-2026-19202"
PIN = "AAK-MCP-TOOLBOXCORE-CVE-2026-19202-001"
FOCUS, GUARD = "GHSA-xxr8-v7rm-cqp9", "GHSA-2qr3-gwqx-23xc"
INSPECTOR = "@modelcontextprotocol/inspector"
INSPECTOR_REPO = "modelcontextprotocol/inspector"
ISSUES = {FOCUS: "#1674", GUARD: "#1673", TOOLBOX: "not filed"}


def _nvd() -> dict[str, Any]:
    text = (HERE / "fixtures" / "nvd_cna" / f"{TOOLBOX}.json").read_text(encoding="utf-8")
    (vuln,) = json.loads(text)["vulnerabilities"]
    return vuln


def _page() -> list[dict[str, Any]]:
    path = HERE / "fixtures" / "repo_advisories" / "modelcontextprotocol_inspector_2026-12-26.json"
    data: list[dict[str, Any]] = json.loads(path.read_text(encoding="utf-8"))
    return data


def _write(root: Path, name: str, text: str) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return root


def _fires(root: Path) -> bool:
    return any(f.rule_id == PIN for f in run_scan(project_root=root, rules=[PIN]).findings)


# ---- toolbox-core ---------------------------------------------------------------------------


def test_the_record_ends_at_1_1_0_inclusive() -> None:
    """`lessThanOrEqual`: 1.1.0 is affected, so the floor is the next release, 1.2.0."""
    cve = _nvd()["cve"]
    (affected,) = cve["affected"]
    (data,) = affected["affectedData"]
    (version,) = data["versions"]
    assert (data["product"], version["version"], version["lessThanOrEqual"]) == ("mcp-toolbox-sdk-python", "0", "1.1.0")
    (metric,) = cve["metrics"]["cvssMetricV40"]
    assert metric["cvssData"]["baseScore"] == 9.1 and not {"cvssMetricV30", "cvssMetricV31"} & set(cve["metrics"])
    assert "toolbox-core package" in cve["descriptions"][0]["value"]


def test_the_rule() -> None:
    rule = RULES[PIN]
    assert rule.severity is Severity.CRITICAL and rule.cve_references == [TOOLBOX]
    assert PIN in PIN_TABLE_FIXABLE


@pytest.mark.parametrize(("line", "fires"), [
    ("toolbox-core==0.3.0", False),
    ("toolbox-core==0.4.0", True),
    ("toolbox-core==1.0.0", True),
    ("toolbox-core==1.1.0", True),
    ("toolbox_core==1.1.0", True),
    ("toolbox-core>=1.0,<2", True),
    ("toolbox-core==1.2.0", False),
    ("toolbox-core>=1.2.0", False),
    ("toolbox-core==1.4.1", False),
    ("toolbox-core", False),
    ("toolbox-core-extras==1.1.0", False),
])
def test_toolbox_core_requirements(tmp_path: Path, line: str, fires: bool) -> None:
    assert _fires(_write(tmp_path / "p", "requirements.txt", line + "\n")) is fires


def test_a_lockfile_copy_and_the_npm_name(tmp_path: Path) -> None:
    lock = '[[package]]\nname = "toolbox-core"\nversion = "1.1.0"\n'
    assert _fires(_write(tmp_path / "uv", "uv.lock", "version = 1\n\n" + lock))
    npm = json.dumps({"name": "demo", "version": "1.0.0", "dependencies": {"toolbox-core": "1.1.0"}})
    assert not _fires(_write(tmp_path / "npm", "package.json", npm))


@pytest.mark.parametrize(("side", "fires"), [("vulnerable", True), ("negative", False)])
def test_the_fixtures(side: str, fires: bool) -> None:
    assert _fires(HERE / "fixtures" / "cves" / "cve-2026-19202-toolbox-core" / side) is fires


def test_aak_update_adds_nothing_for_it() -> None:
    entries = nvd_feed.record_entries(_nvd(), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                      nvd_feed.load_launch_map())
    assert nvd_feed.merged(entries) == []


# ---- the Inspector's advisories -------------------------------------------------------------


@pytest.fixture
def inspector_feed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A bundled feed holding only what the Inspector's row reads from the saved advisories."""
    rows = advisory_feed.load_repo_sources()
    entries = [e for a in _page() for e in advisory_feed.repo_advisory_entries(a, INSPECTOR_REPO, rows)]
    path = tmp_path / "feed" / "advisories.json"
    path.parent.mkdir()
    path.write_text(json.dumps({"generated_at": "2026-12-26T14:00:00Z", "source": "test", "entries": [],
                                "nvd": [], "launch": [], "repo_advisories": entries}), encoding="utf-8")
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", path)


@pytest.mark.parametrize(("version", "named"), [
    ("1.0.9", True), ("1.0.10", False), ("2.0.0", True), ("2.20.0", True), ("2.21.0", False),
])
def test_the_inspector_advisories(tmp_path: Path, inspector_feed: None, version: str, named: bool) -> None:
    text = json.dumps({"name": "demo", "version": "1.0.0", "dependencies": {INSPECTOR: version}})
    findings = [f for f in run_scan(project_root=_write(tmp_path / "p", "package.json", text), rules=[KNOWN]).findings
                if f.rule_id == KNOWN]
    assert {i for f in findings for i in evidence_ids(f.evidence)} == ({FOCUS, GUARD} if named else set())
    if named:
        assert max(f.severity for f in findings) is Severity.MEDIUM


def test_the_labels() -> None:
    assert {a["ghsa_id"]: (a["severity"], a["cve_id"]) for a in _page()} == {FOCUS: ("medium", None), GUARD: ("low", None)}


# ---- the ledger and the watcher -------------------------------------------------------------


_HEADING = re.compile(r"\n## 2026-12-26 \((?:e, unreleased|v\d+\.\d+\.\d+(?:, e)?)\): 3 records, 2 filed as #1673 and #1674")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")


def _split() -> tuple[str, str]:
    """This section, and the ledger without it."""
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    end = text.index("\n## ", match.start() + 1)
    return text[match.start():end], text[:match.start()] + text[end:]


def _load(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(f"{name}_toolbox_core", REPO / "scripts" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _dry_run(ledger: Path, state: Path) -> dict[str, str]:
    w = _load("cve_watcher")
    w.MAX_NEW_PER_RUN = 100
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: [{"cve": _nvd()["cve"]}],
        osv_source=lambda _suppressed: [],
        nvd_source=lambda _suppressed: [],
        repo_source=lambda suppressed: w.repo_advisory_records(
            suppressed, sources=[s for s in w.advisory_feed.load_repo_sources() if s.repo == INSPECTOR_REPO],
            http=lambda _url, _token: _page(), token="t", window_hours=168, now=NOW),
    )
    return {str(entry["id"]): str(entry.get("title", "")) for entry in found}


def test_the_watcher_files_these_only_without_the_section(tmp_path: Path) -> None:
    assert _dry_run(LEDGER, tmp_path / "with.json") == {}
    (tmp_path / "ledger.md").write_text(_split()[1], encoding="utf-8")
    found = _dry_run(tmp_path / "ledger.md", tmp_path / "without.json")
    assert set(found) == set(ISSUES)
    assert not [title for title in found.values() if "pin floor stale" in title]


def test_the_rows() -> None:
    section, rest = _split()
    rows = {line.split(" | ")[0][2:]: line for line in section.splitlines() if line.startswith(("| CVE-", "| GHSA-"))}
    assert set(rows) == set(ISSUES) == set(_IDS.findall(section))
    assert not set(ISSUES) & set(_IDS.findall(rest))
    for ident, issue in ISSUES.items():
        assert rows[ident].endswith(f"| {issue} |"), ident
        assert ("**New pin**" in rows[ident]) is (ident == TOOLBOX), ident


def test_the_latency_page_reads_the_row() -> None:
    shipped, out_of_scope = _load("cve_latency").parse_ledger(LEDGER.read_text(encoding="utf-8"))
    assert shipped[TOOLBOX][0].isoformat() == "2026-12-26" and TOOLBOX not in out_of_scope
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    assert published[TOOLBOX] == _nvd()["cve"]["published"]
