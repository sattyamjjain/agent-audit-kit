"""The 27 Dec 2026 ledger section, in CHANGELOG.cves.md: zereight/gitlab-mcp's three advisories of 26 December
(#1683 to #1685), left to the advisory feed, and EMCP Tools (CVE-2026-160407, #1686), out of scope.

The advisories are saved, trimmed, under tests/fixtures/repo_advisories and NVD's record unedited under
tests/fixtures/nvd_cna. Nothing here touches the network or the shipped feed.
"""

from __future__ import annotations

import importlib.util
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from _feed_parts import advisories
from agent_audit_kit import advisory_feed, nvd_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Severity
from agent_audit_kit.scanners.known_vulns import evidence_ids

HERE = Path(__file__).parent
REPO = HERE.parent
LEDGER = REPO / "CHANGELOG.cves.md"
NOW = datetime(2026, 12, 27, 5, 0, tzinfo=timezone.utc)
KNOWN = "AAK-KNOWN-VULN-001"
PIN = "AAK-MCP-GITLAB-ZEREIGHT-CVE-2026-140426-001"
GITLAB = "@zereight/mcp-gitlab"
GITLAB_REPO = "zereight/gitlab-mcp"
ORBIT, SSE, MASKING = "GHSA-444j-hx6f-vvpw", "GHSA-868c-626m-7m44", "GHSA-xrcw-3r8w-r7x9"
EMCP = "CVE-2026-160407"
ISSUES = {ORBIT: "#1683", SSE: "#1684", MASKING: "#1685", EMCP: "#1686"}


def _page() -> list[dict[str, Any]]:
    path = HERE / "fixtures" / "repo_advisories" / "zereight_gitlab-mcp_2026-12-26.json"
    data: list[dict[str, Any]] = json.loads(path.read_text(encoding="utf-8"))
    return data


def _emcp() -> dict[str, Any]:
    text = (HERE / "fixtures" / "nvd_cna" / f"{EMCP}.json").read_text(encoding="utf-8")
    (vuln,) = json.loads(text)["vulnerabilities"]
    return vuln


# ---- zereight/gitlab-mcp ----------------------------------------------------------------------


@pytest.fixture
def gitlab_feed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A bundled feed holding only what the repository's row reads from the saved advisories."""
    rows = advisory_feed.load_repo_sources()
    entries = [e for a in _page() for e in advisory_feed.repo_advisory_entries(a, GITLAB_REPO, rows)]
    path = tmp_path / "feed" / "advisories.json"
    path.parent.mkdir()
    path.write_text(json.dumps({"generated_at": "2026-12-27T05:00:00Z", "source": "test", "entries": [],
                                "nvd": [], "launch": [], "repo_advisories": entries}), encoding="utf-8")
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", path)


def test_the_advisories() -> None:
    assert {a["ghsa_id"]: (a["cve_id"], a["severity"], a["cvss_severities"]["cvss_v3"]["score"],
                           a["vulnerabilities"][0]["vulnerable_version_range"],
                           a["vulnerabilities"][0]["patched_versions"]) for a in _page()} == {
        SSE: (None, "medium", 6.8, ">= 2.1.30, <= 3.5.2", "3.5.3"),
        ORBIT: (None, "medium", 4.3, ">= 2.1.60, <= 3.5.2", "3.5.3"),
        MASKING: (None, "low", 3.3, ">= 2.1.69, <= 3.5.2", "3.5.3"),
    }


@pytest.mark.parametrize(("version", "named", "level"), [
    ("2.1.29", set(), None),
    ("2.1.30", {SSE}, Severity.MEDIUM),
    ("2.1.59", {SSE}, Severity.MEDIUM),
    ("2.1.60", {SSE, ORBIT}, Severity.MEDIUM),
    ("2.1.68", {SSE, ORBIT}, Severity.MEDIUM),
    ("2.1.69", {SSE, ORBIT, MASKING}, Severity.MEDIUM),
    ("3.5.2", {SSE, ORBIT, MASKING}, Severity.MEDIUM),
    ("3.5.3", set(), None),
])
def test_each_range_s_lowest_and_highest_release(
        tmp_path: Path, gitlab_feed: None, version: str, named: set[str], level: Severity | None) -> None:
    """One finding names every advisory that lists the release, at the highest of their levels, so the LOW one
    shows inside a MEDIUM finding."""
    root = tmp_path / "p"
    root.mkdir()
    (root / "package.json").write_text(
        json.dumps({"name": "demo", "version": "1.0.0", "dependencies": {GITLAB: version}}), encoding="utf-8")
    findings = run_scan(project_root=root, rules=[KNOWN]).findings
    assert {i for f in findings for i in evidence_ids(f.evidence)} == named
    assert [f.severity for f in findings] == ([level] if level else [])
    levels = {i: lv for f in findings for text, lv in advisories(f) for i in evidence_ids(text)}
    if MASKING in named:
        assert levels[MASKING] is Severity.LOW


def test_the_pin_keeps_its_own_record_s_floor(tmp_path: Path) -> None:
    """3.0.0 fixes the pin's own flaw, the CI/CD catalog tools; these three are other flaws."""
    for version, fires in (("2.1.69", True), ("3.0.0", False), ("3.5.2", False)):
        root = tmp_path / version
        root.mkdir()
        (root / "package.json").write_text(
            json.dumps({"name": "demo", "version": "1.0.0", "dependencies": {GITLAB: version}}), encoding="utf-8")
        assert bool(run_scan(project_root=root, rules=[PIN]).findings) is fires, version


# ---- EMCP Tools ---------------------------------------------------------------------------------


def test_emcp_names_no_registry_package() -> None:
    packages = [d.get("packageURL") for a in _emcp()["cve"]["affected"] for d in a["affectedData"]]
    assert packages == ["pkg:github/msrbuilds/elementor-mcp", None]
    entries = nvd_feed.record_entries(_emcp(), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                      nvd_feed.load_launch_map())
    assert nvd_feed.merged(entries) == []


# ---- the ledger and the watcher -------------------------------------------------------------------


_HEADING = re.compile(r"\n## 2026-12-27 \((?:unreleased|v\d+\.\d+\.\d+)\): 4 records")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")


def _split() -> tuple[str, str]:
    """This section, and the ledger without it."""
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    end = text.index("\n## ", match.start() + 1)
    return text[match.start():end], text[:match.start()] + text[end:]


def _load(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(f"{name}_1227", REPO / "scripts" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _dry_run(ledger: Path, state: Path) -> dict[str, str]:
    w = _load("cve_watcher")
    w.MAX_NEW_PER_RUN = 100
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: [{"cve": _emcp()["cve"]}],
        osv_source=lambda _suppressed: [],
        nvd_source=lambda _suppressed: [],
        repo_source=lambda suppressed: w.repo_advisory_records(
            suppressed, sources=[s for s in w.advisory_feed.load_repo_sources() if s.repo == GITLAB_REPO],
            http=lambda _url, _token: _page(), token="t", window_hours=168, now=NOW),
    )
    return {str(entry["id"]): str(entry.get("title", "")) for entry in found}


def test_the_watcher_files_these_only_without_the_section(tmp_path: Path) -> None:
    assert _dry_run(LEDGER, tmp_path / "with.json") == {}
    (tmp_path / "ledger.md").write_text(_split()[1], encoding="utf-8")
    found = _dry_run(tmp_path / "ledger.md", tmp_path / "without.json")
    assert set(found) == set(ISSUES)
    assert {i for i, title in found.items() if "pin floor stale" in title} == {ORBIT, SSE, MASKING}


def test_the_rows() -> None:
    section, rest = _split()
    rows = {line.split(" | ")[0][2:]: line for line in section.splitlines() if line.startswith(("| CVE-", "| GHSA-"))}
    assert set(rows) == set(ISSUES) and not set(ISSUES) & set(_IDS.findall(rest))
    for ident, issue in ISSUES.items():
        assert rows[ident].endswith(f"| {issue} |"), ident
        assert ("**Out of scope**" if ident == EMCP else "**Advisory feed**") in rows[ident], ident
