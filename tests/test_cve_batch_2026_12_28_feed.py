"""The second 28 Dec 2026 ledger section, in CHANGELOG.cves.md: Vibe Kanban's and Jupyter MCP Server's own
advisories, which the two new repository rows read, and `aegra-cli` (CVE-2026-160625), all left to the
advisory feed.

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
NOW = datetime(2026, 12, 28, 13, 0, tzinfo=timezone.utc)
KNOWN = "AAK-KNOWN-VULN-001"
VIBE, JUPYTER = "vibe-kanban", "jupyter-mcp-server"
PAGES = {"BloopAI/vibe-kanban": "BloopAI_vibe-kanban", "datalayer/jupyter-mcp-server": "datalayer_jupyter-mcp-server"}
# Vibe Kanban: the five fixed in 0.1.48, and the two fixed in 0.1.47.
OAUTH, PREVIEW, RELAYED, SCRIPT, GIT = (
    "GHSA-xjpw-fvhj-34hg", "GHSA-r5v8-r4wp-gwfc", "GHSA-wqwj-87v4-mgm2", "GHSA-x6h4-4gmc-prwv", "GHSA-4w59-4jrc-cmf3")
UNSIGNED, REBIND = "GHSA-rrhv-24wq-6q5j", "GHSA-6x2m-grfc-8m6f"
# Jupyter MCP Server: the four with no CVE id.
LOOPBACK, NOTEBOOK, LISTENER, CORS = (
    "GHSA-7mw6-qj8c-mjw2", "GHSA-wm9g-55r6-qgxx", "GHSA-ww23-6c43-m7qh", "GHSA-26gq-g6jf-8hvv")
AEGRA = "CVE-2026-160625"
FIVE = {OAUTH, PREVIEW, RELAYED, SCRIPT, GIT}
ROWS = {*FIVE, UNSIGNED, LOOPBACK, NOTEBOOK, LISTENER, CORS, AEGRA}
VIBE_PIN, JUPYTER_PIN = "AAK-VIBEKANBAN-CVE-2026-160695-001", "AAK-MCP-JUPYTER-CVE-2026-160650-001"


def _page(repo: str) -> list[dict[str, Any]]:
    path = HERE / "fixtures" / "repo_advisories" / f"{PAGES[repo]}.json"
    data: list[dict[str, Any]] = json.loads(path.read_text(encoding="utf-8"))
    return data


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((HERE / "fixtures" / "nvd_cna" / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


@pytest.fixture
def feed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A bundled feed holding what the two rows and NVD's records give: `aegra-cli`'s, and those of the two pins."""
    rows = advisory_feed.load_repo_sources()
    own = [e for repo in PAGES for a in _page(repo) for e in advisory_feed.repo_advisory_entries(a, repo, rows)]
    nvd = [e for cve in (AEGRA, "CVE-2026-160695", "CVE-2026-160650") for e in _entries(cve)]
    path = tmp_path / "feed" / "advisories.json"
    path.parent.mkdir()
    path.write_text(json.dumps({"generated_at": "2026-12-28T13:00:00Z", "source": "test", "entries": [],
                                "nvd": nvd, "launch": [], "repo_advisories": own}), encoding="utf-8")
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", path)


def _project(root: Path, name: str, version: str) -> Path:
    root.mkdir(parents=True)
    if name == VIBE:
        (root / "package.json").write_text(
            json.dumps({"name": "demo", "version": "1.0.0", "dependencies": {name: version}}), encoding="utf-8")
    else:
        (root / "requirements.txt").write_text(f"{name}=={version}\n", encoding="utf-8")
    return root


# ---- the feed -----------------------------------------------------------------------------------


@pytest.mark.parametrize(("name", "version", "named", "level"), [
    (VIBE, "0.0.1", FIVE, Severity.CRITICAL),
    (VIBE, "0.1.19", FIVE, Severity.CRITICAL),
    (VIBE, "0.1.21", FIVE | {UNSIGNED}, Severity.CRITICAL),
    (VIBE, "0.1.46", FIVE | {UNSIGNED}, Severity.CRITICAL),
    (VIBE, "0.1.47", FIVE, Severity.CRITICAL),
    (VIBE, "0.1.48", set(), None),
    (JUPYTER, "2.1.3", {LOOPBACK, NOTEBOOK, LISTENER, CORS}, Severity.HIGH),
    (JUPYTER, "2.2.2", {LOOPBACK, NOTEBOOK, LISTENER, CORS}, Severity.HIGH),
    (JUPYTER, "2.2.3", {LOOPBACK, NOTEBOOK}, Severity.HIGH),
    (JUPYTER, "2.2.6", {LOOPBACK, NOTEBOOK}, Severity.HIGH),
    (JUPYTER, "2.2.7", set(), None),
    ("aegra-cli", "0.1.0", {AEGRA}, Severity.HIGH),
    ("aegra-cli", "0.14.0", {AEGRA}, Severity.HIGH),
    ("aegra-cli", "0.14.1", set(), None),
])
def test_each_range_s_lowest_and_highest_release(
        tmp_path: Path, feed: None, name: str, version: str, named: set[str], level: Severity | None) -> None:
    """One finding names every advisory that lists the release, at the highest of their levels."""
    findings = run_scan(project_root=_project(tmp_path / "p", name, version), rules=[KNOWN]).findings
    assert {i for f in findings for i in evidence_ids(f.evidence)} & ROWS == named
    assert [f.severity for f in findings] == ([level] if level else [])
    levels = {i: lv for f in findings for text, lv in advisories(f) for i in evidence_ids(text)}
    for low in {LISTENER, CORS} & named:
        assert levels[low] is Severity.LOW


@pytest.mark.parametrize(("name", "version", "pin", "own"), [
    (VIBE, "0.1.46", VIBE_PIN, "CVE-2026-160695"),
    (JUPYTER, "2.2.5", JUPYTER_PIN, "CVE-2026-160650"),
])
def test_the_pin_and_the_feed_side_by_side(
        tmp_path: Path, feed: None, name: str, version: str, pin: str, own: str) -> None:
    """The pin answers its own CVE, and the feed's one finding names the others without repeating it."""
    findings = run_scan(project_root=_project(tmp_path / "p", name, version), rules=[KNOWN, pin]).findings
    assert sorted(f.rule_id for f in findings) == sorted([KNOWN, pin])
    (known,) = [f for f in findings if f.rule_id == KNOWN]
    assert own not in evidence_ids(known.evidence)


# ---- the ledger and the watcher -------------------------------------------------------------------


_HEADING = re.compile(r"\n## 2026-12-28 \((?:b, unreleased|v\d+\.\d+\.\d+, b)\): 11 records")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")


def _split() -> tuple[str, str]:
    """This section, and the ledger without it."""
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    end = text.index("\n## ", match.start() + 1)
    return text[match.start():end], text[:match.start()] + text[end:]


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_1228b", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _dry_run(ledger: Path, state: Path) -> set[str]:
    """What the watcher would file with a window wide enough for every saved advisory."""
    w = _watcher()
    w.MAX_NEW_PER_RUN = 100
    pages = {f"/repos/{repo}/".lower(): _page(repo) for repo in PAGES}
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: [{"cve": _nvd(AEGRA)["cve"]}],
        osv_source=lambda _suppressed: [],
        nvd_source=lambda _suppressed: [],
        repo_source=lambda suppressed: w.repo_advisory_records(
            suppressed, sources=[s for s in w.advisory_feed.load_repo_sources() if s.repo in PAGES],
            http=lambda url, _token: next(page for part, page in pages.items() if part in url.lower()),
            token="t", window_hours=24 * 200, now=NOW),
    )
    return {str(entry["id"]) for entry in found}


def test_the_watcher_files_these_only_without_the_section(tmp_path: Path) -> None:
    assert _dry_run(LEDGER, tmp_path / "with.json") == set()
    (tmp_path / "ledger.md").write_text(_split()[1], encoding="utf-8")
    assert _dry_run(tmp_path / "ledger.md", tmp_path / "without.json") == ROWS


def test_the_rows() -> None:
    section, rest = _split()
    rows = {line.split(" | ")[0][2:]: line for line in section.splitlines() if line.startswith(("| CVE-", "| GHSA-"))}
    assert set(rows) == ROWS and not ROWS & set(_IDS.findall(rest))
    for ident, row in rows.items():
        assert row.endswith("| not filed |") and "**Advisory feed**" in row, ident
    assert REBIND in rest and REBIND not in section   # the advisory of a CVE the section above pins
