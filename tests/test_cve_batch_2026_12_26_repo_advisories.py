"""The 26 Dec 2026 (b) ledger section, in CHANGELOG.cves.md: 40 repository advisories left to the feed.

The rest of the 21-day window a lifted-cap watcher dry run printed on 26 Dec: advisories that
modelcontextprotocol/servers (17 for mcp-server-git, 5 for server-filesystem),
modelcontextprotocol/inspector (6) and PrefectHQ/fastmcp (12, for fastmcp and fastmcp-slim) published
on their own repositories from 5 to 15 December. The watcher reads 7 days back, so it never filed
them. Each is disposed as left to the advisory feed only where the bundled feed carries it and a scan
of a release its range names reports it.

The advisories, as GitHub's API returned them on 2026-12-26 and trimmed, are saved under
tests/fixtures/repo_advisories. Nothing here touches the network.
"""

from __future__ import annotations

import importlib.util
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit import advisory_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.scanners import mcp_cve_pins_2026_07

HERE = Path(__file__).parent
REPO = HERE.parent
CANNED = HERE / "fixtures" / "repo_advisories"
LEDGER = REPO / "CHANGELOG.cves.md"
NOW = datetime(2026, 12, 26, 6, 0, tzinfo=timezone.utc)
KNOWN = "AAK-KNOWN-VULN-001"
GIT_PIN = "AAK-MCP-SERVERGIT-CVE-2026-134465-001"

#: Each record with the level its feed finding names it at: the band of its CVSS 3 score where it
#: has one, else GitHub's label.
GIT_DEC5 = {"GHSA-j4hr-p3xr-v32q": "high", "GHSA-p8rj-2xm4-cpcj": "low", "GHSA-6g9w-qjjm-36hh": "low",
            "GHSA-q89q-hqvh-9586": "medium", "GHSA-v8h9-x96f-6g9w": "high", "GHSA-6c7c-7g2v-v7qx": "high",
            "GHSA-jc92-w368-24f3": "high", "GHSA-c3ph-h254-3cg4": "high", "GHSA-22r3-h6hh-63g4": "high",
            "GHSA-crwj-9h86-9238": "critical", "GHSA-3r4g-w7c3-fqrx": "critical",
            "GHSA-xg98-h8vw-5545": "critical", "GHSA-72h3-v69g-xwxj": "critical",
            "GHSA-pjvq-3c9r-6h2q": "critical", "GHSA-9mfh-3wgg-p688": "low", "GHSA-vv37-2wgg-9rq6": "high",
            "GHSA-74v6-p7q4-hj96": "medium"}
FS_DEC5 = {"GHSA-6ffx-f875-85xq": "low", "GHSA-xchx-7969-4mm4": "medium", "GHSA-v9mf-5f74-gfqh": "medium",
           "GHSA-wvx6-97c6-mr3g": "medium", "GHSA-74fx-4rhc-wgcp": "high"}
INSPECTOR = {"GHSA-v2hc-926m-x3hr": "medium", "GHSA-6977-jcvm-w66h": "medium", "GHSA-29xf-gpc8-j9v3": "medium",
             "GHSA-77rc-j3p4-jpf5": "medium", "GHSA-3jj9-6p6m-3m96": "medium", "GHSA-2mr9-588x-f57x": "medium"}
FASTMCP = {"GHSA-39xr-fv37-m88f": "medium", "GHSA-jqv4-p99g-86r2": "low", "GHSA-p3jh-m45x-q6fj": "low",
           "GHSA-39hv-x76v-j25m": "low", "GHSA-8wrm-97hg-3347": "high", "GHSA-j4mm-jcg5-fw93": "high",
           "GHSA-4wv4-fj64-gpmg": "medium", "GHSA-g3qv-ccc3-7v63": "high", "GHSA-6gh9-rqmj-453h": "medium",
           "GHSA-97m6-p7v2-w9h7": "high", "GHSA-6755-568w-5m9m": "medium", "GHSA-cvh9-vvj6-7pf6": "medium"}
LEVELS = {**GIT_DEC5, **FS_DEC5, **INSPECTOR, **FASTMCP}

#: mcp-server-git's advisory of 25 Dec, which the section below this one disposes: on the page the
#: watcher reads here too, so the dry run shows that section still answers it.
GIT_DEC25_PAGE = "modelcontextprotocol_servers_2026-12-25"
SERVERS_PAGE = "modelcontextprotocol_servers_2026-12-05"
INSPECTOR_PAGE = "modelcontextprotocol_inspector_2026-12-05_and_12-11"
FASTMCP_PAGE = "PrefectHQ_fastmcp_2026-12-09_to_12-15"
#: Each repository's saved pages, as its row names it.
PAGES = {"modelcontextprotocol/servers": (GIT_DEC25_PAGE, SERVERS_PAGE),
         "modelcontextprotocol/inspector": (INSPECTOR_PAGE,), "PrefectHQ/fastmcp": (FASTMCP_PAGE,)}


def _page(name: str) -> list[dict[str, Any]]:
    data: list[dict[str, Any]] = json.loads((CANNED / f"{name}.json").read_text(encoding="utf-8"))
    return data


def _write(root: Path, name: str, text: str) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return root


def _npm(name: str, version: str) -> tuple[str, str]:
    return "package.json", json.dumps({"name": "demo", "version": "1.0.0", "dependencies": {name: version}})


def _pins(root: Path) -> set[str]:
    return {f.rule_id for f in mcp_cve_pins_2026_07.scan(root)[0]}


_RATED = re.compile(r"(GHSA(?:-[0-9a-z]{4}){3}) \(advisory on github\.com/[^,()]+(?:, (CVE-\d{4}-\d+))?, "
                    r"(?:GitHub rates it ([A-Z]+)|CVSS 3\.x (\d+\.\d))\)")


def _band(score: str) -> str:
    value = float(score)
    return "critical" if value >= 9.0 else "high" if value >= 7.0 else "medium" if value >= 4.0 else "low"


def _rated(root: Path) -> dict[str, str]:
    """Each of these records AAK-KNOWN-VULN-001 names in a scan of `root`, with the rating its
    evidence gives, or the band of the CVSS 3 score it gives. One finding names every advisory that
    lists a release, at the highest level among them, so the finding's own level is not each one's."""
    named: dict[str, str] = {}
    for f in run_scan(project_root=root, rules=[KNOWN]).findings:
        for ghsa, cve, rating, score in _RATED.findall(f.evidence):
            if (cve or ghsa) in LEVELS:
                named[cve or ghsa] = rating.lower() if rating else _band(score)
    return named


@pytest.fixture
def repo_bundled(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A bundled feed holding only what the three repositories' rows read from the saved pages."""
    rows = advisory_feed.load_repo_sources()
    entries = [e for repo, names in PAGES.items() for name in names
               for a in _page(name) for e in advisory_feed.repo_advisory_entries(a, repo, rows)]
    path = tmp_path / "feed" / "advisories.json"
    path.parent.mkdir()
    path.write_text(json.dumps({"generated_at": "2026-12-26T06:00:00Z", "source": "test", "entries": [], "nvd": [],
                                "launch": [], "repo_advisories": entries}), encoding="utf-8")
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", path)
    return path


def test_the_canned_pages() -> None:
    """The three pages hold the 40 advisories, none withdrawn and none with a CVE id, published on
    the days the section gives, with the fixed releases it names."""
    pages = {"modelcontextprotocol/servers": SERVERS_PAGE, "modelcontextprotocol/inspector": INSPECTOR_PAGE,
             "PrefectHQ/fastmcp": FASTMCP_PAGE}
    held = {a["ghsa_id"]: (repo, a) for repo, name in pages.items() for a in _page(name)}
    assert set(held) == set(LEVELS)
    days = {repo: sorted({a["published_at"][:10] for r, a in held.values() if r == repo}) for repo in pages}
    assert days == {"modelcontextprotocol/servers": ["2026-12-05"],
                    "modelcontextprotocol/inspector": ["2026-12-05", "2026-12-11"],
                    "PrefectHQ/fastmcp": ["2026-12-09", "2026-12-12", "2026-12-15"]}
    for _repo, a in held.values():
        assert a["cve_id"] is None and a["withdrawn_at"] is None and a["state"] == "published", a["ghsa_id"]
    assert sorted(i for i, level in LEVELS.items() if level == "critical") == sorted(
        i for i, (_r, a) in held.items() if a["severity"] == "critical")
    fixes = {(v["package"]["name"], v["patched_versions"]) for _r, a in held.values() for v in a["vulnerabilities"]}
    assert {f for f in fixes if f[0] == "mcp-server-git"} == {("mcp-server-git", "2026.12.5")}
    assert {f for f in fixes if f[0].endswith("server-filesystem")} == {
        ("@modelcontextprotocol/server-filesystem", "2.4.2")}
    # Two inspector advisories also name packages no row of the feed names.
    others = {v["package"]["name"] for _r, a in held.values() for v in a["vulnerabilities"]} - {
        "mcp-server-git", "@modelcontextprotocol/server-filesystem", "@modelcontextprotocol/inspector",
        "fastmcp", "fastmcp-slim"}
    assert others == {"@modelcontextprotocol/inspector-server", "@modelcontextprotocol/inspector-cli"}
    rows = {(r.ecosystem, r.name) for r in advisory_feed.load_repo_sources()}
    assert not {("npm", name) for name in others} & rows


@pytest.mark.shipped_feeds
def test_the_bundled_feed_carries_all_40() -> None:
    data = json.loads(advisory_feed.BUNDLED_FEED.read_text(encoding="utf-8"))
    held = {e.get("id") for e in data.get("repo_advisories") or []}
    assert set(LEVELS) <= held


_GIT_FROM_1028, _GIT_FROM_1104 = "GHSA-6g9w-qjjm-36hh", "GHSA-p8rj-2xm4-cpcj"


@pytest.mark.parametrize(("version", "named", "pinned"), [
    ("2026.10.19", set(GIT_DEC5) - {_GIT_FROM_1028, _GIT_FROM_1104}, True),
    ("2026.10.28", set(GIT_DEC5) - {_GIT_FROM_1104}, False),
    ("2026.11.4", set(GIT_DEC5), False),
    ("2026.11.27", set(GIT_DEC5), False),
    ("2026.12.5", set(), False),
])
def test_mcp_server_git(tmp_path: Path, repo_bundled: Path, version: str, named: set[str], pinned: bool) -> None:
    root = _write(tmp_path, "requirements.txt", f"mcp-server-git=={version}\n")
    assert _rated(root) == {i: LEVELS[i] for i in named}
    # Below its floor the pin reports its own record beside them; from it, none of these releases.
    assert (GIT_PIN in _pins(root)) is pinned


@pytest.mark.parametrize(("version", "named"), [
    ("0.6.2", set(FS_DEC5)), ("1.0.0", set(FS_DEC5)), ("2.4.1", set(FS_DEC5)), ("2.4.2", set()),
    # The date-numbered releases came before 1.0.0 and sort above 2.4.2: the ranges name none of them.
    ("2025.7.1", set()), ("2026.8.31", set()),
])
def test_server_filesystem(tmp_path: Path, repo_bundled: Path, version: str, named: set[str]) -> None:
    root = _write(tmp_path, *_npm("@modelcontextprotocol/server-filesystem", version))
    assert _rated(root) == {i: LEVELS[i] for i in named}


_INSPECTOR_2X = {"GHSA-6977-jcvm-w66h", "GHSA-29xf-gpc8-j9v3", "GHSA-77rc-j3p4-jpf5"}


@pytest.mark.parametrize(("version", "named"), [
    ("0.10.1", {"GHSA-6977-jcvm-w66h"}),
    ("0.10.2", {"GHSA-6977-jcvm-w66h", "GHSA-2mr9-588x-f57x"}),
    ("0.20.0", {"GHSA-6977-jcvm-w66h", "GHSA-2mr9-588x-f57x", "GHSA-v2hc-926m-x3hr"}),
    ("1.0.7", {"GHSA-6977-jcvm-w66h", "GHSA-2mr9-588x-f57x", "GHSA-v2hc-926m-x3hr"}),
    ("1.0.8", {"GHSA-6977-jcvm-w66h"}),
    ("1.0.9", set()),
    ("2.0.0-rc.1", {"GHSA-2mr9-588x-f57x"}),
    ("2.4.0", _INSPECTOR_2X | {"GHSA-2mr9-588x-f57x"}),
    ("2.5.0", _INSPECTOR_2X | {"GHSA-2mr9-588x-f57x", "GHSA-3jj9-6p6m-3m96"}),
    ("2.17.0", _INSPECTOR_2X | {"GHSA-2mr9-588x-f57x", "GHSA-3jj9-6p6m-3m96"}),
    ("2.18.0", _INSPECTOR_2X | {"GHSA-3jj9-6p6m-3m96"}),
    ("2.19.0", set()),
])
def test_inspector(tmp_path: Path, repo_bundled: Path, version: str, named: set[str]) -> None:
    root = _write(tmp_path, *_npm("@modelcontextprotocol/inspector", version))
    assert _rated(root) == {i: LEVELS[i] for i in named}


@pytest.mark.parametrize("package", ["@modelcontextprotocol/inspector-server", "@modelcontextprotocol/inspector-cli"])
def test_the_inspector_s_other_packages_are_not_reported(tmp_path: Path, repo_bundled: Path, package: str) -> None:
    root = _write(tmp_path, *_npm(package, "1.0.7"))
    assert _rated(root) == {}


_FM_FROM_2_2 = {"GHSA-j4mm-jcg5-fw93", "GHSA-97m6-p7v2-w9h7", "GHSA-cvh9-vvj6-7pf6"}
_FM_FROM_3_2 = _FM_FROM_2_2 | {"GHSA-p3jh-m45x-q6fj", "GHSA-39hv-x76v-j25m", "GHSA-jqv4-p99g-86r2",
                               "GHSA-6gh9-rqmj-453h"}
_FM_4_2_9 = {"GHSA-39xr-fv37-m88f", "GHSA-6755-568w-5m9m", "GHSA-cvh9-vvj6-7pf6", "GHSA-jqv4-p99g-86r2"}


@pytest.mark.parametrize(("package", "version", "named"), [
    ("fastmcp", "2.2.0", _FM_FROM_2_2),
    ("fastmcp", "2.12.0", _FM_FROM_2_2 | {"GHSA-p3jh-m45x-q6fj"}),
    ("fastmcp", "2.13.0", _FM_FROM_2_2 | {"GHSA-p3jh-m45x-q6fj", "GHSA-39hv-x76v-j25m"}),
    ("fastmcp", "3.2.0", _FM_FROM_3_2),
    ("fastmcp", "3.4.3", _FM_FROM_3_2 | {"GHSA-8wrm-97hg-3347"}),
    ("fastmcp", "3.4.14", {"GHSA-39hv-x76v-j25m", "GHSA-97m6-p7v2-w9h7", "GHSA-cvh9-vvj6-7pf6",
                           "GHSA-jqv4-p99g-86r2", "GHSA-p3jh-m45x-q6fj"}),
    ("fastmcp", "3.4.15", {"GHSA-39hv-x76v-j25m", "GHSA-cvh9-vvj6-7pf6", "GHSA-jqv4-p99g-86r2",
                           "GHSA-p3jh-m45x-q6fj"}),
    ("fastmcp", "3.4.16", {"GHSA-39hv-x76v-j25m", "GHSA-p3jh-m45x-q6fj"}),
    ("fastmcp", "3.4.17", {"GHSA-39hv-x76v-j25m", "GHSA-p3jh-m45x-q6fj"}),
    ("fastmcp", "4.0.0a1", {"GHSA-39hv-x76v-j25m", "GHSA-39xr-fv37-m88f", "GHSA-6755-568w-5m9m",
                            "GHSA-97m6-p7v2-w9h7", "GHSA-cvh9-vvj6-7pf6", "GHSA-jqv4-p99g-86r2",
                            "GHSA-p3jh-m45x-q6fj"}),
    ("fastmcp", "4.0.0", set(FASTMCP)),
    ("fastmcp", "4.2.1", set(FASTMCP) - {"GHSA-p3jh-m45x-q6fj", "GHSA-39hv-x76v-j25m"}),
    ("fastmcp", "4.2.8", set(FASTMCP) - {"GHSA-p3jh-m45x-q6fj", "GHSA-39hv-x76v-j25m", "GHSA-97m6-p7v2-w9h7"}),
    ("fastmcp", "4.2.9", _FM_4_2_9),
    ("fastmcp", "4.2.10", set()),
    ("fastmcp-slim", "3.3.0b1", _FM_FROM_3_2),
    ("fastmcp-slim", "4.2.0", set(FASTMCP)),
    ("fastmcp-slim", "4.2.10", set()),
])
def test_fastmcp(tmp_path: Path, repo_bundled: Path, package: str, version: str, named: set[str]) -> None:
    root = _write(tmp_path, "requirements.txt", f"{package}=={version}\n")
    assert _rated(root) == {i: LEVELS[i] for i in named}


@pytest.mark.shipped_feeds
@pytest.mark.parametrize(("line", "named"), [
    ("mcp-server-git==2026.11.27\n", set(GIT_DEC5)),
    ("fastmcp==4.2.0\n", set(FASTMCP)),
])
def test_the_shipped_feed_reports_them(tmp_path: Path, line: str, named: set[str]) -> None:
    root = _write(tmp_path, "requirements.txt", line)
    assert _rated(root) == {i: LEVELS[i] for i in named}


@pytest.mark.shipped_feeds
@pytest.mark.parametrize(("package", "version", "named"), [
    ("@modelcontextprotocol/server-filesystem", "2.4.1", set(FS_DEC5)),
    ("@modelcontextprotocol/inspector", "2.17.0", _INSPECTOR_2X | {"GHSA-2mr9-588x-f57x", "GHSA-3jj9-6p6m-3m96"}),
])
def test_the_shipped_feed_reports_them_on_npm(tmp_path: Path, package: str, version: str, named: set[str]) -> None:
    root = _write(tmp_path, *_npm(package, version))
    assert _rated(root) == {i: LEVELS[i] for i in named}


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1226b", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # measures the dedup, not the cap
    return module


#: Wide enough to reach the advisories of 5 December: this measures the dedup, not the window.
_WINDOW = 24 * 30


def _repo_http(url: str, _token: str) -> object:
    for repo, names in PAGES.items():
        if f"/repos/{repo}/security-advisories" in url:
            return [a for name in names for a in _page(name)]
    return []


def _dry_run(w: Any, ledger: Path, state: Path) -> list[dict[str, Any]]:
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: [],
        osv_source=lambda _suppressed: [],
        nvd_source=lambda _suppressed: [],
        repo_source=lambda suppressed: w.repo_advisory_records(
            suppressed, sources=[s for s in w.advisory_feed.load_repo_sources() if s.repo in PAGES],
            http=_repo_http, token="t", window_hours=_WINDOW, now=NOW),
    )
    return sorted(found, key=lambda entry: str(entry["id"]))


_HEADING = re.compile(r"\n## 2026-12-26 \((?:b, unreleased|v\d+\.\d+\.\d+, b)\): 40 records ")
_LABEL = re.compile(r"\((?:b, unreleased|v\d+\.\d+\.\d+, b)\)")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")
_DATED = re.compile(r"\n## (\d{4}-\d{2}-\d{2}) ")


def _bounds() -> tuple[str, int, int]:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    return text, match.start(), text.index("\n## ", match.start() + 1)


def _section() -> str:
    text, start, end = _bounds()
    return text[start:end]


def _without_section() -> str:
    text, start, end = _bounds()
    return text[:start] + text[end:]


def test_the_watcher_files_none(tmp_path: Path) -> None:
    w = _watcher()
    w.CHANGELOG_PATH = LEDGER
    assert set(LEVELS) <= w._already_tracked()
    assert _dry_run(w, LEDGER, tmp_path / "state.json") == []


def test_without_this_section_the_watcher_files_these(tmp_path: Path) -> None:
    """All 40, and not mcp-server-git's advisory of 25 Dec, which the section below answers. The 17
    for mcp-server-git come titled as a stale floor, against a pin whose floor is its own record's
    fix; no pin names server-filesystem, the inspector or fastmcp."""
    (tmp_path / "ledger.md").write_text(_without_section(), encoding="utf-8")
    found = _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json")
    assert [entry["id"] for entry in found] == sorted(LEVELS)
    stale = {entry["id"]: entry["title"].split(": ", 1)[1].split(", ")[0]
             for entry in found if entry.get("title", "").startswith("pin floor stale: ")}
    assert stale == {i: GIT_PIN for i in GIT_DEC5}


# ---- the ledger -----------------------------------------------------------------------------


def _rows() -> dict[str, str]:
    return {line.split(" | ")[0][2:]: line for line in _section().splitlines()
            if line.startswith(("| CVE-", "| GHSA-"))}


def _cvss(row: str) -> float:
    cell = row.split(" | ")[1].split(" ")[0]
    return -1.0 if cell == "n/a" else float(cell)


def test_one_row_per_record_by_score() -> None:
    rows = _rows()
    assert set(rows) == set(LEVELS) and len(rows) == 40
    scores = [_cvss(row) for row in rows.values()]
    assert scores == sorted(scores, reverse=True)
    for ghsa, level in LEVELS.items():
        row = rows[ghsa]
        assert row.rstrip().endswith("| not filed |"), ghsa
        assert row.count("**Advisory feed**") == 1 and row.count("No pin") == 1, ghsa
        assert f" at {level.upper()} from the repository's advisory" in row, ghsa
    assert "`@modelcontextprotocol/inspector-server`, which no row of the feed names" in rows["GHSA-v2hc-926m-x3hr"]
    assert "`@modelcontextprotocol/inspector-cli`, which no row of the feed names" in rows["GHSA-2mr9-588x-f57x"]
    for ghsa in FS_DEC5:
        assert "2025.1.14 to 2026.8.31, not reported, measured" in rows[ghsa], ghsa


def test_the_heading_counts_match_the_rows() -> None:
    rows = _rows()
    feed = [i for i, r in rows.items() if "**Advisory feed**" in r]
    heading = _section().splitlines()[1]
    assert _LABEL.sub("(LABEL)", heading, count=1) == (
        f"## 2026-12-26 (LABEL): {len(rows)} records the watcher has not filed, {len(feed)} left to the advisory feed")


def test_the_section_names_no_record_another_section_names() -> None:
    """mcp-server-git's advisory of 25 Dec, and the record its pin cites, are named in words: an id
    written here would stop another section's test from seeing the watcher file it without that
    section."""
    named = set(_IDS.findall(_section()))
    assert named == set(LEVELS)
    assert not named & set(_IDS.findall(_without_section()))
    assert GIT_PIN not in _section()


def test_the_section_states_what_was_read() -> None:
    section = " ".join(_section().split())
    for words in ("this section disposes the other 40 of the 21-day window",
                  "None has a CVE id, so none is in CISA's KEV catalog",
                  "neither OSV nor GitHub's global advisory database held any of the 40 at 05:43 UTC on 2026-12-26",
                  "Five, for `mcp-server-git` below 2026.12.5, are rated critical",
                  "the bundled feed shipped in 0.7.16 already carries all 40",
                  "with this section it files none of the 40",
                  "66 from 22 to 60 days back and 485 from 61 to 119",
                  "2026.12.5 on PyPI at 09:10 UTC and 2.4.2 on npm at 09:12 UTC",
                  "twelve name every `mcp-server-git` release below 2026.12.5, three every release up to "
                  "2026.11.27, one from 2026.10.28 and one from 2026.11.4",
                  "2025.1.14 to 2026.8.31, came before 1.0.0 and sort above 2.4.2",
                  "That pin's floor, 2026.10.28, is its own record's fix",
                  "from 2026.10.28 to 2026.11.27 only the feed reports them, measured",
                  "no row of the feed names either, so neither package is reported",
                  "`fastmcp-slim`'s starts at 3.3.0b1, its first release"):
        assert words in section, words
    assert not re.search(r"\{[a-z_]+\}", _section())


def test_the_section_sits_at_the_top_of_the_ledger() -> None:
    text, start, _end = _bounds()
    assert all(m.group(1) >= "2026-12-26" for m in _DATED.finditer(text) if m.start() < start)
