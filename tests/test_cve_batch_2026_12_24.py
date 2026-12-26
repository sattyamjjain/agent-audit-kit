"""The 24 Dec 2026 order's ledger section, in CHANGELOG.cves.md.

IBM's 11 ContextForge records of 23 December, MongoDB's MCP server record, DeepTutor's
CVE-2026-158901, Google Agent Mesh's five records, MCP Toolbox's CVE-2026-158188, LiteLLM's two
advisories of 23 December, n8n's seven advisories of 23 December and CVE-2026-159204, and the other
MCP records of 23 and 24 December the order names. The watcher filed ten of them as #1601 to #1610.
The map rows, n8n's row and the release-line reading have their own tests
(test_cna_map_contextforge_mongodb.py, test_repo_advisories.py); this file checks the records the
section disposes, the two that join a rule, and that the watcher files none of them again.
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
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners.known_vulns import evidence_ids

HERE = Path(__file__).parent
REPO = HERE.parent
NVD_CNA = HERE / "fixtures" / "nvd_cna"
CANNED = HERE / "fixtures" / "repo_advisories"
LEDGER = REPO / "CHANGELOG.cves.md"
NOW = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)
KNOWN = "AAK-KNOWN-VULN-001"
TOOLBOX_PIN = "AAK-MCP-TOOLBOX-CVE-2026-115487-001"
LITELLM_PIN = "AAK-MCP-LITELLM-PROXY-ADVISORIES-2026-12-001"
A2A_PIN = "AAK-MCP-CONTEXTFORGE-CVE-2026-156321-001"
FLOOR_PIN = "AAK-MCP-CONTEXTFORGE-CVE-2026-77822-001"
GATEWAY = "mcp-contextforge-gateway"


def _cve(n: int) -> str:
    return f"CVE-2026-{n}"


#: IBM's ContextForge records of 23 Dec: through 1.1.1 (fixed in 1.1.2), and through 1.1.2.
CF_TO_1_1_1 = tuple(_cve(n) for n in (127068, 128882, 128883, 130559, 130564, 130568, 130570))
CF_TO_1_1_2 = tuple(_cve(n) for n in (128880, 130558, 133123, 141359))
CONTEXTFORGE = (*CF_TO_1_1_1, *CF_TO_1_1_2)
#: IBM's ContextForge records of September, which name no package either, so no section disposed
#: them until the map row put them in the feed.
CF_SEPTEMBER = (_cve(11918), _cve(77825))
A2A_IBM = _cve(128880)
MONGODB, DEEPTUTOR_CORS, TOOLBOX = _cve(159017), _cve(158901), _cve(158188)
AGENT_MESH = tuple(_cve(n) for n in (158226, 158227, 158228, 158229, 158230))
WORKSPACE, REVIEW_GRAPH, ROUTER, ONE_MCP, PLANNOTATOR = (_cve(158812), _cve(158880), _cve(158945),
                                                        _cve(159135), _cve(158878))
AIMEOS_MCP, AIMEOS_SESSIONS, N8N_HEADERS = _cve(158882), _cve(159156), _cve(159204)
LITELLM_TOKEN, LITELLM_SSO = "GHSA-92r7-2f3m-h55v", "GHSA-5vhm-jqff-fx7h"
#: n8n's seven advisories of 23 Dec, none with a CVE id.
N8N_DEC_23 = ("GHSA-35pc-7m6h-6c56", "GHSA-p92p-r46p-g8gw", "GHSA-grmv-q83v-hvpr", "GHSA-2mww-g3mx-q2gq",
              "GHSA-74cg-w924-5fhq", "GHSA-w8hp-vwfm-fppx", "GHSA-73vr-6rfj-jg48")
ISSUES = {DEEPTUTOR_CORS: 1601, _cve(158226): 1602, _cve(127068): 1603, _cve(133123): 1604, _cve(128880): 1605,
          _cve(128883): 1606, LITELLM_TOKEN: 1607, WORKSPACE: 1608, TOOLBOX: 1609, _cve(158227): 1610}
#: Each joining record and how its row names the rule. The Toolbox pin's id embeds an earlier CVE,
#: which this section must not write: the watcher would never file that CVE again, and its own
#: batch's test without its section would fail.
JOINED = {TOOLBOX: "MCP Toolbox's version pin", LITELLM_TOKEN: f"`{LITELLM_PIN}`",
          A2A_IBM: "ContextForge's A2A team-scope pin of 21 December",
          _cve(11918): "ContextForge's CRITICAL version pin below 1.0.9",
          _cve(77825): "ContextForge's CRITICAL version pin below 1.0.9"}
JOINED_RULE = {TOOLBOX: TOOLBOX_PIN, LITELLM_TOKEN: LITELLM_PIN, A2A_IBM: A2A_PIN, _cve(11918): FLOOR_PIN,
               _cve(77825): FLOOR_PIN}
NOT_REPORTED = (*AGENT_MESH, ONE_MCP, PLANNOTATOR)
#: The rules of 26 Dec that pin records this section left to the feed or did not report
#: (tests/test_cve_batch_2026_12_26.py): Agent Mesh's and one-mcp's images, mcp-workspace and
#: code-review-graph.
PINNED_ON_26_DEC = frozenset({"AAK-MCP-AGENTMESH-CVE-2026-158226-001", "AAK-MCP-ONEMCP-CVE-2026-159135-001",
                              "AAK-MCP-WORKSPACE-CVE-2026-158812-001",
                              "AAK-MCP-CODEREVIEWGRAPH-CVE-2026-158880-001"})
NVD_RECORDS = (*CONTEXTFORGE, MONGODB, DEEPTUTOR_CORS, *AGENT_MESH, TOOLBOX, WORKSPACE, REVIEW_GRAPH, ROUTER,
               AIMEOS_MCP, AIMEOS_SESSIONS, ONE_MCP, PLANNOTATOR, N8N_HEADERS, *CF_SEPTEMBER)
#: What the watcher keeps of those records: its text filter and the pin tables' names pass every
#: one but Agent Mesh's last three and Plannotator's. The September ones pass now that the map row
#: names their package; without this section it would file them as new.
WATCHED_NVD = tuple(c for c in NVD_RECORDS if c not in (_cve(158228), _cve(158229), _cve(158230), PLANNOTATOR))
REPOS = ("BerriAI/litellm", "n8n-io/n8n")


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _page(repo: str) -> list[dict[str, Any]]:
    name = "BerriAI_litellm_2026-12-23" if repo == "BerriAI/litellm" else repo.replace("/", "_")
    data: list[dict[str, Any]] = json.loads((CANNED / f"{name}.json").read_text(encoding="utf-8"))
    return data


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def _write(tmp_path: Path, name: str, text: str) -> Path:
    root = tmp_path / "project"
    root.mkdir(exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return root


def _npm(name: str, version: str) -> tuple[str, str]:
    return "package.json", json.dumps({"name": "demo", "version": "1.0.0", "dependencies": {name: version}})


def _composer(name: str, version: str) -> tuple[str, str]:
    return "composer.lock", json.dumps({"packages": [{"name": name, "version": version}]}, indent=4)


def _known(root: Path, rules: list[str] | None = None) -> dict[str, str]:
    """Each id AAK-KNOWN-VULN-001 names in a scan of `root`, with its level."""
    named: dict[str, str] = {}
    for f in run_scan(project_root=root, rules=rules or [KNOWN]).findings:
        if f.rule_id == KNOWN:
            for ident in evidence_ids(f.evidence):
                named[ident] = f.severity.value
    return named


# ---- NVD's records --------------------------------------------------------------------------


def test_the_saved_nvd_records() -> None:
    for cve in NVD_RECORDS:
        record = _nvd(cve)["cve"]
        assert record["id"] == cve, cve
        assert record["published"][:10] in ("2026-12-23", "2026-12-24") or cve in CF_SEPTEMBER, cve


def test_what_nvd_maps() -> None:
    mapped = {cve: [(e["ecosystem"], e["name"], e["ranges"]) for e in _entries(cve)] for cve in NVD_RECORDS}
    for cve in CF_TO_1_1_1:
        assert mapped[cve] == [("PyPI", "mcp-contextforge-gateway",
                                [{"introduced": "1.0.0", "last_affected": "1.1.1"}])], cve
    for cve in CF_TO_1_1_2:
        assert mapped[cve] == [("PyPI", "mcp-contextforge-gateway",
                                [{"introduced": "1.0.0", "last_affected": "1.1.2"}])], cve
    # The record also names @mongodb-js/mcp-cli, @mongodb-js/mcp-tools-mongodb and the image; the
    # reviewed row maps the server package alone.
    assert mapped[MONGODB] == [("npm", "mongodb-mcp-server", [{"introduced": "3.0.0", "fixed": "3.6.0"}])]
    assert mapped[DEEPTUTOR_CORS] == [("PyPI", "deeptutor", [{"introduced": "0", "last_affected": "1.7.7"}])]
    assert mapped[WORKSPACE] == [("PyPI", "mcp-workspace", [{"introduced": "0", "fixed": "0.1.13"}])]
    assert mapped[REVIEW_GRAPH] == [("PyPI", "code-review-graph", [{"introduced": "0", "fixed": "2.4.0"}])]
    # 0.4.30 is a GitHub tag that npm never published: 0.4.31 is the first fixed npm release.
    assert mapped[ROUTER] == [("npm", "9router", [{"introduced": "0", "fixed": "0.4.30"}])]
    assert mapped[AIMEOS_MCP] == [("Packagist", "aimeos/aimeos", [{"introduced": "2026.10.1", "fixed": "2026.10.4"}])]
    assert mapped[AIMEOS_SESSIONS] == [("Packagist", "aimeos/aimeos",
                                        [{"introduced": "2023.04.1", "fixed": "2026.10.4"}])]
    assert mapped[N8N_HEADERS] == [("npm", "n8n", [{"introduced": "2.22.0", "fixed": "2.50.19"},
                                                   {"introduced": "3.0.0", "fixed": "3.7.5"},
                                                   {"introduced": "3.8.0", "fixed": "3.8.1"}])]
    assert mapped[_cve(11918)] == [("PyPI", GATEWAY, [{"introduced": "0", "last_affected": "v1.0.4"}])]
    assert mapped[_cve(77825)] == [("PyPI", GATEWAY, [{"introduced": "1.0.0", "last_affected": "1.0.8"}])]
    for cve in (*NOT_REPORTED, TOOLBOX):
        assert mapped[cve] == [], cve


def _update() -> None:
    """The cached feed `aak update` writes from these records (HOME is per test)."""
    collector = advisory_feed.Collector()
    collector.add_nvd([e for cve in NVD_RECORDS for e in _entries(cve)], None)
    collector.write(now=NOW)


@pytest.mark.parametrize(("name", "text", "named"), [
    ("requirements.txt", "deeptutor==1.7.7\n", {DEEPTUTOR_CORS: "high"}),
    ("requirements.txt", "mcp-workspace==0.1.12\n", {WORKSPACE: "high"}),
    ("requirements.txt", "mcp-workspace==0.1.13\n", {}),
    ("requirements.txt", "code-review-graph==2.3.9\n", {REVIEW_GRAPH: "medium"}),
    ("requirements.txt", "code-review-graph==2.4.0\n", {}),
    (*_npm("9router", "0.4.29"), {ROUTER: "high"}),
    (*_npm("9router", "0.4.31"), {}),
    (*_composer("aimeos/aimeos", "2026.10.3"), {AIMEOS_MCP: "medium", AIMEOS_SESSIONS: "medium"}),
    (*_composer("aimeos/aimeos", "2026.04.1"), {AIMEOS_SESSIONS: "medium"}),
    (*_composer("aimeos/aimeos", "2026.10.4"), {}),
    (*_npm("mongodb-mcp-server", "3.5.0"), {MONGODB: "medium"}),
    (*_npm("mongodb-mcp-server", "3.6.0"), {}),
    (*_npm("@mongodb-js/mcp-cli", "3.5.0"), {}),
    (*_npm("n8n", "2.50.18"), {N8N_HEADERS: "medium"}),
    (*_npm("n8n", "2.22.0"), {N8N_HEADERS: "medium"}),
    (*_npm("n8n", "2.21.0"), {}),
    (*_npm("n8n", "2.50.19"), {}),
])
def test_after_aak_update(tmp_path: Path, name: str, text: str, named: dict[str, str]) -> None:
    _update()
    assert _known(_write(tmp_path, name, text)) == named


def test_nothing_reports_agent_mesh_one_mcp_or_plannotator(tmp_path: Path) -> None:
    """Nothing but the image pins of 26 Dec, which report the two images."""
    _update()
    for n, (name, text) in enumerate((
            ("docker-compose.yml", "services:\n  n:\n    image: ghcr.io/google/agentmesh-node:v0.2.0\n"),
            ("docker-compose.yml", "services:\n  o:\n    image: buru2020/one-mcp:v1.0.13\n"),
            _npm("@plannotator/opencode", "0.28.20"))):
        (tmp_path / str(n)).mkdir()
        root = _write(tmp_path / str(n), name, text)
        found = {i for f in run_scan(project_root=root).findings if f.rule_id not in PINNED_ON_26_DEC
                 for i in evidence_ids(f.evidence)}
        assert not found & set(NOT_REPORTED), (name, text)


# ---- the records that join a rule -----------------------------------------------------------


def test_the_joins() -> None:
    for ident, rule_id in JOINED_RULE.items():
        refs = [*RULES[rule_id].cve_references, *RULES[rule_id].incident_references]
        assert ident in refs and ident in RULES[rule_id].description, ident
    assert (RULES[A2A_PIN].severity.value, RULES[FLOOR_PIN].severity.value) == ("high", "critical")


@pytest.mark.parametrize(("version", "feed", "pins"), [
    ("1.0.4", {_cve(11918), _cve(77825), A2A_IBM}, {FLOOR_PIN: "critical", A2A_PIN: "high"}),
    ("1.0.5", {_cve(77825), A2A_IBM}, {FLOOR_PIN: "critical", A2A_PIN: "high"}),
    ("1.0.8", {_cve(77825), A2A_IBM}, {FLOOR_PIN: "critical", A2A_PIN: "high"}),
    ("1.0.9", {A2A_IBM}, {A2A_PIN: "high"}),
    ("1.1.2", {A2A_IBM}, {A2A_PIN: "high"}),
    ("1.1.3", set(), {}),
])
def test_contextforge_joins_after_aak_update(tmp_path: Path, version: str, feed: set[str],
                                             pins: dict[str, str]) -> None:
    """The feed alone names each joining record over its range, v1.0.4 read as 1.0.4; a full scan
    reports each once, by its pin, whose severity is at or above the feed's."""
    _update()
    root = _write(tmp_path, "requirements.txt", f"{GATEWAY}=={version}\n")
    joining = {A2A_IBM, *CF_SEPTEMBER}
    assert set(_known(root)) & joining == feed
    findings = run_scan(project_root=root).findings
    assert not {i for f in findings if f.rule_id == KNOWN for i in evidence_ids(f.evidence)} & joining
    assert {f.rule_id: f.severity.value for f in findings if f.rule_id in (A2A_PIN, FLOOR_PIN)} == pins


def test_the_toolbox_pin_names_158188() -> None:
    assert RULES[TOOLBOX_PIN].cve_references == [_cve(115487), TOOLBOX]
    assert TOOLBOX in RULES[TOOLBOX_PIN].description


@pytest.mark.parametrize(("version", "fires"), [("0.31.0", True), ("1.14.0", True), ("1.15.0", False)])
def test_the_toolbox_pin_reports_158188_s_range(tmp_path: Path, version: str, fires: bool) -> None:
    root = _write(tmp_path, *_npm("@toolbox-sdk/server", version))
    assert any(f.rule_id == TOOLBOX_PIN for f in run_scan(project_root=root, rules=[TOOLBOX_PIN]).findings) is fires


@pytest.fixture
def litellm_bundled(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A bundled feed holding only what the litellm row reads from the saved 23 Dec page."""
    rows = advisory_feed.load_repo_sources()
    entries = [e for a in _page("BerriAI/litellm") for e in advisory_feed.repo_advisory_entries(a, "BerriAI/litellm", rows)]
    path = tmp_path / "feed" / "advisories.json"
    path.parent.mkdir()
    path.write_text(json.dumps({"generated_at": "2026-12-24T12:00:00Z", "source": "test", "entries": [], "nvd": [],
                                "launch": [], "repo_advisories": entries}), encoding="utf-8")
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", path)
    return path


def test_the_canned_litellm_advisories() -> None:
    by_ghsa = {a["ghsa_id"]: a for a in _page("BerriAI/litellm")}
    assert set(by_ghsa) == {LITELLM_TOKEN, LITELLM_SSO}
    for advisory in by_ghsa.values():
        assert advisory["published_at"].startswith("2026-12-23T2") and advisory["cve_id"] is None
    assert LITELLM_TOKEN in RULES[LITELLM_PIN].incident_references
    assert LITELLM_SSO not in RULES[LITELLM_PIN].incident_references


@pytest.mark.parametrize(("version", "pin", "named"), [
    ("1.108.31", True, {}),                       # GHSA-92r7 stands down on the pin's line
    ("1.108.32", True, {}),
    ("1.94.0", True, {}),                         # below GHSA-92r7's 1.95.0
    ("1.108.33", False, {}),
    ("1.77.4", True, {LITELLM_SSO: "high"}),      # the SSO advisory is left to the feed
    ("1.77.5", True, {}),
])
def test_litellm_s_advisories_of_23_december(tmp_path: Path, litellm_bundled: Path, version: str, pin: bool,
                                             named: dict[str, str]) -> None:
    root = _write(tmp_path, "requirements.txt", f"litellm=={version}\n")
    findings = run_scan(project_root=root, rules=[KNOWN, LITELLM_PIN]).findings
    assert any(f.rule_id == LITELLM_PIN for f in findings) is pin
    assert _known(root, [KNOWN, LITELLM_PIN]) == named


def test_without_the_pin_the_feed_reports_92r7_on_1_108_31(tmp_path: Path, litellm_bundled: Path) -> None:
    root = _write(tmp_path, "requirements.txt", "litellm==1.108.31\n")
    assert _known(root) == {LITELLM_TOKEN: "high"}


def test_the_canned_n8n_advisories_are_the_seven() -> None:
    assert {a["ghsa_id"] for a in _page("n8n-io/n8n")} == set(N8N_DEC_23)


def test_no_rule_names_the_other_records() -> None:
    for ident in (*NVD_RECORDS, LITELLM_SSO, *N8N_DEC_23):
        if ident in JOINED:
            continue
        assert not [r for r in RULES.values() if ident in (*r.cve_references, *r.incident_references)
                    and r.rule_id not in PINNED_ON_26_DEC], ident


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1224", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # measures the dedup, not the cap
    return module


def _repo_http(url: str, _token: str) -> object:
    for repo in REPOS:
        if f"/repos/{repo}/security-advisories" in url:
            return _page(repo)
    return []


def _dry_run(w: Any, ledger: Path, state: Path) -> list[str]:
    records = [_nvd(cve) for cve in NVD_RECORDS]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: records,
        osv_source=lambda _suppressed: [],
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": records}], now=NOW),
        repo_source=lambda suppressed: w.repo_advisory_records(
            suppressed, sources=[s for s in w.advisory_feed.load_repo_sources() if s.repo in REPOS],
            http=_repo_http, token="t", now=NOW),
    )
    return sorted(entry["id"] for entry in found)


_HEADING = re.compile(r"\n## 2026-12-24 \((?:unreleased|v\d+\.\d+\.\d+)\): 38 records, 10 filed as #1601 to #1610")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")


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
    assert set(_rows()) <= w._already_tracked()
    assert _dry_run(w, LEDGER, tmp_path / "state.json") == []


def test_without_this_section_the_watcher_files_what_23_and_24_december_brought(tmp_path: Path) -> None:
    """The records it kept: every NVD record but Agent Mesh's last three and Plannotator's, which
    its text filter drops, and the nine repository advisories."""
    (tmp_path / "ledger.md").write_text(_without_section(), encoding="utf-8")
    found = _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json")
    assert found == sorted({*WATCHED_NVD, LITELLM_TOKEN, LITELLM_SSO, *N8N_DEC_23})


# ---- the ledger -----------------------------------------------------------------------------


def _rows() -> dict[str, str]:
    return {line.split(" | ")[0][2:]: line for line in _section().splitlines()
            if line.startswith(("| CVE-", "| GHSA-"))}


def _score(row: str) -> float:
    cell = row.split(" | ")[1].split(" ")[0]
    return -1.0 if cell == "n/a" else float(cell)


def test_one_row_per_record_by_score() -> None:
    rows = _rows()
    assert set(rows) == {*NVD_RECORDS, LITELLM_TOKEN, LITELLM_SSO, *N8N_DEC_23} and len(rows) == 38
    scores = [_score(row) for row in rows.values()]
    assert scores == sorted(scores, reverse=True)
    for ident, row in rows.items():
        issue = f"#{ISSUES[ident]}" if ident in ISSUES else "not filed"
        assert row.rstrip().endswith(f"| {issue} |"), row
        assert "out of scope" not in row.lower() and "**New pin**" not in row, ident
        assert ("**Not reported**" in row) is (ident in NOT_REPORTED), ident
        assert ("**Joins**" in row) is (ident in JOINED), ident
        if ident in JOINED:
            assert JOINED[ident] in row, ident


def test_the_contextforge_rows_name_the_fixed_release() -> None:
    """The rows were built from a template, and one field once printed as a literal `{fix}`.
    What a scan measured: 1.1.2 still reports CF_TO_1_1_2, so their fix is 1.1.3, and 1.1.2
    fixes the rest of CF_TO_1_1_1."""
    rows = _rows()
    assert not re.search(r"\{[a-z_]+\} no longer", _section())
    for ident in CF_TO_1_1_1:
        if ident == A2A_IBM:
            continue
        fix = "1.1.3" if ident in CF_TO_1_1_2 else "1.1.2"
        assert f"carries; {fix} no longer, measured." in rows[ident], ident


def test_every_id_the_section_names_has_a_row_or_an_older_one() -> None:
    named = set(_IDS.findall(_section()))
    older = set(_IDS.findall(_without_section()))
    # A GHSA id the section cites for a CVE row stands for that record: those NVD's records cite,
    # and MongoDB's repository advisory, whose cve_id is CVE-2026-159017 (read 2026-12-24).
    cited = {g for cve in NVD_RECORDS for g in nvd_feed.cited_advisories(_nvd(cve)["cve"])}
    cited.add("GHSA-8rgp-3933-3hp2")
    assert named - set(_rows()) - cited <= older, sorted(named - set(_rows()) - cited - older)


def test_the_heading_counts_match_the_rows() -> None:
    rows = _rows()
    filed = [i for i in rows if i in ISSUES]
    feed = [i for i, r in rows.items() if "**Advisory feed**" in r]
    joined = [i for i, r in rows.items() if "**Joins**" in r]
    quiet = [i for i, r in rows.items() if "**Not reported**" in r]
    assert len(feed) + len(joined) + len(quiet) == len(rows)
    heading = _section().splitlines()[1]
    assert re.sub(r"\([^)]*\)", "(LABEL)", heading, count=1) == (
        f"## 2026-12-24 (LABEL): {len(rows)} records, {len(filed)} filed as #1601 to #1610, "
        f"{len(rows) - len(filed)} the watcher has not filed, {len(feed)} left to the advisory feed, "
        f"{len(joined)} joining a rule, {len(quiet)} not reported")
