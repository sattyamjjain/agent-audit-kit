"""The 22 Dec 2026 ledger section: eight records the watcher had not filed.

Seven are records NVD published on 21 December that the watcher did not read: it asked NVD for
the first 50 of a keyword's week, oldest first, and that week's `mcp` search held 65. The eighth,
AWS's CVE-2026-116635, comes into the watcher's repository source with the awslabs/mcp row this
change adds. None gets a pin: five are reported by the advisory feed, three name nothing AAK reads.
NVD's records are saved unedited under tests/fixtures/nvd_cna and awslabs/mcp's advisories,
trimmed, under tests/fixtures/repo_advisories, all read on 2026-12-22. Nothing touches the network.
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
from agent_audit_kit.scanners.known_vulns import evidence_ids
from _feed_parts import advisories

HERE = Path(__file__).parent
REPO = HERE.parent
NVD_CNA = HERE / "fixtures" / "nvd_cna"
CANNED = HERE / "fixtures" / "repo_advisories"
LEDGER = REPO / "CHANGELOG.cves.md"
NOW = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
KNOWN = "AAK-KNOWN-VULN-001"

INTERPRETER = "CVE-2026-155815"
CLI_PREFIX, CLI_PARENT = "CVE-2026-155816", "CVE-2026-25871"
SERVERLESS, SERVERLESS_OLDER = "CVE-2026-155803", "CVE-2026-116635"
ENVKIT, TEAMCP, OCTELIUM = "CVE-2026-156561", "CVE-2026-156571", "CVE-2026-156786"
#: The advisories AWS published for its two records.
ADVISORIES = {SERVERLESS: "GHSA-55vw-9v3p-3p7g", SERVERLESS_OLDER: "GHSA-r6mm-377j-qg8m"}

NVD_FEED = (INTERPRETER, CLI_PREFIX, CLI_PARENT)
REPOSITORY = (SERVERLESS, SERVERLESS_OLDER)
NOT_REPORTED = (ENVKIT, TEAMCP, OCTELIUM)
RECORDS = (*NVD_FEED, *REPOSITORY, *NOT_REPORTED)
#: The seven the 22 Dec order names: past the first 50 of the week's `mcp` search.
UNREAD = tuple(cve for cve in RECORDS if cve != SERVERLESS_OLDER)


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _aws_page() -> list[dict[str, Any]]:
    data: list[dict[str, Any]] = json.loads((CANNED / "awslabs_mcp.json").read_text(encoding="utf-8"))
    return data


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1222", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # measures the dedup, not the cap
    return module


def _project(tmp_path: Path, text: str) -> Path:
    root = tmp_path / "project"
    root.mkdir(exist_ok=True)
    (root / "requirements.txt").write_text(text, encoding="utf-8")
    return root


def _known(root: Path) -> dict[str, str]:
    """Each id AAK-KNOWN-VULN-001 names in a scan of `root`, with its level."""
    named: dict[str, str] = {}
    for f in run_scan(project_root=root, rules=[KNOWN]).findings:
        for text, level in advisories(f):
            for ident in evidence_ids(text):
                named[ident] = level.value
    return named


# ---- NVD's records --------------------------------------------------------------------------


def test_the_saved_nvd_records() -> None:
    for cve in RECORDS:
        record = _nvd(cve)["cve"]
        day = "2026-11-02" if cve == SERVERLESS_OLDER else "2026-12-21"
        assert record["id"] == cve and record["published"][:10] == day, cve
    for cve, ghsa in ADVISORIES.items():
        assert nvd_feed.cited_advisories(_nvd(cve)["cve"]) == [ghsa], cve


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def test_what_nvd_maps() -> None:
    mapped = {cve: sorted((e["ecosystem"], e["name"]) for e in _entries(cve)) for cve in NVD_FEED}
    assert mapped == {INTERPRETER: [("PyPI", "mcp-python-interpreter")],
                      CLI_PREFIX: [("PyPI", "cli-mcp-server")], CLI_PARENT: [("PyPI", "cli-mcp-server")]}
    for cve in (*REPOSITORY, *NOT_REPORTED):
        assert _entries(cve) == [], cve


def _feed_with_the_records() -> None:
    """The cached feed `aak update` writes from these records (HOME is per test)."""
    collector = advisory_feed.Collector()
    collector.add_nvd([e for cve in RECORDS for e in _entries(cve)], None)
    collector.write(now=NOW)


@pytest.mark.parametrize(("text", "named"), [
    ("mcp-python-interpreter==1.2.5\n", {INTERPRETER: "critical"}),
    ("mcp-python-interpreter==1.2.4\n", {INTERPRETER: "critical"}),
    ("mcp-python-interpreter==1.2.3\n", {}),
    ("mcp-python-interpreter==1.1\n", {}),
    ("cli-mcp-server==0.2.5\n", {CLI_PREFIX: "medium", CLI_PARENT: "medium"}),
    ("cli-mcp-server==0.2.2\n", {CLI_PREFIX: "medium", CLI_PARENT: "medium"}),
    ("awslabs.aws-serverless-mcp-server==0.2.4\n", {}),
])
def test_after_aak_update_the_feed_reports_what_the_records_name(
        tmp_path: Path, text: str, named: dict[str, str]) -> None:
    _feed_with_the_records()
    assert _known(_project(tmp_path, text)) == named


# ---- awslabs/mcp's advisories ---------------------------------------------------------------


@pytest.fixture
def aws_bundled(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A bundled feed holding only what the shipped rows read from awslabs/mcp's saved page."""
    entries = [e for a in _aws_page()
               for e in advisory_feed.repo_advisory_entries(a, "awslabs/mcp", advisory_feed.load_repo_sources())]
    path = tmp_path / "feed" / "advisories.json"
    path.parent.mkdir()
    path.write_text(json.dumps({"generated_at": "2026-12-22T12:00:00Z", "source": "test", "entries": [], "nvd": [],
                                "launch": [], "repo_advisories": entries}), encoding="utf-8")
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", path)
    return path


def test_the_canned_aws_advisories() -> None:
    by_ghsa = {a["ghsa_id"]: a for a in _aws_page()}
    for cve, ghsa in ADVISORIES.items():
        advisory = by_ghsa[ghsa]
        (vuln,) = advisory["vulnerabilities"]
        assert advisory["cve_id"] == cve and advisory["state"] == "published", ghsa
        assert vuln["package"] == {"ecosystem": "pip", "name": "awslabs.aws-serverless-mcp-server"}, ghsa
    assert by_ghsa[ADVISORIES[SERVERLESS]]["vulnerabilities"][0]["patched_versions"] == "0.2.5"
    assert by_ghsa[ADVISORIES[SERVERLESS_OLDER]]["vulnerabilities"][0]["patched_versions"] == "0.2.1"


@pytest.mark.parametrize(("version", "named"), [
    ("0.2.0", {SERVERLESS: "high", SERVERLESS_OLDER: "medium"}),
    ("0.2.1", {SERVERLESS: "high"}),
    ("0.2.4", {SERVERLESS: "high"}),
    ("0.2.5", {}),
])
def test_the_feed_reads_aws_s_advisories(tmp_path: Path, aws_bundled: Path, version: str,
                                         named: dict[str, str]) -> None:
    assert _known(_project(tmp_path, f"awslabs.aws-serverless-mcp-server=={version}\n")) == named


def test_no_rule_names_the_records() -> None:
    for ident in (*RECORDS, *ADVISORIES.values()):
        assert not [r for r in RULES.values() if ident in (*r.cve_references, *r.incident_references)], ident


# ---- the watcher ----------------------------------------------------------------------------


def _http(url: str, _token: str) -> object:
    assert "/repos/awslabs/mcp/security-advisories" in url, url
    return _aws_page()


def _dry_run(w: Any, ledger: Path, state: Path) -> list[str]:
    records = [_nvd(cve) for cve in RECORDS]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: records,
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": records}], now=NOW),
        repo_source=lambda suppressed: w.repo_advisory_records(
            suppressed, sources=[s for s in w.advisory_feed.load_repo_sources() if s.repo == "awslabs/mcp"],
            http=_http, token="t", now=NOW),
    )
    return sorted(entry["id"] for entry in found)


_HEADING = re.compile(r"\n## 2026-12-22 \((?:unreleased|v\d+\.\d+\.\d+)\): 8 records")
_LABEL = re.compile(r"\((?:unreleased|v\d+\.\d+\.\d+)\)")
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
    assert set(RECORDS) <= w._already_tracked()
    assert _dry_run(w, LEDGER, tmp_path / "state.json") == []


def test_without_this_section_the_watcher_files_all_eight(tmp_path: Path) -> None:
    """Each record's text names MCP, so the keyword feed, which returns all eight here, files
    them; AWS's CVE-2026-155803 comes from awslabs/mcp too, under its CVE id, filed once."""
    (tmp_path / "ledger.md").write_text(_without_section(), encoding="utf-8")
    assert _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json") == sorted(RECORDS)


def test_the_repository_source_reads_a_week_back() -> None:
    """AWS published GHSA-r6mm-377j-qg8m on 2 November, so the new row files only this week's
    advisory: CVE-2026-116635 is in the ledger for the feed's sake, not because a run would file it."""
    w = _watcher()
    rows = [s for s in w.advisory_feed.load_repo_sources() if s.repo == "awslabs/mcp"]
    found = w.repo_advisory_records(set(), sources=rows, pins=[], http=_http, token="t", now=NOW)
    assert [entry["id"] for entry in found] == [SERVERLESS]


# ---- the ledger -----------------------------------------------------------------------------


def _rows() -> dict[str, str]:
    return {line.split(" | ")[0][2:]: line for line in _section().splitlines() if line.startswith("| CVE-")}


def test_one_row_per_record_by_score() -> None:
    rows = _rows()
    assert sorted(rows) == sorted(RECORDS) and len(rows) == 8
    scores = [float(row.split(" | ")[1]) for row in rows.values()]
    assert scores == sorted(scores, reverse=True)
    assert scores == [9.8, 8.8, 7.8, 7.1, 6.1, 5.9, 5.4, 5.3]
    for ident, row in rows.items():
        assert row.rstrip().endswith("| not filed |"), row
        assert "out of scope" not in row.lower() and "**New pin**" not in row, ident
    for ident in (*NVD_FEED, *REPOSITORY):
        assert "**Advisory feed**" in rows[ident], ident
    for ident in NOT_REPORTED:
        assert "**Not reported**" in rows[ident], ident
    for cve, ghsa in ADVISORIES.items():
        assert f"advisory ({ghsa})" in rows[cve], cve


def test_the_headings_and_title() -> None:
    headings = [line for line in _section().splitlines() if line.startswith("### ")]
    assert headings == [
        f"### {INTERPRETER} (not filed): left to the advisory feed",
        f"### {CLI_PREFIX} and {CLI_PARENT} (not filed): left to the advisory feed",
        f"### {SERVERLESS} and {SERVERLESS_OLDER} (not filed): left to the advisory feed",
        f"### {ENVKIT}, {TEAMCP} and {OCTELIUM} (not filed): not reported",
    ]
    assert _LABEL.sub("(LABEL)", _section().splitlines()[1], count=1) == (
        "## 2026-12-22 (LABEL): 8 records the watcher has not filed, 5 left to the advisory feed, 3 not reported")


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    """Earlier records are cited by product and date: an id here would track that record too."""
    assert set(_IDS.findall(_section())) == set(RECORDS) | set(ADVISORIES.values())


def test_the_section_states_what_was_read() -> None:
    section = " ".join(_section().split())
    for text in ("the week's `mcp` search held 65 records, the 50th published on 18 December",
                 "filed exactly these seven on 2026-12-22 at 04:48 UTC with the paged read, and none at "
                 "04:49 UTC with the old one",
                 "returned it among the first 50 for the whole week after 2 November",
                 "The repository source reads a week back as well, so no run of the watcher files it now",
                 "PyPI holds 1.1 and 1.2.3 alone, and 1.2.3's wheel runs stdio only",
                 "A pin would report nothing a PyPI install can hold",
                 "the repository's PR 26, open and unmerged since 27 October 2026",
                 "Both records name AWS's product and no package, so NVD's entries map to nothing",
                 "0.2.4 at HIGH for CVE-2026-155803, 0.2.0 for both, and 0.2.5 for neither",
                 "PyPI's `envkit` (codeberg.org/theo-guerin/envkit)",
                 "TeamCP has no release",
                 "under the 2026-11-11 own-MCP-code ruling it gets no image pin",
                 "nothing reports any of them, after `aak update` included, measured",
                 "with this section it files none"):
        assert text in section, text


def test_the_seven_the_order_names_are_the_unread_ones() -> None:
    assert len(UNREAD) == 7 and all(_nvd(cve)["cve"]["published"][:10] == "2026-12-21" for cve in UNREAD)


def test_the_section_sits_at_the_top_of_the_ledger() -> None:
    text, start, _end = _bounds()
    assert all(m.group(1) >= "2026-12-22" for m in _DATED.finditer(text) if m.start() < start)


def _latency() -> Any:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1222", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_latency_page_reads_every_cve_as_shipped() -> None:
    shipped, out_of_scope = _latency().parse_ledger(LEDGER.read_text(encoding="utf-8"))
    for cve in RECORDS:
        assert shipped[cve][0] == date(2026, 12, 22) and cve not in out_of_scope, cve


def test_the_published_date_comes_from_the_saved_record() -> None:
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    for cve in RECORDS:
        assert published[cve] == _nvd(cve)["cve"]["published"], cve
