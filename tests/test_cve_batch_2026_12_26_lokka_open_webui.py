"""The 26 Dec 2026 (i) ledger section, in CHANGELOG.cves.md: Lokka's record, which the bundled feed
carries once `AGENT_PACKAGES` lists `@merill/lokka`, and two of Open WebUI's, which the feed carries
and no section names.

The (h) section's batch PR left Lokka's record unanswered, as the bundle's lane did not admit the
package. Open WebUI's repository published its two advisories at 10:45 and 10:57 UTC on 2026-08-29,
just before the 119 days the dry runs of 26 Dec read back, so no dry run listed them and they are
measured here directly. Each is left to the advisory feed only where a feed built here from the
saved records, through the bundle's lane, names it on the releases its range lists and on no fix.

NVD's API records are saved unedited under tests/fixtures/nvd_cna, as the API returned them on
2026-12-26; GitHub's advisories and PyPI's records, as OSV served them, under tests/fixtures/osv;
and Open WebUI's two advisories, as GitHub's API returned them and trimmed to these records, under
tests/fixtures/repo_advisories. Nothing here touches the network.
"""

from __future__ import annotations

import importlib.util
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from _feed_parts import advisories
from agent_audit_kit import advisory_feed, nvd_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners.known_vulns import evidence_ids

HERE = Path(__file__).parent
REPO = HERE.parent
NVD_CNA = HERE / "fixtures" / "nvd_cna"
OSV = HERE / "fixtures" / "osv"
CANNED = HERE / "fixtures" / "repo_advisories"
LEDGER = REPO / "CHANGELOG.cves.md"
NOW = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)
KNOWN = "AAK-KNOWN-VULN-001"
CNA = "security-advisories@github.com"
LOKKA = ("npm", "@merill/lokka")
WEBUI = ("PyPI", "open-webui")
#: Open WebUI's reviewed repository, and its page, trimmed to these records.
WEBUI_REPO = "open-webui/open-webui"
PAGE = "open-webui_open-webui_2026-08-29"


def _cve(n: int) -> str:
    return f"CVE-2026-{n}"


#: Each record: GitHub's advisory, which the feed reads through OSV, the level the feed names it at,
#: and its ranges on each package it names.
ROWS: dict[str, tuple[str, str, dict[tuple[str, str], tuple[str, ...]]]] = {
    _cve(58201): ("GHSA-g2gw-q38m-vjfc", "high", {LOKKA: ("<2.1.2",)}),
    _cve(88002): ("GHSA-jqhh-cjmq-vmv6", "medium", {WEBUI: (">=0.5.0,<0.11.1",)}),
    _cve(88005): ("GHSA-4qg5-cxx4-g927", "medium", {WEBUI: (">=0.8.0,<0.9.0",)}),
}
#: The watcher's lane that lists each record when this section is left out: NVD's keyword search, or
#: the reviewed repository.
WATCH: dict[str, str] = {_cve(58201): "keyword", _cve(88002): "repo", _cve(88005): "repo"}
#: What each NVD record says, and the version field of its affected data.
SAYS: dict[str, tuple[tuple[str, ...], str]] = {
    _cve(58201): (("Lokka is a Model Context Protocol server for Microsoft 365", "Prior to 2.1.2",
                   "management.azure.com"), "< 2.1.2"),
    _cve(88002): (("Open WebUI", "From 0.5.0 until 0.11.1", "non-terminating walk"), ">= 0.5.0, < 0.11.1"),
    _cve(88005): (("Open WebUI", "From 0.8.0 until 0.9.0", "email domain allowlist"), ">= 0.8.0, < 0.9.0"),
}
#: The releases measured: for each record the lowest and highest its range lists and its fix, and on
#: `open-webui` the release before both ranges.
RELEASES: dict[tuple[str, str], tuple[str, ...]] = {
    LOKKA: ("0.1.0", "2.1.1", "2.1.2"),
    WEBUI: ("0.4.8", "0.5.0", "0.8.0", "0.8.12", "0.9.0", "0.11.0", "0.11.1"),
}
OSV_LANE = {ident: osv for ident, (osv, _level, _packages) in ROWS.items()}


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    record: dict[str, Any] = vuln["cve"]
    return record


def _text(cve: str) -> str:
    (text,) = [d["value"] for d in _nvd(cve)["descriptions"] if d["lang"] == "en"]
    return " ".join(text.split())


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def _osv(ident: str) -> dict[str, Any]:
    record: dict[str, Any] = json.loads((OSV / f"{ident}.json").read_text(encoding="utf-8"))
    return record


def _osv_entries(ident: str) -> list[dict[str, Any]]:
    return [e for ecosystem in ("npm", "PyPI") for e in advisory_feed.advisory_entries(_osv(ident), ecosystem)]


def _pysec(ident: str) -> tuple[str, ...]:
    """PyPI's own records of a row's flaw, which GitHub's advisory names; OSV serves both."""
    return tuple(a for a in _osv(OSV_LANE[ident]).get("aliases", []) if a.startswith("PYSEC-"))


def _page() -> list[dict[str, Any]]:
    data: list[dict[str, Any]] = json.loads((CANNED / f"{PAGE}.json").read_text(encoding="utf-8"))
    return data


def _repo_entries() -> list[dict[str, Any]]:
    rows = advisory_feed.load_repo_sources()
    return [e for a in _page() for e in advisory_feed.repo_advisory_entries(a, WEBUI_REPO, rows)]


def _purls(cve: str) -> set[str | None]:
    return {d.get("packageURL") for a in _nvd(cve).get("affected", []) for d in a.get("affectedData", [])}


def _project(root: Path, ecosystem: str, name: str, version: str) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    if ecosystem == "npm":
        (root / "package.json").write_text(
            json.dumps({"name": "demo", "version": "1.0.0", "dependencies": {name: version}}), encoding="utf-8")
    else:
        (root / "requirements.txt").write_text(f"{name}=={version}\n", encoding="utf-8")
    return root


def _named(root: Path) -> dict[str, str]:
    """Each id AAK-KNOWN-VULN-001 names in a scan of `root`, at the level the finding carries for the
    advisory that names it. One finding names every advisory of a release, at the highest of them."""
    named: dict[str, str] = {}
    for f in run_scan(project_root=root, rules=[KNOWN]).findings:
        for text, level in advisories(f):
            for ident in evidence_ids(text):
                named[ident] = level.value
    return named


_BOUND = re.compile(r"(<|>=)(.+)")


def _lists(ecosystem: str, version: str, specs: tuple[str, ...]) -> bool:
    """Whether a range as written above lists `version`, in the registry's order."""
    key = advisory_feed.version_order(ecosystem, version)
    assert key is not None, version

    def holds(part: str) -> bool:
        match = _BOUND.fullmatch(part)
        assert match, part
        op, bound = match.groups()
        other = advisory_feed.version_order(ecosystem, bound)
        assert other is not None, bound
        return key < other if op == "<" else key >= other

    return any(all(holds(p) for p in spec.split(",")) for spec in specs)


def _range(spec: str) -> dict[str, str]:
    """One of the specifier strings above as the feed writes a range."""
    out = {"introduced": "0"}
    for part in spec.split(","):
        match = _BOUND.fullmatch(part)
        assert match, part
        op, bound = match.groups()
        out["fixed" if op == "<" else "introduced"] = bound
    return out


def _got(entries: list[dict[str, Any]]) -> dict[tuple[str, str], tuple[list[dict[str, str]], list[str]]]:
    """Each entry's package, with its ranges and its exact versions."""
    got = {(e["ecosystem"], e["name"]): (sorted(e["ranges"], key=lambda r: sorted(r.items())),
                                         sorted(e.get("versions") or [])) for e in entries}
    assert len(got) == len(entries)
    return got


def _want(specs: tuple[str, ...]) -> tuple[list[dict[str, str]], list[str]]:
    return sorted((_range(s) for s in specs), key=lambda r: sorted(r.items())), []


# ---- the saved records ----------------------------------------------------------------------


def test_the_saved_nvd_records() -> None:
    """GitHub's records, which name no package by its URL, so NVD's lane of the feed maps none of
    them: the feed reads each from OSV."""
    for cve, (words, versions) in SAYS.items():
        record = _nvd(cve)
        assert (record["id"], record["sourceIdentifier"]) == (cve, CNA), cve
        assert _purls(cve) == {None}, cve
        assert _entries(cve) == [], cve
        for word in words:
            assert word in _text(cve), (cve, word)
        assert [v for a in record["affected"] for d in a["affectedData"] for v in d["versions"]] == [
            {"version": versions, "status": "affected"}], cve
    assert sorted(_nvd(cve)["published"][:10] for cve in ROWS) == ["2026-09-09", "2026-09-10", "2026-09-15"]


def test_the_osv_records() -> None:
    """GitHub's advisories, as OSV served them, each with the CVE id of its row and the range above on
    the package it names."""
    for ident, osv in OSV_LANE.items():
        record = _osv(osv)
        assert (record["id"], record.get("withdrawn")) == (osv, None), ident
        assert [a for a in record.get("aliases", []) if a.startswith("CVE-")] == [ident], ident
        assert _got(_osv_entries(osv)) == {p: _want(s) for p, s in ROWS[ident][2].items()}, ident


def test_pypi_s_twins() -> None:
    """PyPI's records name Open WebUI's two flaws on the same package, with the same ranges, by the
    row's CVE id and GitHub's advisory; Lokka, an npm package, has none."""
    pysec = {ident: _pysec(ident) for ident in OSV_LANE}
    assert pysec == {_cve(58201): (), _cve(88002): ("PYSEC-2026-3879",), _cve(88005): ("PYSEC-2026-4119",)}
    for ident, ids in pysec.items():
        for pid in ids:
            record = _osv(pid)
            assert (record["id"], record.get("withdrawn")) == (pid, None), pid
            assert {ident, OSV_LANE[ident]} <= set(record["aliases"]), pid
            assert _got(_osv_entries(pid)) == {p: _want(s) for p, s in ROWS[ident][2].items()}, pid


def test_the_canned_page() -> None:
    """The repository's two advisories, published, not withdrawn, under the rows' CVE ids, on the
    ranges above; GitHub's advisory database carries both under the same ids, so the repository's
    copies drop out as twins of OSV's."""
    by_id = {a["ghsa_id"]: a for a in _page()}
    assert sorted(by_id) == sorted(OSV_LANE[i] for i, lane in WATCH.items() if lane == "repo")
    for ident, lane in WATCH.items():
        if lane == "repo":
            advisory = by_id[OSV_LANE[ident]]
            assert (advisory["state"], advisory["withdrawn_at"], advisory["cve_id"]) == ("published", None, ident)
            entries = [e for e in _repo_entries() if e["id"] == OSV_LANE[ident]]
            assert _got(entries) == {p: _want(s) for p, s in ROWS[ident][2].items()}, ident
    kept, dropped = advisory_feed.without_twins(_all_entries(), _repo_entries())
    assert kept == [] and dropped == 2


# ---- the feed -------------------------------------------------------------------------------


def _refresh() -> Any:
    spec = importlib.util.spec_from_file_location("refresh_bundled_batch_1226i",
                                                  REPO / "scripts" / "refresh_bundled_advisories.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _all_entries() -> list[dict[str, Any]]:
    return [e for ident, osv in OSV_LANE.items() for record in (osv, *_pysec(ident)) for e in _osv_entries(record)]


def _feed_document() -> dict[str, Any]:
    """A bundled feed holding only what these records give, read as the refresh reads them and kept
    to the bundle's lane: OSV's entries from GitHub's advisories and PyPI's records, and the
    repository's entries from the saved page."""
    lane = _refresh().bundle_lane
    return {"generated_at": "2026-12-26T12:00:00Z", "source": "test",
            "entries": [e for e in _all_entries() if lane(e["ecosystem"], e["name"]) is not None],
            "nvd": [], "launch": [],
            "repo_advisories": [e for e in _repo_entries() if lane(e["ecosystem"], e["name"]) is not None]}


@pytest.fixture(scope="module")
def _feed_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    path = tmp_path_factory.mktemp("feed") / "advisories.json"
    path.write_text(json.dumps(_feed_document()), encoding="utf-8")
    return path


@pytest.fixture
def built_feed(_feed_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", _feed_path)
    return _feed_path


def test_the_bundle_s_lane_admits_lokka_through_agent_packages() -> None:
    """`@merill/lokka` holds none of the words the lane reads in a name, so only `AGENT_PACKAGES`
    admits it; `open-webui` comes in through its reviewed repository row."""
    refresh = _refresh()
    assert {p: refresh.bundle_lane(*p) for p in RELEASES} == {
        LOKKA: "AGENT_PACKAGES", WEBUI: "data/repo_advisory_sources.json"}
    assert LOKKA[1] in refresh.AGENT_PACKAGES[LOKKA[0]]
    assert len(_feed_document()["entries"]) == len(_all_entries()) == 5


def _table(ecosystem: str, name: str) -> dict[str, tuple[str, tuple[str, ...]]]:
    """Each record the feed names a package's releases by, with its level and ranges."""
    return {i: (level, packages[(ecosystem, name)]) for i, (_osv_id, level, packages) in ROWS.items()
            if (ecosystem, name) in packages}


_CASES = [(ecosystem, name, version) for (ecosystem, name), versions in RELEASES.items() for version in versions]


@pytest.mark.parametrize(("ecosystem", "name", "version"), _CASES)
def test_the_feed_names_each_record_on_the_releases_its_range_lists(
        tmp_path: Path, built_feed: Path, ecosystem: str, name: str, version: str) -> None:
    """On each release measured, AAK-KNOWN-VULN-001 names exactly the records whose ranges list it,
    each at its level, and none on a fix."""
    table = _table(ecosystem, name)
    named = _named(_project(tmp_path, ecosystem, name, version))
    assert {i: level for i, level in named.items() if i in table} == {
        i: level for i, (level, specs) in table.items() if _lists(ecosystem, version, specs)}


def test_each_record_has_a_release_named_and_one_not() -> None:
    """The releases measured hold, for every record, one its range lists, one it does not, and its
    fix."""
    for (ecosystem, name), versions in RELEASES.items():
        for ident, (_level, specs) in _table(ecosystem, name).items():
            assert any(_lists(ecosystem, v, specs) for v in versions), (name, ident)
            assert any(not _lists(ecosystem, v, specs) for v in versions), (name, ident)
            for spec in specs:
                assert spec.rpartition("<")[2] in versions, (name, ident, spec)


# ---- the rules beside them ------------------------------------------------------------------


def test_no_rule_cites_these_records() -> None:
    for ident in (*ROWS, *OSV_LANE.values(), "PYSEC-2026-3879", "PYSEC-2026-4119"):
        assert not [r for r, d in RULES.items() if ident in (*d.cve_references, *d.incident_references)], ident


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1226i", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 200   # measures the dedup, not the cap
    return module


#: The dry runs' 119 days, and a window one day longer, which reaches Open WebUI's two.
_DRY_RUNS = 24 * 119
_REACHES = 24 * 120


def _keyword(word: str) -> list[dict[str, Any]]:
    """NVD's keyword search over the saved records: those whose text holds the word."""
    return [{"cve": _nvd(cve)} for cve in ROWS if word.lower() in _text(cve).lower()]


def _repo_http(url: str, _token: str) -> object:
    return _page() if f"/repos/{WEBUI_REPO}/security-advisories" in url else []


def _lane(entry: dict[str, Any]) -> str:
    """The lane that listed a watcher record, read from the source it names."""
    source = str(entry.get("source") or "")
    if source.startswith(f"GitHub repository advisory ({WEBUI_REPO})"):
        return "repo"
    assert source == "", source
    return "keyword"


def _dry_run(w: Any, ledger: Path, state: Path, hours: int) -> list[dict[str, Any]]:
    package = [{"cve": _nvd(cve)} for cve in ROWS]
    packages = [p for p in w.pinned_packages() if p in {p for i in ROWS for p in ROWS[i][2]}]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None, fetcher=_keyword,
        osv_source=lambda suppressed: w.osv_records(
            suppressed, packages=packages, window_hours=hours, http=lambda *_a: {"results": []},
            scorer=lambda _cve: None, now=NOW),
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": package}], window_hours=hours, now=NOW),
        repo_source=lambda suppressed: w.repo_advisory_records(
            suppressed, sources=[s for s in w.advisory_feed.load_repo_sources() if s.repo == WEBUI_REPO],
            http=_repo_http, token="t", window_hours=hours, now=NOW),
    )
    return sorted(found, key=lambda entry: str(entry["id"]))


_HEADING = re.compile(r"\n## 2026-12-26 \((?:i, unreleased|v\d+\.\d+\.\d+, i)\): 3 records ")
_LABEL = re.compile(r"\((?:i, unreleased|v\d+\.\d+\.\d+, i)\)")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3}|PYSEC-\d{4}-\d+)\b")
_SECTION_DATE = re.compile(r"\n## (\d{4}-\d{2}-\d{2}) ")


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


def test_no_package_lane_reads_them() -> None:
    """No pin table names either package, so neither OSV's lane nor NVD's package lane of the
    watcher reads them; the keyword search finds Lokka's record, and Open WebUI's are read only from
    the repository."""
    w = _watcher()
    assert not {p for i in ROWS for p in ROWS[i][2]} & set(w.pinned_packages())
    assert [cve for cve in ROWS if any(k in _text(cve).lower() for k in w.KEYWORDS)] == [_cve(58201)]


def test_the_watcher_files_none(tmp_path: Path) -> None:
    w = _watcher()
    w.CHANGELOG_PATH = LEDGER
    assert set(ROWS) <= w._already_tracked()
    assert _dry_run(w, LEDGER, tmp_path / "state.json", _REACHES) == []


def test_without_this_section_the_watcher_files_all_three(tmp_path: Path) -> None:
    """In a window that reaches Open WebUI's two advisories; none comes titled as a stale floor."""
    (tmp_path / "ledger.md").write_text(_without_section(), encoding="utf-8")
    found = _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json", _REACHES)
    assert {entry["id"]: _lane(entry) for entry in found} == WATCH
    assert not [entry for entry in found if entry.get("title", "").startswith("pin floor stale: ")]


def test_the_dry_runs_119_days_miss_open_webui_s_two(tmp_path: Path) -> None:
    """The repository published both just before the 119 days the dry runs read back, so without this
    section those 119 days list only Lokka's record."""
    published = sorted(a["published_at"] for a in _page())
    assert published == ["2026-08-29T10:45:07Z", "2026-08-29T10:57:26Z"]
    start = NOW - timedelta(hours=_DRY_RUNS)
    for stamp in published:
        assert NOW - timedelta(hours=_REACHES) < datetime.fromisoformat(stamp.replace("Z", "+00:00")) < start
    (tmp_path / "ledger.md").write_text(_without_section(), encoding="utf-8")
    found = _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json", _DRY_RUNS)
    assert [entry["id"] for entry in found] == [_cve(58201)]


# ---- the ledger -----------------------------------------------------------------------------


def _rows() -> dict[str, str]:
    return {line.split(" | ")[0][2:]: line for line in _section().splitlines() if line.startswith("| CVE-")}


def _cvss(row: str) -> float:
    return float(row.split(" | ")[1].split(" ")[0])


def _cell(cve: str) -> str:
    """A row's CVSS cell: NVD's score (`pick_cvss`), the one the watcher would file the record with,
    marked when it is CVSS 4.0."""
    picked = _watcher().pick_cvss(_nvd(cve)["metrics"])
    assert picked is not None, cve
    return f"{picked['score']:.1f}" + (" (4.0)" if picked["version"] == "4.0" else "")


def _range_words(spec: str) -> str:
    """How a row writes one of the ranges above."""
    bits = dict(_BOUND.fullmatch(part).groups() for part in spec.split(","))  # type: ignore[union-attr]
    return f"from {bits['>=']} below {bits['<']}" if ">=" in bits else f"below {bits['<']}"


def test_one_row_per_record_by_score() -> None:
    rows = _rows()
    assert set(rows) == set(ROWS)
    scores = [_cvss(row) for row in rows.values()]
    assert scores == sorted(scores, reverse=True)
    for cve, (osv, level, packages) in ROWS.items():
        row = rows[cve]
        assert row.rstrip().endswith("| not filed |"), row
        assert row.split(" | ")[1] == _cell(cve), cve
        assert "**Advisory feed**" in row and "out of scope" not in row.lower(), cve
        assert f" at {level.upper()} " in row and f"({osv})" in row, cve
        for (_ecosystem, name), specs in packages.items():
            assert f"| `{name}` (" in row, cve
            for spec in specs:
                assert _range_words(spec) in row, (cve, spec)
                assert f"not on {spec.rpartition('<')[2]}, measured" in row, (cve, spec)


def test_the_heading_counts_match_the_rows() -> None:
    heading = _section().splitlines()[1]
    assert _LABEL.sub("(LABEL)", heading, count=1) == (
        f"## 2026-12-26 (LABEL): {len(_rows())} records the watcher has not filed, {len(ROWS)} left to the "
        "advisory feed")


def test_the_section_names_no_record_another_section_names() -> None:
    """PyPI's records, which no section names, are named in words."""
    named = set(_IDS.findall(_section()))
    assert named == {*ROWS, *OSV_LANE.values()}
    assert not named & set(_IDS.findall(_without_section()))


def test_the_section_sits_at_the_top_of_the_ledger() -> None:
    text, start, _end = _bounds()
    assert all(m.group(1) >= "2026-12-26" for m in _SECTION_DATE.finditer(text) if m.start() < start)


def _latency() -> Any:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1226i", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_latency_page_reads_the_rows() -> None:
    shipped, out_of_scope = _latency().parse_ledger(LEDGER.read_text(encoding="utf-8"))
    for cve in ROWS:
        assert cve in shipped and cve not in out_of_scope, cve
        assert shipped[cve][0].isoformat() == "2026-12-26", cve


def test_the_published_dates_come_from_the_saved_records() -> None:
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    for cve in ROWS:
        assert published[cve] == _nvd(cve)["published"], cve
