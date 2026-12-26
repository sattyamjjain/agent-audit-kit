"""A CVE record's explicit floor below the one the feed infers from a repository advisory wins.

n8n's advisory for CVE-2026-130167 (GHSA-q8rc-7m84-mfvj) writes its npm ranges as `< 2.48.3`,
`< 2.47.6` and `< 3.2.2`. The feed reads them one range per release line
(`advisory_feed._by_release_line`), which starts the third at 3.0.0, and npm has no 3.x
release, while the record GitHub's CNA filed for the CVE states `>= 2.49.0, < 3.2.2`. The
refresh that builds the bundled feed now reads NVD's copy of that record for each advisory
whose start it guesses (`advisory_feed.release_line_record`,
`scripts/refresh_bundled_advisories.py`), and the record's lower start wins
(kb/decisions/2026-12-26-feed-follows-a-cve-record-s-lower-explicit-floor.md). n8n's
CVE-2026-130166 moves with it: its record starts the 2.x range at 2.0.0-rc.0, below the
inferred 2.0.0.

The NVD records are the API's answers saved under tests/fixtures/nvd_cna, the advisories the
saved n8n page under tests/fixtures/repo_advisories. Nothing here touches the network.
"""

from __future__ import annotations

import copy
import importlib.util
import io
import json
import urllib.parse
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit import advisory_feed, nvd_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.malicious_feed import Range
from agent_audit_kit.scanners.known_vulns import evidence_ids

HERE = Path(__file__).parent
REPO = HERE.parent
NVD_CNA = HERE / "fixtures" / "nvd_cna"
N8N_PAGE = HERE / "fixtures" / "repo_advisories" / "n8n-io_n8n_2026-11-13_and_12-10.json"
FIXTURE = HERE / "fixtures" / "cves" / "cve-2026-130167-n8n"
KNOWN_RULE = "AAK-KNOWN-VULN-001"
N8N = "n8n-io/n8n"
FLOOR_CVE, FLOOR_GHSA = "CVE-2026-130167", "GHSA-q8rc-7m84-mfvj"
RC_CVE, RC_GHSA = "CVE-2026-130166", "GHSA-m7qq-gm3x-v79g"


def _load_refresh() -> Any:
    spec = importlib.util.spec_from_file_location(
        "refresh_bundled_record_floor", REPO / "scripts" / "refresh_bundled_advisories.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


refresh = _load_refresh()


def _answer(cve: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))
    return data


def _record(cve: str) -> dict[str, Any]:
    vuln: dict[str, Any] = _answer(cve)["vulnerabilities"][0]
    return vuln


def _page() -> list[dict[str, Any]]:
    data: list[dict[str, Any]] = json.loads(N8N_PAGE.read_text(encoding="utf-8"))
    return data


def _advisory(cve: str) -> dict[str, Any]:
    (found,) = [a for a in _page() if a.get("cve_id") == cve]
    return found


def _npm(*rows: tuple[str, str | None, str | None]) -> list[Range]:
    return [Range(introduced, fixed, last, "npm") for introduced, fixed, last in rows]


def _rows() -> tuple[advisory_feed.RepoSource, ...]:
    return tuple(advisory_feed.load_repo_sources())


# ---- what the records state ----------------------------------------------------------------------


def test_the_records_state_each_range_with_its_start() -> None:
    assert nvd_feed.repo_record_ranges(_record(FLOOR_CVE), N8N, ("npm",)) == {
        "npm": _npm(("0", "2.47.6", None), ("2.48.0", "2.48.3", None), ("2.49.0", "3.2.2", None))}
    assert nvd_feed.repo_record_ranges(_record(RC_CVE), N8N, ("npm",)) == {
        "npm": _npm(("0", "1.123.90", None), ("2.0.0-rc.0", "2.14.0", None))}


def test_the_record_s_vendor_and_product_are_the_repository_s_owner_and_name() -> None:
    assert nvd_feed.repo_record_ranges(_record(FLOOR_CVE), "N8N-IO/N8N", ("npm",)) != {}
    for repo in ("n8n-io/n8n-docs", "other/n8n", "n8n"):
        assert nvd_feed.repo_record_ranges(_record(FLOOR_CVE), repo, ("npm",)) == {}


def test_a_record_whose_versions_cannot_be_read_states_nothing() -> None:
    record = copy.deepcopy(_record(FLOOR_CVE))
    record["cve"]["affected"][0]["affectedData"][0]["versions"] = [{"version": "n/a", "status": "affected"}]
    assert nvd_feed.repo_record_ranges(record, N8N, ("npm",)) == {}


def test_a_rejected_record_states_nothing() -> None:
    record = copy.deepcopy(_record(FLOOR_CVE))
    record["cve"]["vulnStatus"] = "Rejected"
    assert nvd_feed.repo_record_ranges(record, N8N, ("npm",)) == {}


# ---- which advisories ask for a record ------------------------------------------------------------


def test_only_the_advisories_whose_start_is_guessed_ask_for_their_record() -> None:
    """Three more advisories on the page carry CVE ids; their ranges are read as written."""
    asked = {a["ghsa_id"]: advisory_feed.release_line_record(a, N8N, _rows()) for a in _page()}
    assert sum(1 for a in _page() if a.get("cve_id")) == 5
    assert {ghsa: cve for ghsa, cve in asked.items() if cve} == {FLOOR_GHSA: FLOOR_CVE, RC_GHSA: RC_CVE}


@pytest.mark.parametrize("change", [
    {"cve_id": None},
    {"cve_id": "CVE-2026-130167x"},
    {"state": "draft"},
    {"withdrawn_at": "2026-12-01T00:00:00Z"},
    {"ghsa_id": "not-a-ghsa"},
])
def test_an_advisory_the_feed_does_not_read_asks_for_nothing(change: dict[str, Any]) -> None:
    assert advisory_feed.release_line_record({**_advisory(FLOOR_CVE), **change}, N8N, _rows()) is None


def test_a_repository_no_row_names_asks_for_nothing() -> None:
    assert advisory_feed.release_line_record(_advisory(FLOOR_CVE), "other/n8n", _rows()) is None


def test_an_advisory_naming_two_packages_in_one_registry_takes_no_record() -> None:
    """The record names the repository, not a package, so with two names it cannot say whose
    range it states."""
    advisory = copy.deepcopy(_advisory(FLOOR_CVE))
    advisory["vulnerabilities"].append({"package": {"ecosystem": "npm", "name": "n8n-nodes-base"},
                                        "vulnerable_version_range": "< 9.0.0", "patched_versions": ">= 9.0.0"})
    assert advisory_feed.release_line_record(advisory, N8N, _rows()) is None
    (entry,) = advisory_feed.repo_advisory_entries(advisory, N8N, _rows(), {"npm": _npm(("2.49.0", "3.2.2", None))})
    assert entry["ranges"][2] == {"introduced": "3.0.0", "fixed": "3.2.2"}


# ---- the record's start ---------------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "before", "after"), [
    (FLOOR_CVE,
     [{"introduced": "2.48.0", "fixed": "2.48.3"}, {"introduced": "0", "fixed": "2.47.6"},
      {"introduced": "3.0.0", "fixed": "3.2.2"}],
     [{"introduced": "2.48.0", "fixed": "2.48.3"}, {"introduced": "0", "fixed": "2.47.6"},
      {"introduced": "2.49.0", "fixed": "3.2.2"}]),
    (RC_CVE,
     [{"introduced": "0", "fixed": "1.123.90"}, {"introduced": "2.0.0", "fixed": "2.14.0"}],
     [{"introduced": "0", "fixed": "1.123.90"}, {"introduced": "2.0.0-rc.0", "fixed": "2.14.0"}]),
])
def test_the_record_s_lower_start_wins(cve: str, before: list[dict[str, str]], after: list[dict[str, str]]) -> None:
    record = nvd_feed.repo_record_ranges(_record(cve), N8N, advisory_feed.ADVISORY_ECOSYSTEMS)
    (without,) = advisory_feed.repo_advisory_entries(_advisory(cve), N8N, _rows())
    (with_record,) = advisory_feed.repo_advisory_entries(_advisory(cve), N8N, _rows(), record)
    assert (without["ranges"], with_record["ranges"]) == (before, after)
    assert {k: v for k, v in with_record.items() if k != "ranges"} == {k: v for k, v in without.items()
                                                                        if k != "ranges"}


THREE_LINES = _npm(("0", "2.48.3", None), ("0", "2.47.6", None), ("0", "3.2.2", None))
GUESSED = _npm(("2.48.0", "2.48.3", None), ("0", "2.47.6", None), ("3.0.0", "3.2.2", None))


@pytest.mark.parametrize(("stated", "expected"), [
    (_npm(("2.49.0", "3.2.2", None)), GUESSED[:2] + _npm(("2.49.0", "3.2.2", None))),
    # The lowest of two stated starts, in either order.
    (_npm(("2.49.0", "3.2.2", None), ("2.45.0", "3.2.2", None)), GUESSED[:2] + _npm(("2.45.0", "3.2.2", None))),
    (_npm(("2.45.0", "3.2.2", None), ("2.49.0", "3.2.2", None)), GUESSED[:2] + _npm(("2.45.0", "3.2.2", None))),
    # A stated start on the line the reading starts the range on, or above it, changes nothing.
    (_npm(("3.0.0", "3.2.2", None)), GUESSED),
    (_npm(("3.1.0", "3.2.2", None)), GUESSED),
    # Nor does a stated range with no start, one with another end, or a start npm cannot order.
    (_npm(("0", "3.2.2", None)), GUESSED),
    (_npm(("2.49.0", "3.2.3", None)), GUESSED),
    (_npm(("2.49.0", None, "3.2.2")), GUESSED),
    (_npm(("2.x", "3.2.2", None)), GUESSED),
    # A start the record gives for a range the reading keeps open is not read.
    (_npm(("1.0.0", "2.47.6", None)), GUESSED),
    # The reading's own start on the 2.48 line moves too, when the record states a lower one.
    (_npm(("2.47.9", "2.48.3", None)), _npm(("2.47.9", "2.48.3", None)) + GUESSED[1:]),
])
def test_a_stated_start_only_lowers_a_guessed_one(stated: list[Range], expected: list[Range]) -> None:
    assert advisory_feed._by_release_line(THREE_LINES, stated) == expected


def test_a_stated_range_with_no_start_moves_nothing_where_the_registry_orders_0() -> None:
    """PEP 440 orders "0" below every release, so read as a start it would open the range."""
    ranges = [Range("0", "1.5.0", None, "PyPI"), Range("0", "2.3.0", None, "PyPI")]
    guessed = [ranges[0], Range("2.0.0", "2.3.0", None, "PyPI")]
    assert advisory_feed._by_release_line(ranges, [Range("0", "2.3.0", None, "PyPI")]) == guessed
    assert advisory_feed._by_release_line(ranges, [Range("1.9.0", "2.3.0", None, "PyPI")]) == (
        ranges[:1] + [Range("1.9.0", "2.3.0", None, "PyPI")])


def test_a_stated_start_keeps_a_range_the_guess_left_empty() -> None:
    """`< 2.50.0` after `< 2.49.7` names nothing on the 2.50 line and is dropped, unless the
    record starts it lower."""
    ranges = _npm(("0", "2.49.7", None), ("0", "2.50.0", None))
    assert advisory_feed._by_release_line(ranges) == ranges[:1]
    assert advisory_feed._by_release_line(ranges, _npm(("2.49.8", "2.50.0", None))) == (
        ranges[:1] + _npm(("2.49.8", "2.50.0", None)))


@pytest.mark.parametrize("ranges", [
    _npm(("0", "2.50.2", None), ("0", "2.50.7", None)),              # two ends on one minor line
    _npm(("1.0.0", "1.123.112", None), ("2.0.0", "2.50.19", None)),  # both have a start
])
def test_ranges_read_as_written_take_no_stated_start(ranges: list[Range]) -> None:
    stated = [Range("1.5.0", row.fixed, row.last_affected, "npm") for row in ranges]
    assert advisory_feed._by_release_line(ranges, stated) == ranges


# ---- the refresh ----------------------------------------------------------------------------------


class _Answer:
    def __init__(self, body: bytes) -> None:
        self._body, self.headers = body, {"Link": ""}

    def read(self, _size: int = -1) -> bytes:
        return self._body

    def __enter__(self) -> _Answer:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None


def _github(request: Any, timeout: float | None = None) -> _Answer:
    body = json.dumps(_page()) if f"/repos/{N8N}/" in request.full_url else "[]"
    return _Answer(body.encode("utf-8"))


def _nvd(asked: list[tuple[str, str | None]], answers: dict[str, dict[str, Any]] | None = None) -> Any:
    def opener(request: Any, timeout: float | None = None) -> io.BytesIO:
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(request.full_url).query)
        (cve,) = query["cveId"]
        asked.append((request.full_url, request.get_header("Apikey")))
        answer = (answers or {}).get(cve) or _answer(cve)
        return io.BytesIO(json.dumps(answer).encode("utf-8"))

    return opener


@pytest.mark.parametrize(("api_key", "pause"), [(None, nvd_feed.REQUEST_INTERVAL),
                                                ("k0", nvd_feed.REQUEST_INTERVAL_WITH_KEY)])
def test_the_refresh_reads_the_two_records_paced(api_key: str | None, pause: float) -> None:
    asked: list[tuple[str, str | None]] = []
    slept: list[float] = []
    reader = refresh.nvd_record_ranges(api_key=api_key, opener=_nvd(asked), sleep=slept.append)
    rows = [row for row in _rows() if row.repo == N8N]
    out = refresh.fetch_repo_advisories(rows, "t0", opener=_github, record_ranges=reader)
    assert asked == [(f"{nvd_feed.NVD_API}?cveId={FLOOR_CVE}", api_key), (f"{nvd_feed.NVD_API}?cveId={RC_CVE}", api_key)]
    assert slept == [pause]
    ranges = {e["id"]: e["ranges"] for e in out}
    assert ranges[FLOOR_GHSA][2] == {"introduced": "2.49.0", "fixed": "3.2.2"}
    assert ranges[RC_GHSA][1] == {"introduced": "2.0.0-rc.0", "fixed": "2.14.0"}


def test_without_a_reader_the_refresh_reads_no_record() -> None:
    rows = [row for row in _rows() if row.repo == N8N]
    out = refresh.fetch_repo_advisories(rows, "t0", opener=_github)
    assert {e["id"]: e["ranges"] for e in out}[FLOOR_GHSA][2] == {"introduced": "3.0.0", "fixed": "3.2.2"}


def test_a_cve_nvd_holds_no_record_of_keeps_the_guess() -> None:
    empty = {"resultsPerPage": 0, "startIndex": 0, "totalResults": 0, "vulnerabilities": []}
    reader = refresh.nvd_record_ranges(opener=_nvd([], {FLOOR_CVE: empty, RC_CVE: empty}), sleep=lambda _s: None)
    rows = [row for row in _rows() if row.repo == N8N]
    out = refresh.fetch_repo_advisories(rows, "t0", opener=_github, record_ranges=reader)
    assert {e["id"]: e["ranges"] for e in out}[FLOOR_GHSA][2] == {"introduced": "3.0.0", "fixed": "3.2.2"}


def test_a_record_nvd_cannot_serve_fails_the_refresh() -> None:
    def down(_request: Any, timeout: float | None = None) -> io.BytesIO:
        raise OSError("HTTP Error 503")

    reader = refresh.nvd_record_ranges(opener=down, sleep=lambda _s: None)
    rows = [row for row in _rows() if row.repo == N8N]
    with pytest.raises(refresh.RefreshError, match=f"^NVD's record of {FLOOR_CVE}: OSError: HTTP Error 503"):
        refresh.fetch_repo_advisories(rows, "t0", opener=_github, record_ranges=reader)


# ---- a feed the refresh builds -------------------------------------------------------------------


@pytest.fixture
def built_feed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The `repo_advisories` list the refresh builds for the n8n row from the saved page and
    records (`fetch_repo_advisories` with `nvd_record_ranges`), as the bundled feed. The shipped
    file is not read: it changes at each release cut's refresh."""
    rows = [row for row in _rows() if row.repo == N8N]
    reader = refresh.nvd_record_ranges(opener=_nvd([]), sleep=lambda _s: None)
    entries = refresh.fetch_repo_advisories(rows, "t0", opener=_github, record_ranges=reader)
    path = tmp_path / "feed" / "advisories.json"
    path.parent.mkdir()
    path.write_text(json.dumps({"generated_at": "2026-12-26T06:00:00Z", "source": "test", "entries": [], "nvd": [],
                                "launch": [], "repo_advisories": entries}), encoding="utf-8")
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", path)
    return path


def _named(root: Path) -> set[str]:
    named: set[str] = set()
    for f in run_scan(project_root=root, rules=[KNOWN_RULE]).findings:
        if f.rule_id == KNOWN_RULE:
            named.update(evidence_ids(f.evidence))
    return named


def _n8n(tmp_path: Path, version: str) -> Path:
    root = tmp_path / "project"
    root.mkdir()
    (root / "package.json").write_text(json.dumps({"name": "demo", "version": "1.0.0",
                                                   "dependencies": {"n8n": version}}), encoding="utf-8")
    return root


@pytest.mark.parametrize(("version", "reported"), [
    ("2.49.0", True), ("2.49.9", True), ("2.50.1", True), ("2.50.20", True),
    ("2.48.2", True),                     # the 2.48 line's own range, which the advisory states
    ("2.48.3", False), ("2.48.8", False),  # above the 2.48.3 fix, below the record's 2.49.0 floor
    ("2.47.7", False),
])
def test_n8n_2_49_0_to_2_50_20_is_reported_and_2_48_8_is_not(tmp_path: Path, built_feed: Path, version: str,
                                                              reported: bool) -> None:
    assert (FLOOR_CVE in _named(_n8n(tmp_path, version))) is reported


@pytest.mark.parametrize(("version", "reported"), [
    ("2.0.0-rc.0", True), ("2.0.0-rc.4", True), ("2.0.0", True), ("2.13.0", True),
    ("2.14.0", False), ("1.123.90", False),
])
def test_n8n_s_2_0_0_release_candidates_are_reported_for_cve_2026_130166(tmp_path: Path, built_feed: Path,
                                                                        version: str, reported: bool) -> None:
    assert (RC_CVE in _named(_n8n(tmp_path, version))) is reported


@pytest.mark.parametrize(("fixture", "reported"), [("vulnerable", True), ("negative", False)])
def test_the_fixtures(built_feed: Path, fixture: str, reported: bool) -> None:
    assert (FLOOR_CVE in _named(FIXTURE / fixture)) is reported
