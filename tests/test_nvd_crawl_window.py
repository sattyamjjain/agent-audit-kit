"""NVD records that change while `aak update` pages its window are kept (`nvd_feed`).

On 21 Dec 2026 two runs of scripts/refresh_bundled_advisories.py, 48 minutes apart,
each returned 921 NVD rows and each missed a different record. NVD's CVE API sorts a
query's records by `published`, oldest first, and leaves out a record changed after
the window's end; that evening NVD changed about 13 records a minute, about four
between two pages. The first run lost CVE-2026-156181 (litellm): CISA's ADP changed it
at 18:20:11, 2.5 minutes after the window's end, before its page, among the newest,
was read. The second skipped CVE-2026-150240 (@tapflowio/android-agent), unchanged
since 17 Dec: a record below the page being read left the window, and every record
after it moved down one index, it onto one already read. These tests page a fake NVD
that answers as NVD documents its API and changes records between two answers.
Nothing is fetched.
"""

from __future__ import annotations

import io
import json
import random
import urllib.parse
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

import pytest

from agent_audit_kit import nvd_feed

NOW = datetime(2026, 10, 30, 9, 0, tzinfo=timezone.utc)
INSIDE = "2026-10-29T00:00:00.000"


def _id(n: int) -> str:
    return f"CVE-2026-{90100 + n}"


def _record(n: int, *, modified: str = INSIDE, name: str = "", published: str = "") -> dict[str, Any]:
    """Record `n`, published `n` hours after 1 Sep 2026, naming PyPI's `pkg-<n>` (or `name`)."""
    when = published or (datetime(2026, 9, 1) + timedelta(hours=n)).strftime("%Y-%m-%dT%H:%M:%S.000")
    return {"cve": {
        "id": _id(n), "sourceIdentifier": "cna@example.com", "vulnStatus": "Received",
        "published": when, "lastModified": modified, "metrics": {},
        "affected": [{"source": "cna@example.com", "affectedData": [{
            "vendor": "example", "product": f"p{n}", "packageURL": f"pkg:pypi/{name or f'pkg-{n}'}",
            "versions": [{"version": "0", "lessThan": "1.0.0", "versionType": "python", "status": "affected"}],
        }]}],
    }}


class _Clock:
    """The time `fetch` and the fake NVD share: each answer takes 20 seconds, each pause its own."""

    def __init__(self) -> None:
        self.now = NOW
        self.sleeps: list[float] = []

    def __call__(self) -> datetime:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += timedelta(seconds=seconds)


class _Nvd:
    """NVD's CVE API as its documentation describes it: the records whose `lastModified`
    is inside [lastModStartDate, lastModEndDate], sorted by `published`, `resultsPerPage`
    of them from `startIndex`, and `totalResults`. Once answer n is given, `after[n]`
    changes records. From answer `capped_from` on, a page holds at most `cap` records."""

    def __init__(self, records: list[dict[str, Any]], after: dict[int, list[Callable[[_Nvd], None]]] | None = None,
                 cap: int = 0, capped_from: int = 1) -> None:
        self.records = {r["cve"]["id"]: r for r in records}
        self.after = after or {}
        self.cap, self.capped_from = cap, capped_from
        self.clock = _Clock()
        self.queries: list[dict[str, str]] = []

    def __call__(self, request: Any, timeout: float | None = None) -> io.BytesIO:
        query = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(request.full_url).query).items()}
        self.queries.append(query)
        low, high = query["lastModStartDate"], query["lastModEndDate"]
        inside = sorted((r for r in self.records.values() if low <= r["cve"]["lastModified"] <= high),
                        key=lambda r: (r["cve"]["published"], r["cve"]["id"]))
        start, size = int(query["startIndex"]), int(query["resultsPerPage"])
        if self.cap and len(self.queries) >= self.capped_from:
            size = min(size, self.cap)
        answer = {"resultsPerPage": size, "startIndex": start, "totalResults": len(inside), "format": "NVD_CVE",
                  "version": "2.0", "vulnerabilities": inside[start:start + size]}
        body = json.dumps(answer).encode()
        self.clock.now += timedelta(seconds=20)
        for change in self.after.get(len(self.queries), ()):
            change(self)
        return io.BytesIO(body)

    def windows(self) -> list[tuple[str, str]]:
        return [(q["lastModStartDate"], q["lastModEndDate"]) for q in self.queries]


def _change(n: int, name: str = "") -> Callable[[_Nvd], None]:
    """NVD changes record `n` now: its `lastModified` moves past the window's end."""
    def apply(nvd: _Nvd) -> None:
        moment = nvd.clock.now.strftime("%Y-%m-%dT%H:%M:%S") + ".500"
        nvd.records[_id(n)] = _record(n, modified=moment, name=name)
    return apply


def _fetch(nvd: _Nvd, **kwargs: Any) -> nvd_feed.Fetched:
    return nvd_feed.fetch(120, opener=nvd, sleep=nvd.clock.sleep, now=NOW, page_size=2, rows=(), launch_rows=(),
                          **kwargs)


def _names(fetched: nvd_feed.Fetched) -> list[str]:
    return sorted(entry["name"] for entry in fetched.entries)


def _all(count: int) -> list[str]:
    return sorted(f"pkg-{n}" for n in range(count))


# ---- the three shapes of 21 Dec -----------------------------------------------------------------


def test_a_record_that_leaves_the_window_moves_no_other_out_of_reach() -> None:
    """CVE-2026-150240's shape: record 0, below the next page, leaves the window, and
    record 2 moves onto index 1. Paged upward, the next page starts at index 2 and
    record 2 is never read. The clock stands still here, so no top-up runs: the
    paging alone must read it."""
    nvd = _Nvd([_record(n) for n in range(6)], after={1: [_change(0)]})
    fetched = _fetch(nvd)
    assert _names(fetched) == _all(6)
    assert fetched.tally.records == 6
    assert [q["startIndex"] for q in nvd.queries] == ["0", "4", "2", "0"]


def test_a_record_nvd_changes_before_its_page_is_read_is_read_by_the_top_up() -> None:
    """CVE-2026-156181's shape: record 2 changes before any page holds it, so no query
    of the window returns it. The top-up reads the records changed from the window's
    end to the moment it starts, and the window's end moves there."""
    nvd = _Nvd([_record(n) for n in range(6)], after={1: [_change(2, name="pkg-2-new")]})
    progress: list[tuple[int, int]] = []
    fetched = _fetch(nvd, clock=nvd.clock, progress=lambda done, expected: progress.append((done, expected)))
    assert _names(fetched) == sorted([*_all(6)[:2], "pkg-2-new", *_all(6)[3:]])
    assert fetched.tally.records == 6
    main, top_up = nvd.windows()[0], nvd.windows()[-1]
    assert main == ("2026-07-02T09:00:00.000", "2026-10-30T09:00:00.000")
    assert top_up == ("2026-10-30T09:00:00.000", "2026-10-30T09:01:44.000")
    assert fetched.window == {"field": "lastModified", "start": "2026-07-02T09:00:00Z",
                              "end": "2026-10-30T09:01:44Z", "days": 120}
    assert nvd.clock.sleeps == [nvd_feed.REQUEST_INTERVAL] * 4 and fetched.pages == 5
    assert progress == [(1, 3), (2, 3), (3, 3), (4, 4)]


@pytest.mark.parametrize("first, second", [("2026-10-29T00:00:00.000", "2026-10-29T12:00:00.000"),
                                           ("2026-10-29T12:00:00.000", "2026-10-29T00:00:00.000")])
def test_a_record_read_twice_is_counted_once_from_its_newest_copy(first: str, second: str) -> None:
    """Two pages that both hold record 1, as a page read again after the results moved
    does, and as a top-up does with a record changed after it was read. The copy with
    the later `lastModified` is converted and counted, whichever came first."""
    names = {"2026-10-29T00:00:00.000": "pkg-old", "2026-10-29T12:00:00.000": "pkg-new"}
    unmapped = {"cve": {"id": _id(7), "sourceIdentifier": "cna@example.com", "lastModified": INSIDE, "affected": [
        {"source": "cna@example.com", "affectedData": [{"vendor": "acme", "product": "widget", "versions": []}]}]}}
    pages = [[_record(0), _record(1, modified=first, name=names[first]), unmapped],
             [_record(1, modified=second, name=names[second]), _record(2), unmapped]]
    answers = [io.BytesIO(json.dumps({"totalResults": 4, "vulnerabilities": page}).encode()) for page in pages]
    fetched = nvd_feed.fetch(120, opener=lambda _request, timeout=None: answers.pop(0), sleep=lambda _s: None,
                             now=NOW, page_size=2, rows=(), launch_rows=())
    assert _names(fetched) == ["pkg-0", "pkg-2", "pkg-new"]
    tally = fetched.tally
    assert (tally.records, tally.with_cna, tally.mapped, tally.unmapped, tally.entries) == (4, 4, 3, 1, 3)
    assert tally.unmapped_pairs == {("acme", "widget"): 1}


@pytest.mark.parametrize("first, second", [("2026-10-29T00:00:00.000", "2026-10-29T12:00:00.000"),
                                           ("2026-10-29T12:00:00.000", "2026-10-29T00:00:00.000")])
def test_a_record_waiting_for_the_registries_is_asked_about_from_its_newest_copy(first: str, second: str) -> None:
    """A record of GitHub's CNA naming a repository no row maps waits for the registry
    lookups. Read twice, it waits once, and the copy asked about is the newer one,
    whichever came first."""
    products = {"2026-10-29T00:00:00.000": "widget-old", "2026-10-29T12:00:00.000": "widget-new"}

    def github(modified: str) -> dict[str, Any]:
        return {"cve": {"id": _id(0), "sourceIdentifier": nvd_feed.GITHUB_CNA, "lastModified": modified,
                        "affected": [{"source": nvd_feed.GITHUB_CNA, "affectedData": [
                            {"vendor": "acme", "product": products[modified], "versions": []}]}]}}

    copies = nvd_feed._Copies((), (), frozenset(), True)
    copies.take({"vulnerabilities": [github(first)]})
    copies.take({"vulnerabilities": [github(second)]})
    _tally, entries, waiting, osv_listed = copies.counted()
    assert (entries, osv_listed) == ([], 0)
    assert [(vuln["cve"]["lastModified"], [ask["product"] for ask in asks]) for vuln, asks in waiting] == [
        ("2026-10-29T12:00:00.000", ["widget-new"])]


# ---- how the window is paged -------------------------------------------------------------------


def test_a_record_that_joins_the_results_moves_none_out_of_reach() -> None:
    """A window that ends in the past should gain no record, but one that does (a
    record published between records 0 and 1 appears) moves the part already read up
    one index; record 5, at the top, is read all the same."""
    joined = _record(9, published="2026-09-01T00:30:00.000")
    nvd = _Nvd([_record(n) for n in range(6)], after={1: [lambda nvd: nvd.records.update({_id(9): joined})]})
    fetched = _fetch(nvd)
    assert _names(fetched) == sorted([*_all(6), "pkg-9"])


def test_a_total_that_falls_and_grows_back_still_reads_the_first_page_again() -> None:
    """Record 0 leaves, moving record 2 onto the first page's indexes; then a record
    joins below the part read, and the total is what it was at the first page. The
    first page is read again all the same: once the total has moved, it stays moved."""
    joined = _record(9, published="2026-09-01T01:30:00.000")
    nvd = _Nvd([_record(n) for n in range(6)],
               after={1: [_change(0)], 2: [lambda nvd: nvd.records.update({_id(9): joined})]})
    fetched = _fetch(nvd)
    assert _names(fetched) == sorted([*_all(6), "pkg-9"])


@pytest.mark.parametrize("capped_from", [1, 2])
def test_a_page_nvd_cuts_short_sets_the_page_size(capped_from: int) -> None:
    nvd = _Nvd([_record(n) for n in range(5)], cap=1, capped_from=capped_from)
    fetched = _fetch(nvd)
    assert _names(fetched) == _all(5)
    assert len(nvd.queries) < 10


def test_a_page_past_a_total_that_fell_is_empty_and_read_on() -> None:
    """Records 2 to 5 leave after the first page: the page asked for next is past the
    new total, and empty, which is no error."""
    nvd = _Nvd([_record(n) for n in range(6)], after={1: [_change(n) for n in range(2, 6)]})
    fetched = _fetch(nvd)
    assert _names(fetched) == _all(2)


@pytest.mark.parametrize("pages", [
    [{"totalResults": 3, "vulnerabilities": []}],
    [{"totalResults": 6, "vulnerabilities": [_record(0), _record(1)]}, {"totalResults": 6, "vulnerabilities": []}],
])
def test_an_empty_page_inside_the_results_fails_the_read(pages: list[dict[str, Any]]) -> None:
    """Paged upward, an empty page ended the read and kept what it had: a short feed,
    silently. Now it fails, and `aak update` keeps the NVD entries it cached before."""
    answers = [io.BytesIO(json.dumps(page).encode()) for page in pages]
    with pytest.raises(nvd_feed.NvdUpdateError, match="an empty NVD page inside the results"):
        nvd_feed.fetch(120, opener=lambda _request, timeout=None: answers.pop(0), sleep=lambda _s: None, now=NOW,
                       page_size=2, rows=(), launch_rows=())


def test_a_window_that_never_moves_reads_its_first_page_once() -> None:
    """With no change, the pages after the first are read from the top down, and the
    first is not read again."""
    nvd = _Nvd([_record(n) for n in range(7)])
    fetched = _fetch(nvd)
    assert _names(fetched) == _all(7) and fetched.pages == 4
    assert [q["startIndex"] for q in nvd.queries] == ["0", "5", "3", "2"]


# ---- the top-up ---------------------------------------------------------------------------------


def test_no_top_up_runs_when_no_second_has_passed() -> None:
    nvd = _Nvd([_record(n) for n in range(3)])
    fetched = _fetch(nvd, clock=lambda: NOW + timedelta(milliseconds=900))
    assert len(nvd.queries) == 2 and nvd.clock.sleeps == [nvd_feed.REQUEST_INTERVAL]
    assert fetched.window["end"] == "2026-10-30T09:00:00Z" and _names(fetched) == _all(3)


def test_a_top_up_of_more_than_one_page_is_followed_by_another(monkeypatch: pytest.MonkeyPatch) -> None:
    """Records 3 to 5 change after the first page, so the first top-up spans two
    pages; record 0 changes while it runs, after its end, so a second reads it.
    Each starts where the one before ended, and the second, one page, is the last."""
    nvd = _Nvd([_record(n) for n in range(6)],
               after={1: [_change(n, name=f"pkg-{n}-new") for n in (3, 4, 5)], 5: [_change(0, name="pkg-0-new")]})
    fetched = _fetch(nvd, clock=nvd.clock)
    assert _names(fetched) == ["pkg-0-new", "pkg-1", "pkg-2", "pkg-3-new", "pkg-4-new", "pkg-5-new"]
    first, second = sorted(set(nvd.windows()[4:]))
    assert first[0] == "2026-10-30T09:00:00.000" and second[0] == first[1]
    assert fetched.window["end"] == second[1][:19] + "Z" and len(nvd.queries) == 7

    monkeypatch.setattr(nvd_feed, "TOP_UPS", 1)
    nvd = _Nvd([_record(n) for n in range(6)],
               after={1: [_change(n, name=f"pkg-{n}-new") for n in (3, 4, 5)], 5: [_change(0, name="pkg-0-new")]})
    fetched = _fetch(nvd, clock=nvd.clock)
    assert "pkg-0" in _names(fetched) and len(nvd.queries) == 6
    assert fetched.window["end"] == nvd.windows()[-1][1][:19] + "Z"


@pytest.mark.parametrize("seed", range(8))
def test_at_nvd_s_measured_rate_no_record_is_missed(seed: int) -> None:
    """About four changes between two pages, as NVD made on 21 Dec, most of them to
    the newest records, during the window's own query: every record is read, each from
    the copy NVD last gave it."""
    rng = random.Random(seed)
    count = 60
    last: dict[int, str] = {}
    after: dict[int, list[Callable[[_Nvd], None]]] = {}
    for answer in range(1, 11):
        for k in range(rng.randint(2, 6)):
            n = rng.randrange(48, count) if rng.random() < 0.8 else rng.randrange(count)
            last[n] = f"pkg-{n}-v{answer}-{k}"
            after.setdefault(answer, []).append(_change(n, name=last[n]))
    nvd = _Nvd([_record(n) for n in range(count)], after=after)
    fetched = nvd_feed.fetch(120, opener=nvd, sleep=nvd.clock.sleep, now=NOW, page_size=5, rows=(), launch_rows=(),
                             clock=nvd.clock)
    assert _names(fetched) == sorted(last.get(n, f"pkg-{n}") for n in range(count))
    assert fetched.tally.records == count
