"""The CVE watcher reads every page of an NVD keyword query.

NVD answers a keyword query oldest first. `_fetch` used to ask for 50 records and
read one response, never looking at `totalResults`. On 22 Dec 2026 the seven-day
window for `mcp` held 65 records, so the 15 newest were not read, and seven of them
had no ledger row, one a CVSS 9.8. A timeout also returned an empty list with no
retry, which cost the keyword the whole run.

`_fetch` now reads through `nvd_feed.iter_pages`. The fake NVD below serves at most
50 records a page, as NVD may, whatever page size is asked for. It answers both the
paged reader and a bare `urllib.request.urlopen`, so the first test runs offline
against the old `_fetch` too, and fails there.
"""

from __future__ import annotations

import importlib.util
import io
import json
import sys
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

import pytest

from agent_audit_kit import nvd_feed

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "cve_watcher.py"


def _load():
    spec = importlib.util.spec_from_file_location("cve_watcher", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["cve_watcher"] = module
    spec.loader.exec_module(module)
    return module


mod = _load()

#: The most records the fake NVD puts on one page.
SERVED = 50
#: Text `is_relevant` keeps, and text it drops.
RELEVANT = "An MCP server runs a tool argument as a shell command."
UNRELATED = "A WordPress plugin lets a subscriber change another user's email address."


def _vuln(number: int, *, desc: str = UNRELATED, score: float = 5.3) -> dict[str, Any]:
    return {
        "cve": {
            "id": f"CVE-2099-{10000 + number}",
            "published": f"2099-01-01T00:{number // 60:02d}:{number % 60:02d}.000",
            "descriptions": [{"lang": "en", "value": desc}],
            "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": score}}]},
        }
    }


def _ids(records: list[dict[str, Any]]) -> list[str]:
    return [record["cve"]["id"] for record in records]


class FakeNvd:
    """NVD's CVE API for a fixed set of records per keyword, oldest first.

    Args:
        records: The records each keyword matches, oldest first.
        fail: Decides, from the request number (0 first) and keyword, whether
            that request times out instead of answering.
    """

    def __init__(self, records: dict[str, list[dict[str, Any]]],
                 fail: Callable[[int, str], bool] = lambda _n, _k: False) -> None:
        self.records = records
        self.fail = fail
        self.requests: list[dict[str, str]] = []

    def __call__(self, request: urllib.request.Request, timeout: float | None = None) -> io.BytesIO:
        query = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(request.full_url).query).items()}
        number = len(self.requests)
        self.requests.append(query)
        keyword = query.get("keywordSearch", "")
        if self.fail(number, keyword):
            raise TimeoutError("timed out")
        matched = self.records.get(keyword, [])
        start = int(query.get("startIndex", "0"))
        size = min(int(query.get("resultsPerPage", "2000")), SERVED)
        page = matched[start:start + size]
        body = {"resultsPerPage": len(page), "startIndex": start, "totalResults": len(matched),
                "vulnerabilities": page}
        return io.BytesIO(json.dumps(body).encode("utf-8"))


@pytest.fixture
def serve(monkeypatch: pytest.MonkeyPatch) -> Callable[..., FakeNvd]:
    """Install a `FakeNvd` for the paged reader and for a bare `urlopen` alike."""

    def install(records: dict[str, list[dict[str, Any]]], **kwargs: Any) -> FakeNvd:
        fake = FakeNvd(records, **kwargs)
        monkeypatch.setattr(nvd_feed, "_default_opener", lambda: fake)
        monkeypatch.setattr(urllib.request, "urlopen", fake)
        return fake

    monkeypatch.delenv("NVD_API_KEY", raising=False)
    return install


def _collect(tmp_path: Path) -> list[dict[str, Any]]:
    (tmp_path / "CHANGELOG.cves.md").write_text("# ledger\n", encoding="utf-8")
    results, _state = mod.collect_new_cves(
        changelog_path=tmp_path / "CHANGELOG.cves.md",
        state_path=tmp_path / "state.json",
        github_token=None,
        owner_repo=None,
    )
    return results


def test_every_record_in_the_window_is_read(serve) -> None:
    records = [_vuln(n) for n in range(65)]
    fake = serve({"mcp": records})

    got = mod._fetch("mcp")

    assert sorted(set(_ids(got))) == _ids(records), "the 15 newest records were not read"
    assert len(fake.requests) >= 2, "65 records at 50 a page take two pages"
    assert all("keywordSearch" in q and "pubStartDate" in q and "pubEndDate" in q for q in fake.requests)


def test_a_critical_record_past_the_fiftieth_is_filed(serve, tmp_path: Path) -> None:
    records = [_vuln(n) for n in range(65)]
    records[60] = _vuln(60, desc=RELEVANT, score=9.8)
    serve({"mcp": records})

    results = _collect(tmp_path)

    assert [entry["id"] for entry in results] == ["CVE-2099-10060"]
    assert results[0]["cvss"] == 9.8


def test_a_timeout_is_retried(serve) -> None:
    records = [_vuln(n) for n in range(3)]
    fake = serve({"mcp": records}, fail=lambda number, _keyword: number == 0)

    got = mod._fetch("mcp")

    assert _ids(got) == _ids(records)
    assert len(fake.requests) == 2


def test_a_keyword_nvd_never_answers_costs_only_that_keyword(serve, tmp_path: Path, capsys) -> None:
    serve({"mcp": [_vuln(0, desc=RELEVANT)], "langchain": [_vuln(1, desc=RELEVANT)]},
          fail=lambda _number, keyword: keyword == "mcp")

    assert mod._fetch("mcp") == []
    err = capsys.readouterr().err
    assert "'mcp'" in err and "after 0 record(s)" in err

    results = _collect(tmp_path)

    assert [entry["id"] for entry in results] == ["CVE-2099-10001"]


def test_a_failure_after_the_first_page_keeps_that_page(serve, capsys) -> None:
    records = [_vuln(n) for n in range(65)]
    fake = serve({"mcp": records}, fail=lambda number, _keyword: number > 0)

    got = mod._fetch("mcp")

    assert _ids(got) == _ids(records[:SERVED])
    assert len(fake.requests) == 1 + nvd_feed.ATTEMPTS
    assert "after 50 record(s)" in capsys.readouterr().err
