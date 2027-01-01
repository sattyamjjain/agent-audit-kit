"""Advisories a project publishes on its own GitHub repository: the watcher's fourth
source and the advisory feed's `repo_advisories` list.

LiteLLM published 27 security advisories on its repository between 16 and 18 Dec
2026, two of them CRITICAL, with no CVE id on any. NVD holds no record without a
CVE, and OSV returned 404 for the five of 18 Dec and nothing for litellm 1.114.0
on 21 Dec, so AAK 0.7.13 reported nothing for a project locking 1.114.0, a
release in which any virtual key can read the proxy's credentials
(GHSA-6g5v-v6mm-qqfv). These tests pin how the watcher reads each reviewed
repository (one GET, a token or no call at all, a failed repository costing only
itself), how an advisory is filed (under its CVE when GitHub gives one, its GHSA
id otherwise, never twice), how the feed converts and reads it, and that it drops
out once OSV or NVD carries the same advisory. The answers are GitHub's own,
trimmed, saved under tests/fixtures/repo_advisories on 21 Dec 2026. Nothing
touches the network.
"""

from __future__ import annotations

import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit import advisory_feed, nvd_feed
from agent_audit_kit.engine import _drop_known_vulns_a_rule_reports
from agent_audit_kit.malicious_feed import Range
from agent_audit_kit.models import Severity
from agent_audit_kit.scanners._helpers import make_finding
from agent_audit_kit.scanners.known_vulns import RULE, evidence_cves, evidence_ids, feed_group, scan

REPO = Path(__file__).resolve().parents[1]
CANNED = REPO / "tests" / "fixtures" / "repo_advisories"
NOW = datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)
CRITICAL_KEY, ADMIN, OLDER = "GHSA-6g5v-v6mm-qqfv", "GHSA-pr9m-xfj5-j534", "GHSA-4gmp-6c2c-jx7g"
GIT_LOW, FS_LOW, WEBUI, WEBUI_CVE = ("GHSA-3vc8-qc33-7g2j", "GHSA-rppc-7pwm-qf4p", "GHSA-p369-m483-pcw7",
                                    "CVE-2026-154786")


def _load(name: str, filename: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, REPO / "scripts" / filename)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


w = _load("cve_watcher_repo_mod", "cve_watcher.py")
refresh = _load("refresh_bundled_repo_mod", "refresh_bundled_advisories.py")

SOURCES = (
    advisory_feed.RepoSource("PyPI", "litellm", "BerriAI/litellm"),
    advisory_feed.RepoSource("PyPI", "mcp-server-git", "modelcontextprotocol/servers"),
    advisory_feed.RepoSource("npm", "@modelcontextprotocol/server-filesystem", "modelcontextprotocol/servers"),
    advisory_feed.RepoSource("PyPI", "open-webui", "open-webui/open-webui"),
)


def _page(repo: str) -> list[dict[str, Any]]:
    data: list[dict[str, Any]] = json.loads((CANNED / f"{repo.replace('/', '_')}.json").read_text(encoding="utf-8"))
    return data


def _http(calls: list[str], failing: frozenset[str] = frozenset()):
    def get(url: str, token: str) -> object:
        assert token == "t0"
        calls.append(url)
        repo = url.split("/repos/", 1)[1].split("/security-advisories", 1)[0]
        if repo in failing:
            raise OSError("HTTP Error 502: Bad Gateway")
        return _page(repo)

    return get


# The litellm pin before this change, at the 16 Dec fixes, so the 18 Dec advisory runs past it.
_PIN_SOURCE = '''
_PINS = (
    _Pin("AAK-TEST-LITELLM-001", "litellm", ("litellm",), (1, 108, 32),
         also=(((1, 109, 0), (1, 112, 8)), ((1, 113, 0), (1, 113, 6)), ((1, 114, 0), (1, 114, 0))),
         fix_label="1.108.32", requires_version=True, ecosystem="py"),
)
'''


@pytest.fixture
def pins(tmp_path: Path) -> list[Any]:
    scanners = tmp_path / "scanners"
    scanners.mkdir()
    (scanners / "pins.py").write_text(_PIN_SOURCE, encoding="utf-8")
    return w.pin_rows(scanners)


def _records(pins: list[Any], suppressed: set[str] = frozenset(), **kwargs: Any) -> list[dict[str, Any]]:
    calls: list[str] = kwargs.pop("calls", [])
    return w.repo_advisory_records(set(suppressed), sources=SOURCES, pins=pins, http=_http(calls, **kwargs),
                                   token="t0", now=NOW)


# ---- the watcher --------------------------------------------------------------------------------


def test_one_get_per_repository_newest_first(pins: list[Any]) -> None:
    calls: list[str] = []
    _records(pins, calls=calls)
    assert calls == [w.GITHUB_REPO_ADVISORIES.format(repo=repo) for repo in
                     ("BerriAI/litellm", "modelcontextprotocol/servers", "open-webui/open-webui")]
    assert all("state=published&sort=published&direction=desc&per_page=100" in url for url in calls)


def test_the_litellm_advisories_are_filed_under_their_ghsa_ids(pins: list[Any]) -> None:
    by_id = {r["id"]: r for r in _records(pins)}
    assert {CRITICAL_KEY, OLDER} <= set(by_id)
    key = by_id[CRITICAL_KEY]
    assert (key["cvss"], key["severity"], key["cvss_version"], key["aliases"]) == (9.9, "CRITICAL", "3.1", [])
    assert key["source"] == "GitHub repository advisory (BerriAI/litellm), PyPI `litellm`"
    assert key["url"] == f"https://github.com/BerriAI/litellm/security/advisories/{CRITICAL_KEY}"
    assert key["url_label"] == "Repository advisory" and key["published"] == "2026-12-18T07:16:00Z"
    assert key["description"].startswith("Mixed-case form Content-Type header")
    assert (by_id[OLDER]["cvss"], by_id[OLDER]["severity"]) == (8.1, "HIGH")


def test_a_range_past_a_pin_floor_is_titled_pin_floor_stale(pins: list[Any]) -> None:
    by_id = {r["id"]: r for r in _records(pins)}
    assert by_id[CRITICAL_KEY]["title"] == f"pin floor stale: AAK-TEST-LITELLM-001, {CRITICAL_KEY} (CRITICAL CVSS 9.9)"
    assert "pin_note" in by_id[CRITICAL_KEY]
    # The 16 Dec advisory ends at the pin's own fixes: the pin reports it in full.
    assert "title" not in by_id[OLDER]


def test_an_advisory_with_a_cve_is_filed_under_the_cve(pins: list[Any]) -> None:
    (webui,) = [r for r in _records(pins) if WEBUI in (r["id"], *r["aliases"])]
    assert (webui["id"], webui["aliases"], webui["cvss"]) == (WEBUI_CVE, [WEBUI], 9.6)
    assert webui["source"] == "GitHub repository advisory (open-webui/open-webui), PyPI `open-webui`"


def test_two_packages_of_one_repository_each_file_their_own(pins: list[Any]) -> None:
    by_id = {r["id"]: r for r in _records(pins)}
    assert by_id[GIT_LOW]["source"].endswith("PyPI `mcp-server-git`")
    assert by_id[FS_LOW]["source"].endswith("npm `@modelcontextprotocol/server-filesystem`")
    # A CVSS 3.1 score of 3.1 is LOW; the watcher files it LOW, as NVD's records.
    assert (by_id[GIT_LOW]["cvss"], by_id[GIT_LOW]["severity"]) == (3.1, "LOW")


def test_a_package_no_row_names_is_not_filed(pins: list[Any]) -> None:
    only_git = (SOURCES[1],)
    records = w.repo_advisory_records(set(), sources=only_git, pins=pins, http=_http([]), token="t0", now=NOW)
    assert [r["id"] for r in records] == [GIT_LOW]


def test_the_window_is_the_published_week(pins: list[Any]) -> None:
    later = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)   # 16 Dec 22:19 is outside, 18 Dec inside
    records = w.repo_advisory_records(set(), sources=SOURCES[:1], pins=pins, http=_http([]), token="t0", now=later)
    assert {r["id"] for r in records} == {CRITICAL_KEY, ADMIN}


def test_without_a_token_no_call_is_made(pins: list[Any], monkeypatch: pytest.MonkeyPatch,
                                         capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    calls: list[str] = []
    assert w.repo_advisory_records(set(), sources=SOURCES, pins=pins, http=_http(calls), now=NOW) == []
    assert calls == []
    assert capsys.readouterr().err == "cve-watcher: no GITHUB_TOKEN, so no repository advisories are read this run\n"


def test_a_failed_repository_costs_only_itself(pins: list[Any], capsys: pytest.CaptureFixture[str]) -> None:
    records = _records(pins, failing=frozenset({"BerriAI/litellm"}))
    assert {r["id"] for r in records} == {GIT_LOW, FS_LOW, WEBUI_CVE}
    assert "repository advisories of BerriAI/litellm unavailable (HTTP Error 502: Bad Gateway)" in capsys.readouterr().err


def _collect(tmp_path: Path, pins: list[Any], ledger: str = "",
             osv: tuple[dict[str, Any], ...] = ()) -> list[dict[str, Any]]:
    """What one run files, the per-run cap lifted (six advisories here, five a run)."""
    (tmp_path / "CHANGELOG.cves.md").write_text(ledger, encoding="utf-8")
    results, _ = w.collect_new_cves(
        changelog_path=tmp_path / "CHANGELOG.cves.md",
        state_path=tmp_path / "state.json",
        fetcher=lambda _keyword: [],
        osv_source=(lambda _suppressed: list(osv)) if osv else None,
        repo_source=lambda suppressed: w.repo_advisory_records(
            suppressed, sources=SOURCES, pins=pins, http=_http([]), token="t0", now=NOW),
    )
    return results


def test_an_id_the_ledger_names_is_not_filed_again(tmp_path: Path, pins: list[Any],
                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(w, "MAX_NEW_PER_RUN", 10)
    first = {r["id"] for r in _collect(tmp_path, pins)}
    assert {CRITICAL_KEY, OLDER, ADMIN, GIT_LOW, FS_LOW, WEBUI_CVE} == first
    ledger = (f"| {CRITICAL_KEY} | 9.9 | `litellm` (PyPI) | pinned | not filed |\n"
              f"The Open WebUI advisory {WEBUI} is left to the advisory feed.\n")
    assert {r["id"] for r in _collect(tmp_path, pins, ledger=ledger)} == first - {CRITICAL_KEY, WEBUI_CVE}


def test_an_advisory_osv_also_returned_is_filed_once_under_the_stale_title(tmp_path: Path, pins: list[Any],
                                                                         monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(w, "MAX_NEW_PER_RUN", 10)
    from_osv = {"id": CRITICAL_KEY, "aliases": [], "source": "OSV", "published": "2026-12-18T07:16:00Z"}
    results = _collect(tmp_path, pins, osv=(from_osv,))
    (only,) = [r for r in results if r["id"] == CRITICAL_KEY]
    assert only["source"] == "OSV" and only["title"].startswith("pin floor stale: AAK-TEST-LITELLM-001, ")


# ---- the conversion -----------------------------------------------------------------------------


@pytest.mark.parametrize("text, expected", [
    ("< 1.108.33", Range("0", "1.108.33", None, "")),
    (">= 1.109.0, < 1.112.9", Range("1.109.0", "1.112.9", None, "")),
    ("<= 2.19.0", Range("0", None, "2.19.0", "")),
    (">= 4.0.1, <= 4.4.0", Range("4.0.1", None, "4.4.0", "")),
    ("= 2.1.0", "2.1.0"),
    ("> 1.0.0", None),                  # an exclusive lower bound names no release to start at
    (">= 1.0.0, >= 1.1.0", None),       # two lower bounds
    ("< 2.0.0, <= 2.1.0", None),        # two upper bounds
    ("= 2.1.0, < 3.0.0", None),
    ("", None),
    ("1.2.3", None),
])
def test_a_vulnerable_version_range_is_read_as_osv_reads_github(text: str, expected: object) -> None:
    assert advisory_feed.repo_version_range(text) == expected


def test_an_advisory_becomes_one_entry_per_listed_package() -> None:
    (key,) = [e for a in _page("BerriAI/litellm") for e in advisory_feed.repo_advisory_entries(
        a, "BerriAI/litellm", SOURCES) if e["id"] == CRITICAL_KEY]
    assert key == {
        "id": CRITICAL_KEY, "aliases": [], "ecosystem": "PyPI", "name": "litellm",
        "ranges": [{"introduced": "0", "fixed": "1.108.33"}, {"introduced": "1.109.0", "fixed": "1.112.9"},
                   {"introduced": "1.113.0", "fixed": "1.113.7"}, {"introduced": "1.114.0", "fixed": "1.114.1"}],
        "versions": [], "fixed": ["1.108.33", "1.112.9", "1.113.7", "1.114.1"],
        "severity": "CRITICAL", "score": 9.9, "scored_by": "cvss3",
        "modified": "2026-12-18T07:16:00Z", "url": f"https://github.com/BerriAI/litellm/security/advisories/{CRITICAL_KEY}",
        "source": "repo", "repo": "BerriAI/litellm"}


def test_a_cvss_4_only_advisory_is_rated_by_its_label() -> None:
    (row,) = advisory_feed.repo_advisory_entries(_page("langchain-ai/langgraph")[0], "langchain-ai/langgraph",
                                                 (advisory_feed.RepoSource("PyPI", "langgraph-checkpoint",
                                                                           "langchain-ai/langgraph"),))
    assert (row["severity"], row["score"], row["scored_by"], row["rated"]) == ("MEDIUM", None, "github", "LOW")
    assert row["ranges"] == [{"introduced": "4.0.1", "last_affected": "4.4.0"}]


@pytest.mark.parametrize("change", [{"state": "draft"}, {"withdrawn_at": "2026-12-19T00:00:00Z"}, {"ghsa_id": None},
                                    {"vulnerabilities": [{"package": {"ecosystem": "pip", "name": "litellm"},
                                                          "vulnerable_version_range": "> 1.0", "patched_versions": ""}]}])
def test_an_advisory_that_cannot_be_read_gives_no_entry(change: dict[str, Any]) -> None:
    advisory = {**_page("BerriAI/litellm")[0], **change}
    assert advisory_feed.repo_advisory_entries(advisory, "BerriAI/litellm", SOURCES) == []


def _litellm(*vulnerabilities: tuple[str, str]) -> dict[str, Any]:
    return {**_page("BerriAI/litellm")[0], "vulnerabilities": [
        {"package": {"ecosystem": "pip", "name": "litellm"}, "vulnerable_version_range": text,
         "patched_versions": patched} for text, patched in vulnerabilities]}


def test_a_range_with_no_end_ends_at_its_patched_release() -> None:
    """GHSA-mpqq-3cc5-fgh2 as LiteLLM wrote it on 23 Nov 2026: a garbled range, a closed one, and
    `>= 1.86.0` patched in 1.86.3, which read as written reports every release from 1.86.0 on."""
    advisory = _litellm((">1.83.14, < 1.83.3", "1.84.4"), (">= 1.85.0, < 1.85.3", "1.85.3"),
                        (">= 1.86.0", "1.86.3"))
    (row,) = advisory_feed.repo_advisory_entries(advisory, "BerriAI/litellm", SOURCES)
    assert row["ranges"] == [{"introduced": "1.85.0", "fixed": "1.85.3"}, {"introduced": "1.86.0", "fixed": "1.86.3"}]
    assert row["fixed"] == ["1.85.3", "1.86.3"]


@pytest.mark.parametrize("patched", ["", "1.86.3, 1.87.1", "1.85.9", "1.86.0", "not a version"])
def test_a_range_with_no_end_stays_open_without_one_patched_release_above_it(patched: str) -> None:
    (row,) = advisory_feed.repo_advisory_entries(_litellm((">= 1.86.0", patched)), "BerriAI/litellm", SOURCES)
    assert row["ranges"] == [{"introduced": "1.86.0"}]


def _npm(*bounds: tuple[str, str | None, str | None]) -> list[Range]:
    return [Range(low, fixed, last, "npm") for low, fixed, last in bounds]


@pytest.mark.parametrize(("ranges", "expected"), [
    # n8n's GHSA-2mww-g3mx-q2gq of 23 Dec 2026: `< 1.123.112` and `< 2.50.19`, one fix per line.
    (_npm(("0", "1.123.112", None), ("0", "2.50.19", None)),
     _npm(("0", "1.123.112", None), ("2.0.0", "2.50.19", None))),
    # The order an advisory lists them in is kept; the line is found from the sorted ends.
    (_npm(("0", "2.50.19", None), ("0", "1.123.112", None)),
     _npm(("2.0.0", "2.50.19", None), ("0", "1.123.112", None))),
    # Two minor lines of one major (GHSA-3gj2-h35g-8228: `< 2.50.2`, `< 2.49.7`).
    (_npm(("0", "2.49.7", None), ("0", "2.50.2", None)),
     _npm(("0", "2.49.7", None), ("2.50.0", "2.50.2", None))),
    # Three lines (GHSA-q8rc-7m84-mfvj: `< 2.48.3`, `< 2.47.6`, `< 3.2.2`).
    (_npm(("0", "2.48.3", None), ("0", "2.47.6", None), ("0", "3.2.2", None)),
     _npm(("2.48.0", "2.48.3", None), ("0", "2.47.6", None), ("3.0.0", "3.2.2", None))),
    # An inclusive end marks a line as a fixed one does.
    (_npm(("0", None, "1.123.111"), ("0", "2.50.19", None)),
     _npm(("0", None, "1.123.111"), ("2.0.0", "2.50.19", None))),
    # A range left with no release in it is dropped: `< 2.50.0` after `< 2.49.7` names nothing on 2.50.
    (_npm(("0", "2.49.7", None), ("0", "2.50.0", None)), _npm(("0", "2.49.7", None))),
])
def test_one_fixed_release_per_line_starts_each_later_range_at_its_line(ranges: list[Range],
                                                                         expected: list[Range]) -> None:
    """Read as written, `< 2.50.19` admits 1.123.112, which fixes `< 1.123.112`, so every fixed
    1.x release would be reported."""
    assert advisory_feed._by_release_line(ranges) == expected


@pytest.mark.parametrize("ranges", [
    _npm(("1.0.0", "1.123.112", None), ("0", "2.50.19", None)),     # one range has a start: one open range
    _npm(("1.0.0", "1.123.112", None), ("2.0.0", "2.50.19", None)),  # both have a start
    _npm(("0", "2.50.19", None)),                                    # a single range
    _npm(("0", "2.50.2", None), ("0", "2.50.7", None)),              # two ends on one minor line
    _npm(("0", "2.50.2", None), ("0", "2.50.7", None), ("0", "1.123.1", None)),
    _npm(("0", "2.0.0-rc.3", None), ("0", "1.5.0", None)),           # an end with a suffix
    _npm(("0", "2.0.0-rc.3", None), ("0", "1.5.0", None), ("0", "3.1.0", None)),
    _npm(("0", None, "2.1.0-beta.1"), ("0", "1.5.0", None)),
    _npm(("0", "2.50", None), ("0", "1.123.112", None)),             # an end that is not x.y.z
])
def test_ranges_that_say_nothing_about_a_line_stay_as_read(ranges: list[Range]) -> None:
    assert advisory_feed._by_release_line(ranges) == ranges


def test_an_advisory_listing_one_fix_per_line_reports_no_fixed_release() -> None:
    """The same reading through `repo_advisory_entries`: LiteLLM's 1.108.33 stays fixed."""
    (row,) = advisory_feed.repo_advisory_entries(_litellm(("< 1.108.33", "1.108.33"), ("< 1.109.5", "1.109.5")),
                                                 "BerriAI/litellm", SOURCES)
    assert row["ranges"] == [{"introduced": "0", "fixed": "1.108.33"}, {"introduced": "1.109.0", "fixed": "1.109.5"}]
    assert row["fixed"] == ["1.108.33", "1.109.5"]


def test_the_reviewed_rows_and_a_bad_row(tmp_path: Path) -> None:
    shipped = advisory_feed.load_repo_sources()
    assert [(s.ecosystem, s.name, s.repo) for s in shipped] == [
        ("PyPI", "litellm", "BerriAI/litellm"),
        ("PyPI", "mcp-server-git", "modelcontextprotocol/servers"),
        ("npm", "@modelcontextprotocol/server-filesystem", "modelcontextprotocol/servers"),
        ("npm", "@modelcontextprotocol/inspector", "modelcontextprotocol/inspector"),
        ("PyPI", "langgraph-checkpoint", "langchain-ai/langgraph"),
        ("PyPI", "open-webui", "open-webui/open-webui"),
        ("PyPI", "awslabs.aws-serverless-mcp-server", "awslabs/mcp"),
        ("npm", "@zereight/mcp-gitlab", "zereight/gitlab-mcp"),
        ("PyPI", "fastmcp", "PrefectHQ/fastmcp"),
        ("PyPI", "fastmcp-slim", "PrefectHQ/fastmcp"),
        ("npm", "eve", "vercel/eve"),
        ("npm", "n8n", "n8n-io/n8n"),
        ("npm", "vibe-kanban", "BloopAI/vibe-kanban"),
        ("PyPI", "jupyter-mcp-server", "datalayer/jupyter-mcp-server"),
        ("PyPI", "code-review-graph", "tirth8205/code-review-graph")]
    rows = json.loads(advisory_feed.REPO_SOURCES.read_text(encoding="utf-8"))["rows"]
    # Each row is dated the day its registry record was read: the first six on 21 Dec, awslabs/mcp on
    # 22 Dec, mcp-gitlab, fastmcp, fastmcp-slim and eve on 23 Dec, n8n on 24 Dec, vibe-kanban and
    # jupyter-mcp-server on 28 Dec, and code-review-graph on 1 Jan.
    days = ("2026-12-21", "2026-12-22", "2026-12-23", "2026-12-24", "2026-12-28", "2027-01-01")
    assert all(row["checked"] and row["reviewed"] in days for row in rows)
    dates = [row["reviewed"] for row in rows]
    assert tuple(dates.count(day) for day in days) == (6, 1, 4, 1, 2, 1)
    bad = tmp_path / "rows.json"
    bad.write_text(json.dumps({"rows": [
        {"ecosystem": "PyPI", "name": "a", "repo": "https://gitlab.com/o/a", "reviewed": "2026-12-21"},
        {"ecosystem": "Hex", "name": "b", "repo": "https://github.com/o/b", "reviewed": "2026-12-21"},
        {"ecosystem": "PyPI", "name": "c", "repo": "https://github.com/o/c"},
        {"ecosystem": "PyPI", "name": "d", "repo": "https://github.com/o/d/tree/main", "reviewed": "2026-12-21"},
        {"ecosystem": "PyPI", "name": "e", "repo": "https://github.com/o/e", "reviewed": "2026-12-21"}]}))
    assert advisory_feed.load_repo_sources(bad) == (advisory_feed.RepoSource("PyPI", "e", "o/e"),)


#: AWS's two advisories for its Serverless MCP server, and one for a package no row names.
SERVERLESS, SERVERLESS_OLDER, HEALTHOMICS = "GHSA-55vw-9v3p-3p7g", "GHSA-r6mm-377j-qg8m", "GHSA-4h8f-6284-fpxp"


@pytest.fixture
def aws_bundled(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A bundled feed holding only what the shipped rows read from awslabs/mcp's saved page."""
    entries = [e for a in _page("awslabs/mcp")
               for e in advisory_feed.repo_advisory_entries(a, "awslabs/mcp", advisory_feed.load_repo_sources())]
    path = tmp_path / "aws-advisories.json"
    path.write_text(json.dumps({"generated_at": "2026-12-22T12:00:00Z", "source": "test", "entries": [], "nvd": [],
                                "launch": [], "repo_advisories": entries}), encoding="utf-8")
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", path)
    return path


def test_aws_serverless_mcp_server_0_2_4_is_reported_and_0_2_5_is_not(tmp_path: Path, aws_bundled: Path) -> None:
    """NVD's record for CVE-2026-155803 names AWS's product and no package, so only the
    repository's advisory reports it."""
    rows = json.loads(aws_bundled.read_text(encoding="utf-8"))["repo_advisories"]
    assert sorted(row["id"] for row in rows) == [SERVERLESS, SERVERLESS_OLDER], "an unlisted package's advisory"
    (finding,) = scan(_project(tmp_path, "awslabs.aws-serverless-mcp-server==0.2.4"))[0]
    assert finding.rule_id == RULE and finding.severity is Severity.HIGH
    assert evidence_ids(finding.evidence) == {"CVE-2026-155803"}
    assert (f"which {SERVERLESS} (advisory on github.com/awslabs/mcp, CVE-2026-155803, GitHub rates it HIGH) "
            "lists as affected; it is fixed in 0.2.5") in finding.evidence
    older = scan(_project(tmp_path, "awslabs.aws-serverless-mcp-server==0.2.0"))[0]
    assert sorted(i for f in older for i in evidence_ids(f.evidence)) == ["CVE-2026-116635", "CVE-2026-155803"]
    assert all(ghsa in " ".join(f.evidence for f in older) for ghsa in (SERVERLESS, SERVERLESS_OLDER))
    assert scan(_project(tmp_path, "awslabs.aws-serverless-mcp-server==0.2.5"))[0] == []
    assert scan(_project(tmp_path, "awslabs.aws-healthomics-mcp-server==0.1.9"))[0] == []


def _bundled_from(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, *repos: str) -> Path:
    """A bundled feed holding only what the shipped rows read from the saved pages of `repos`."""
    rows = advisory_feed.load_repo_sources()
    entries = [e for repo in repos for a in _page(repo) for e in advisory_feed.repo_advisory_entries(a, repo, rows)]
    path = tmp_path / "repo-advisories.json"
    path.write_text(json.dumps({"generated_at": "2026-12-23T04:00:00Z", "source": "test", "entries": [], "nvd": [],
                                "launch": [], "repo_advisories": entries}), encoding="utf-8")
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", path)
    return path


def _package_json(tmp_path: Path, name: str, version: str) -> Path:
    root = tmp_path / "project"
    root.mkdir(exist_ok=True)
    (root / "package.json").write_text(json.dumps({"name": "demo", "version": "1.0.0",
                                                   "dependencies": {name: version}}), encoding="utf-8")
    return root


#: zereight/gitlab-mcp's advisory for the job_id path traversal NVD's CVE-2026-61462 records.
GITLAB_JOB_ID = "GHSA-7c3w-fxgh-frc7"


@pytest.mark.parametrize(("version", "reported"), [
    ("2.1.17", True), ("2.1.18", True), ("2.1.30", True),   # NVD's record ends at 2.1.18; the fix is later
    ("2.1.38", False),                                     # npm's first release with it (no 2.1.31 to 2.1.37)
])
def test_mcp_gitlab_is_reported_below_2_1_32_by_its_repository_advisory(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, version: str, reported: bool) -> None:
    """GitHub's global database and OSV do not carry GHSA-7c3w-fxgh-frc7, and it names no CVE,
    so only the repository's own advisory reports 2.1.18 to 2.1.30 once NVD's range for
    CVE-2026-61462 ends where the CNA wrote it."""
    _bundled_from(monkeypatch, tmp_path, "zereight/gitlab-mcp")
    findings = scan(_package_json(tmp_path, "@zereight/mcp-gitlab", version))[0]
    hits = [f for f in findings if GITLAB_JOB_ID in evidence_ids(f.evidence)]
    assert bool(hits) is reported
    assert all(f.rule_id == RULE for f in hits)
    # One finding names every advisory of the release; this one counts at HIGH in it.
    levels = [part.level for f in hits for part in feed_group(f).parts  # type: ignore[union-attr]
              if part.advisory.id == GITLAB_JOB_ID]
    assert levels == (["HIGH"] if reported else [])


def test_the_gitlab_mcp_row_reads_only_the_package_it_names(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Three of the repository's 35 advisories name another package (`zereight/mcp-gitlab`
    without the scope, `gitlab-mcp`, a Docker image): those are not read."""
    rows = json.loads(_bundled_from(monkeypatch, tmp_path, "zereight/gitlab-mcp").read_text())["repo_advisories"]
    assert {(r["ecosystem"], r["name"]) for r in rows} == {("npm", "@zereight/mcp-gitlab")}
    assert len({r["id"] for r in rows}) == 32


#: fastmcp's advisory of 22 Dec 2026: a malicious MCP server makes the client call its own functions.
FASTMCP_CLIENT_CALL = "GHSA-c2xp-w798-5c6j"


@pytest.mark.parametrize(("version", "reported"), [("4.2.10", True), ("4.2.11", False), ("3.4.16", True),
                                                   ("3.4.17", False), ("2.9.0", False)])
def test_fastmcp_reports_ghsa_c2xp_w798_5c6j_below_its_fixes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                            version: str, reported: bool) -> None:
    """A malicious MCP server can make the fastmcp client call its own internal functions:
    fastmcp from 2.10.0 below 3.4.17 and from 4.0.0a1 below 4.2.11. The bundled feed held no
    entry for fastmcp, whose name holds no lane token."""
    _bundled_from(monkeypatch, tmp_path, "PrefectHQ/fastmcp")
    findings = scan(_project(tmp_path, f"fastmcp=={version}"))[0]
    hits = [f for f in findings if FASTMCP_CLIENT_CALL in evidence_ids(f.evidence)]
    assert bool(hits) is reported
    assert all(f.severity is Severity.HIGH for f in hits)


def test_fastmcp_4_2_11_is_quiet_and_fastmcp_slim_is_read_too(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _bundled_from(monkeypatch, tmp_path, "PrefectHQ/fastmcp")
    assert scan(_project(tmp_path, "fastmcp==4.2.11"))[0] == []
    slim = scan(_project(tmp_path, "fastmcp-slim==4.2.10"))[0]
    assert any(FASTMCP_CLIENT_CALL in evidence_ids(f.evidence) for f in slim)


def test_a_file_naming_fastmcp_and_fastmcp_slim_reports_each_advisory_once_per_package(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """`fastmcp` requires `fastmcp-slim` at its own version, and the advisory names both, so a
    lock file that lists both gets one finding per package for it, not one in all."""
    _bundled_from(monkeypatch, tmp_path, "PrefectHQ/fastmcp")
    findings = scan(_project(tmp_path, "fastmcp==4.2.10\nfastmcp-slim==4.2.10"))[0]
    hits = [f for f in findings if FASTMCP_CLIENT_CALL in evidence_ids(f.evidence)]
    assert len(hits) == 2
    assert sorted(f.evidence.split(" in requirements.txt")[0] for f in hits) == [
        "`fastmcp-slim==4.2.10`", "`fastmcp==4.2.10`"]


#: Eve's advisory of 18 Dec 2026: unauthenticated code execution on the local Workflow world.
EVE_RCE = "GHSA-jhmh-wq24-gp3p"


@pytest.mark.parametrize(("version", "reported"), [("0.82.0", True), ("0.7.0", True), ("0.83.0", False),
                                                   ("0.6.0", False)])
def test_eve_below_0_83_0_is_critical(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, version: str,
                                      reported: bool) -> None:
    """Unauthenticated remote code execution in self-hosted Eve on the local Workflow world,
    from 0.7.0 below 0.83.0; the advisory names no CVE and scores CVSS 4.0 9.3."""
    _bundled_from(monkeypatch, tmp_path, "vercel/eve")
    findings = scan(_package_json(tmp_path, "eve", version))[0]
    if not reported:
        assert findings == []
        return
    (finding,) = findings
    assert (finding.rule_id, finding.severity, evidence_ids(finding.evidence)) == (RULE, Severity.CRITICAL, {EVE_RCE})
    assert "advisory on github.com/vercel/eve" in finding.evidence


#: n8n's advisory of 23 Dec 2026: a member who can edit workflows runs code on the host through the
#: Code node's HTTP Request agent options. Fixed in 1.123.112 and 2.50.19; no CVE id.
N8N_CODE_NODE = "GHSA-2mww-g3mx-q2gq"
#: The five of the seven advisories of 23 Dec that n8n fixed on both lines (`< 1.123.112`, `< 2.50.19`).
N8N_BOTH_LINES = {N8N_CODE_NODE, "GHSA-35pc-7m6h-6c56", "GHSA-p92p-r46p-g8gw", "GHSA-grmv-q83v-hvpr",
                  "GHSA-74cg-w924-5fhq", "GHSA-w8hp-vwfm-fppx"}


@pytest.mark.parametrize(("version", "reported"), [
    ("2.50.18", True), ("2.50.19", False), ("2.50.20", False),
    ("1.123.111", True), ("1.123.112", False),   # read as written, `< 2.50.19` admits the fixed 1.123.112
    ("2.0.0", True),
])
def test_n8n_reports_ghsa_2mww_g3mx_q2gq_below_each_lines_fix(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                              version: str, reported: bool) -> None:
    """n8n published seven advisories on 23 Dec 2026 with no CVE id, and OSV answered 404 for
    each, so 0.7.16 reported nothing for `n8n` 2.50.18."""
    _bundled_from(monkeypatch, tmp_path, "n8n-io/n8n")
    findings = scan(_package_json(tmp_path, "n8n", version))[0]
    hits = [f for f in findings if N8N_CODE_NODE in evidence_ids(f.evidence)]
    assert bool(hits) is reported
    assert all(f.rule_id == RULE and f.severity is Severity.HIGH for f in hits)
    assert all("advisory on github.com/n8n-io/n8n" in f.evidence for f in hits)


def test_n8n_2_50_18_gets_all_seven_and_the_fixed_releases_only_the_one_with_no_1_x_fix(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """GHSA-73vr-6rfj-jg48 lists only `< 2.50.19` for npm, so 1.123.112 stays reported for it."""
    _bundled_from(monkeypatch, tmp_path, "n8n-io/n8n")
    ids = {v: {i for f in scan(_package_json(tmp_path, "n8n", v))[0] for i in evidence_ids(f.evidence)}
           for v in ("2.50.18", "2.50.19", "1.123.112")}
    assert ids["2.50.18"] == N8N_BOTH_LINES | {"GHSA-73vr-6rfj-jg48"}
    assert ids["2.50.19"] == set()
    assert ids["1.123.112"] == {"GHSA-73vr-6rfj-jg48"}


def test_the_n8n_row_reads_only_the_npm_package(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """n8n's advisories also name the n8nio/n8n image, as `docker` or `other`; the row reads npm alone."""
    rows = json.loads(_bundled_from(monkeypatch, tmp_path, "n8n-io/n8n").read_text())["repo_advisories"]
    assert {(r["ecosystem"], r["name"]) for r in rows} == {("npm", "n8n")}
    assert len(rows) == 7
    (code_node,) = [r for r in rows if r["id"] == N8N_CODE_NODE]
    assert code_node["ranges"] == [{"introduced": "0", "fixed": "1.123.112"}, {"introduced": "2.0.0", "fixed": "2.50.19"}]
    assert (code_node["severity"], code_node["scored_by"], code_node["rated"]) == ("HIGH", "github", "HIGH")


# ---- the feed -------------------------------------------------------------------------------------


def _repo_rows() -> list[dict[str, Any]]:
    return [e for repo in ("BerriAI/litellm", "modelcontextprotocol/servers", "open-webui/open-webui")
            for a in _page(repo) for e in advisory_feed.repo_advisory_entries(a, repo, SOURCES)]


@pytest.fixture
def bundled(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A bundled feed holding no OSV or NVD entry and the canned repository advisories."""
    path = tmp_path / "advisories.json"
    path.write_text(json.dumps({"generated_at": "2026-12-21T12:00:00Z", "source": "test", "entries": [],
                                "nvd": [], "launch": [], "repo_advisories": _repo_rows()}), encoding="utf-8")
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", path)
    return path


def _project(tmp_path: Path, requirement: str) -> Path:
    root = tmp_path / "project"
    root.mkdir(exist_ok=True)
    (root / "requirements.txt").write_text(requirement + "\n", encoding="utf-8")
    return root


def test_mcp_server_git_2026_11_4_is_reported_and_2026_12_18_is_not(tmp_path: Path, bundled: Path) -> None:
    (finding,) = scan(_project(tmp_path, "mcp-server-git==2026.11.4"))[0]
    assert finding.rule_id == RULE and finding.severity is Severity.LOW  # CVSS 3.x 3.1; MEDIUM through 0.7.16
    assert (f"`mcp-server-git==2026.11.4` in requirements.txt installs mcp-server-git 2026.11.4, which {GIT_LOW} "
            "(advisory on "
            "github.com/modelcontextprotocol/servers, CVSS 3.x 3.1) lists as affected; it is fixed in 2026.12.18 "
            f"(https://github.com/modelcontextprotocol/servers/security/advisories/{GIT_LOW})") in finding.evidence
    assert evidence_ids(finding.evidence) == {GIT_LOW} and evidence_cves(finding.evidence) == frozenset()
    assert scan(_project(tmp_path, "mcp-server-git==2026.12.18"))[0] == []


def test_litellm_1_114_0_is_reported_and_1_114_1_is_not(tmp_path: Path, bundled: Path) -> None:
    findings, _ = scan(_project(tmp_path, "litellm==1.114.0"))
    assert [(f.severity, CRITICAL_KEY in f.evidence) for f in findings] == [(Severity.CRITICAL, True)]
    assert scan(_project(tmp_path, "litellm==1.114.1"))[0] == []


def test_an_osv_entry_naming_the_ghsa_id_wins(bundled: Path) -> None:
    osv = {"id": GIT_LOW, "aliases": [], "ecosystem": "PyPI", "name": "mcp-server-git",
           "ranges": [{"introduced": "2026.11.4", "fixed": "2026.12.18"}], "versions": [], "fixed": ["2026.12.18"],
           "severity": "MEDIUM", "score": 3.1, "scored_by": "cvss3", "modified": "2026-12-22T00:00:00Z",
           "url": f"https://osv.dev/vulnerability/{GIT_LOW}"}
    data = {**json.loads(bundled.read_text(encoding="utf-8")), "entries": [osv]}
    feed = advisory_feed.parse_feed(data, "bundled", bundled)
    (row,) = feed.match("PyPI", "mcp-server-git", "2026.11.4")
    assert (row.source, row.url) == ("osv", osv["url"]) and "github.com/modelcontextprotocol" not in row.label()


def test_an_nvd_entry_naming_the_cve_wins(bundled: Path) -> None:
    nvd = {"id": WEBUI_CVE, "aliases": [], "ecosystem": "PyPI", "name": "open-webui",
           "ranges": [{"introduced": "0.13.0", "fixed": "0.13.5"}], "versions": [], "fixed": ["0.13.5"],
           "severity": "CRITICAL", "score": 9.6, "scored_by": "nvd-cvss3", "modified": "2026-12-22T00:00:00Z",
           "url": f"https://nvd.nist.gov/vuln/detail/{WEBUI_CVE}", "source": "nvd"}
    data = {**json.loads(bundled.read_text(encoding="utf-8")), "nvd": [nvd]}
    (row,) = advisory_feed.parse_feed(data, "bundled", bundled).match("PyPI", "open-webui", "0.13.4")
    assert (row.id, row.source) == (WEBUI_CVE, "nvd")
    # Without it, the repository's advisory is read under its GHSA id, its CVE an alias.
    (row,) = advisory_feed.parse_feed(json.loads(bundled.read_text()), "bundled", bundled).match(
        "PyPI", "open-webui", "0.13.4")
    assert (row.id, row.aliases, row.source) == (WEBUI, (WEBUI_CVE,), "repo")
    assert row.label() == f"{WEBUI} (advisory on github.com/open-webui/open-webui, {WEBUI_CVE}, CVSS 3.x 9.6)"


#: Joined in the entry below: a quoted url key with an https value makes AAK's self-scan read this file as a
#: remote MCP config.
NVD_DETAIL = "https://nvd.nist.gov/vuln/detail/"


def test_an_nvd_entry_citing_the_advisory_wins(bundled: Path) -> None:
    """Another CNA's CVE for a repository advisory that names no CVE: NVD's record cites
    the advisory, and the feed reads the CVE, not both."""
    nvd = {"id": "CVE-2026-100001", "aliases": [], "advisories": [CRITICAL_KEY], "ecosystem": "PyPI",
           "name": "litellm", "ranges": [{"introduced": "1.114.0", "fixed": "1.114.1"}], "versions": [],
           "fixed": ["1.114.1"], "severity": "CRITICAL", "score": 9.9, "scored_by": "nvd-cvss3",
           "modified": "2026-12-22T00:00:00Z", "url": NVD_DETAIL + "CVE-2026-100001",
           "source": "nvd"}
    data = {**json.loads(bundled.read_text(encoding="utf-8")), "nvd": [nvd]}
    (row,) = advisory_feed.parse_feed(data, "bundled", bundled).match("PyPI", "litellm", "1.114.0")
    assert (row.id, row.source) == ("CVE-2026-100001", "nvd")
    elsewhere = {**nvd, "name": "litellm-proxy-extras"}
    data = {**json.loads(bundled.read_text(encoding="utf-8")), "nvd": [elsewhere]}
    (row,) = advisory_feed.parse_feed(data, "bundled", bundled).match("PyPI", "litellm", "1.114.0")
    assert (row.id, row.source) == (CRITICAL_KEY, "repo")


@pytest.mark.parametrize(("url", "cited"), [
    ("https://github.com/BerriAI/litellm/security/advisories/GHSA-mr5r-2ffj-28wp", ["GHSA-mr5r-2ffj-28wp"]),
    ("https://github.com/advisories/GHSA-mr5r-2ffj-28wp/", ["GHSA-mr5r-2ffj-28wp"]),
    ("https://www.github.com/o/r/security/advisories/GHSA-mr5r-2ffj-28wp", ["GHSA-mr5r-2ffj-28wp"]),
    ("https://github.com.example.invalid/o/r/security/advisories/GHSA-mr5r-2ffj-28wp", []),
    ("https://example.invalid/github.com/advisories/GHSA-mr5r-2ffj-28wp", []),
    ("https://github.com/o/r/issues/1?ref=GHSA-mr5r-2ffj-28wp", []),
    ("https://github.com/o/r/security/advisories/GHSA-mr5r-2ffj-28wp/extra", []),
    ("https://www.vulncheck.com/advisories/GHSA-mr5r-2ffj-28wp", []),
])
def test_the_advisories_an_nvd_record_cites(url: str, cited: list[str]) -> None:
    assert nvd_feed.cited_advisories({"references": [{"url": url}, {"url": 7}, "x"]}) == cited


def test_a_saved_record_keeps_the_advisory_it_cites() -> None:
    (vuln,) = json.loads((REPO / "tests" / "fixtures" / "nvd_cna" / "CVE-2026-156181.json").read_text(
        encoding="utf-8"))["vulnerabilities"]
    (entry,) = nvd_feed.record_entries(vuln, nvd_feed.load_package_map(), nvd_feed.Tally())
    assert entry["advisories"] == ["GHSA-mr5r-2ffj-28wp"]


def test_a_cache_without_the_list_reads_the_bundled_one(bundled: Path) -> None:
    path = advisory_feed.cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"generated_at": "t", "source": "aak update", "entries": [], "nvd": [],
                                "launch": []}), encoding="utf-8")
    feed = advisory_feed.load_feed()
    assert (feed.origin, feed.bundled_lists) == ("cached", ("repo_advisories",))
    assert feed.summary()["bundledLists"] == "repo_advisories"
    assert [row.id for row in feed.match("PyPI", "litellm", "1.114.0")] == [CRITICAL_KEY]


def test_the_rebuild_writes_the_list_only_when_set_and_drops_twins() -> None:
    collector = advisory_feed.Collector()
    built = collector.build(NOW, advisory_feed.MAX_FEED_BYTES, source="test", extra={}, render=json.dumps)
    assert "repo_advisories" not in built.document   # `aak update` writes none
    collector.repo = _repo_rows()
    collector.add("PyPI", {"id": GIT_LOW, "modified": "2026-12-22T00:00:00Z", "affected": [
        {"package": {"ecosystem": "PyPI", "name": "mcp-server-git"}, "versions": ["2026.11.4"]}]})
    built = collector.build(NOW, advisory_feed.MAX_FEED_BYTES, source="test", extra={}, render=json.dumps)
    assert GIT_LOW not in {e["id"] for e in built.document["repo_advisories"]}
    assert {CRITICAL_KEY, FS_LOW, WEBUI} <= {e["id"] for e in built.document["repo_advisories"]}


# ---- the bundled refresh ------------------------------------------------------------------------


class _Answer:
    def __init__(self, body: bytes, link: str = "") -> None:
        self._body, self.headers = body, {"Link": link}

    def read(self, _size: int = -1) -> bytes:
        return self._body

    def __enter__(self) -> _Answer:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None


def test_the_refresh_reads_every_page_and_never_sends_the_token_elsewhere() -> None:
    sources = (advisory_feed.RepoSource("PyPI", "litellm", "BerriAI/litellm"),)
    seen: list[tuple[str, str]] = []
    first = refresh.GITHUB_REPO_ADVISORIES.format(repo="BerriAI/litellm")
    second = "https://api.github.com/repositories/1/security-advisories?page=2"
    page = _page("BerriAI/litellm")

    def opener(request: Any, timeout: float | None = None) -> _Answer:
        seen.append((request.full_url, request.get_header("Authorization")))
        if request.full_url == first:
            return _Answer(json.dumps(page[:1]).encode(), f'<{second}>; rel="next", <{second}>; rel="last"')
        return _Answer(json.dumps(page[1:]).encode(), '<https://api.github.com.example.invalid/x>; rel="next"')

    rows = refresh.fetch_repo_advisories(sources, "t0", opener=opener)
    assert seen == [(first, "Bearer t0"), (second, "Bearer t0")]
    assert {r["id"] for r in rows} == {CRITICAL_KEY, ADMIN, OLDER}


@pytest.mark.parametrize("link, expected", [
    ('<https://api.github.com/x?page=2>; rel="next"', "https://api.github.com/x?page=2"),
    ('<http://api.github.com/x?page=2>; rel="next"', None),
    ('<https://api.github.com.example.invalid/x>; rel="next"', None),
    ('<https://example.invalid/?u=https://api.github.com/x>; rel="next"', None),
    ('<https://api.github.com/x?page=9>; rel="last"', None),
    (None, None),
])
def test_only_a_next_page_on_githubs_api_is_followed(link: str | None, expected: str | None) -> None:
    assert refresh._next_page(link) == expected


def test_a_failed_page_fails_the_refresh() -> None:
    def down(_request: Any, timeout: float | None = None) -> _Answer:
        raise OSError("HTTP Error 502")

    with pytest.raises(refresh.RefreshError, match="^BerriAI/litellm's advisories: OSError: HTTP Error 502"):
        refresh.fetch_repo_advisories(SOURCES[:1], "t0", opener=down)


def test_a_repository_past_the_page_cap_fails_the_refresh(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(refresh, "REPO_MAX_PAGES", 2)

    def endless(_request: Any, timeout: float | None = None) -> _Answer:
        return _Answer(b"[]", '<https://api.github.com/x>; rel="next"')

    with pytest.raises(refresh.RefreshError, match="lists more than 2 pages"):
        refresh.fetch_repo_advisories(SOURCES[:1], "t0", opener=endless)


def test_the_lane_keeps_every_package_a_row_names() -> None:
    assert refresh.bundle_lane("PyPI", "open_webui") == refresh.REPO_LANE
    assert refresh.bundle_lane("PyPI", "langgraph-checkpoint") == refresh.REPO_LANE
    assert refresh.bundle_lane("PyPI", "litellm") == "litellm (AGENT_LANE_TOKENS)"


# ---- the stand-down -------------------------------------------------------------------------------


def _feed_finding(evidence: str, severity: Severity = Severity.CRITICAL) -> Any:
    finding = make_finding(RULE, "requirements.txt", evidence, 1)
    finding.severity = severity
    return finding


def _pin(references: list[str], severity: Severity = Severity.CRITICAL, line: int = 1) -> Any:
    finding = make_finding("AAK-MCP-LITELLM-CVE-2026-114612-001", "requirements.txt", "pinned", line)
    finding.severity = severity
    finding.incident_references = references
    return finding


KEY_EVIDENCE = (f"requirements.txt pins litellm 1.114.0, which {CRITICAL_KEY} (advisory on github.com/BerriAI/litellm, "
                "CVSS 3.x 9.9) lists as affected; it is fixed in 1.114.1")


@pytest.mark.parametrize("pin, kept", [
    (_pin([CRITICAL_KEY]), False),
    (_pin([ADMIN]), True),                              # another advisory
    (_pin([CRITICAL_KEY], Severity.HIGH), True),        # below the finding's severity
    (_pin([CRITICAL_KEY], line=2), True),               # another line
])
def test_a_pin_citing_the_ghsa_id_on_the_line_stands_the_feed_down(pin: Any, kept: bool) -> None:
    feed = _feed_finding(KEY_EVIDENCE)
    out = _drop_known_vulns_a_rule_reports([feed, pin])
    assert (feed in out) is kept and pin in out


def test_an_advisory_with_a_cve_is_still_matched_by_its_cve_alone() -> None:
    evidence = "uv.lock resolves vllm 0.31.1, which GHSA-h3rc-j82p-2c3h (CVE-2026-115915, CVSS 3.x 8.1) lists as affected"
    assert evidence_ids(evidence) == {"CVE-2026-115915"}
