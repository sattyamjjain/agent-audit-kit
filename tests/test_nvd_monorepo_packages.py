"""Records of GitHub's CNA about a monorepo's package, and npm documents over the registry cap.

NVD's CVE-2026-140097 (Vite, CISA KEV from 2026-12-11) names vendor `vitejs` and products
`vite` and `vite-plus` and no package. On 0.7.3 `aak update` printed it for review as
"vitejs / vite (CVE-2026-140097): npm create-vite (in packages/create-vite), npm vite (not
read)": npm's full `vite` document was 39,064,262 bytes, over `REGISTRY_MAX_BYTES`, and
any package in a folder of the repository was a review case. `RegistryLookup` now reads
an oversized npm document as npm's abbreviated document (its releases) and `/<name>/latest`
(its repository), and maps the one accepted package whose name and folder are the
record's product (how = "registry-repo-folder"), whatever other folders were accepted.

The registry answers are the ones recorded on 2026-12-12 under
tests/fixtures/nvd_cna/registry/vite (index.json says which are cut and how); NVD's record
is tests/fixtures/nvd_cna/CVE-2026-140097.json, unedited.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit import advisory_feed, nvd_feed

HERE = Path(__file__).resolve().parent
REGISTRY = HERE / "fixtures" / "nvd_cna" / "registry" / "vite"
NVD_VITE = HERE / "fixtures" / "nvd_cna" / "CVE-2026-140097.json"
VITE_CVE = "CVE-2026-140097"
VITE_REPO = "github.com/vitejs/vite"
DEC_12 = datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc)
VITE_URL = f"{nvd_feed.NPM_REGISTRY}/vite"
JSON = "application/json"


def _over_the_cap() -> bytes:
    """A document longer than `REGISTRY_MAX_BYTES`, as npm's full `vite` (39 MB) was."""
    return b'{"pad": "' + b"a" * nvd_feed.REGISTRY_MAX_BYTES + b'"}'


def _not_found(url: str) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(url, 404, "Not Found", {}, None)  # type: ignore[arg-type]


class _Registry:
    """npm and PyPI as they answered on 2026-12-12, by URL and Accept header, every request kept.
    npm's full vite document answers with a stub over the cap; `replaced` answers chosen
    (URL, Accept) pairs instead. A request neither holds fails the test (KeyError)."""

    def __init__(self, replaced: dict[tuple[str, str], object] | None = None) -> None:
        index = json.loads((REGISTRY / "index.json").read_text())
        self.recorded = {(row["url"], row["accept"]): row for row in index["answers"]}
        self.replaced = {(VITE_URL, JSON): _over_the_cap(), **(replaced or {})}
        self.asked: list[tuple[str, str]] = []
        self.requests: list[urllib.request.Request] = []

    def __call__(self, request: urllib.request.Request, timeout: float | None = None) -> io.BytesIO:
        key = (urllib.parse.unquote(request.full_url), request.get_header("Accept") or "")
        self.asked.append(key)
        self.requests.append(request)
        answer = self.replaced[key] if key in self.replaced else self._recorded(key)
        if isinstance(answer, BaseException):
            raise answer
        return io.BytesIO(answer if isinstance(answer, bytes) else json.dumps(answer).encode())

    def _recorded(self, key: tuple[str, str]) -> object:
        row = self.recorded[key]
        if row["status"] == 404:
            return _not_found(key[0])
        return gzip.decompress((REGISTRY / row["file"]).read_bytes())


class _Nvd:
    """One NVD page holding the given records."""

    def __init__(self, *vulns: dict[str, Any]) -> None:
        self.page = {"resultsPerPage": len(vulns), "startIndex": 0, "totalResults": len(vulns),
                     "format": "NVD_CVE", "version": "2.0", "vulnerabilities": list(vulns)}

    def __call__(self, request: urllib.request.Request, timeout: float | None = None) -> io.BytesIO:
        return io.BytesIO(json.dumps(self.page).encode())


def _record() -> dict[str, Any]:
    return json.loads(NVD_VITE.read_text(encoding="utf-8"))["vulnerabilities"][0]


def _rows_without_vite() -> tuple[nvd_feed.MapRow, ...]:
    return tuple(row for row in nvd_feed.load_package_map() if row.repo != VITE_REPO)


def _fetch(registry: _Registry, rows: tuple[nvd_feed.MapRow, ...] | None = None) -> nvd_feed.Fetched:
    return nvd_feed.fetch(2, opener=_Nvd(_record()), sleep=lambda _s: None, now=DEC_12,
                          rows=_rows_without_vite() if rows is None else rows, registry_lookups=10,
                          registry_opener=registry)


def _flagged(entries: list[dict[str, Any]], version: str) -> list[str]:
    feed = advisory_feed.parse_feed({"entries": [], "nvd": entries}, "cached", Path("a.json"))
    return sorted(cve for row in feed.match("npm", "vite", version) for cve in row.cves)


# -- the fixtures ----------------------------------------------------------------------------------------


def test_the_recordings_are_the_answers_and_the_cuts_say_what_they_left_out() -> None:
    index = json.loads((REGISTRY / "index.json").read_text())
    files = set()
    for row in index["answers"]:
        if row["status"] == 404:
            assert row["file"] is None
            continue
        body = gzip.decompress((REGISTRY / row["file"]).read_bytes())
        if "cut" in row:
            assert (len(body), hashlib.sha256(body).hexdigest()) == (row["stored_bytes"], row["stored_sha256"])
            assert row["bytes"] > row["stored_bytes"]
        else:
            assert (len(body), hashlib.sha256(body).hexdigest()) == (row["bytes"], row["sha256"])
        files.add(row["file"])
    assert files == {path.name for path in REGISTRY.glob("*.gz")}
    abbreviated = json.loads(gzip.decompress((REGISTRY / "npm__vite.abbreviated.json.gz").read_bytes()))
    assert "repository" not in abbreviated and "8.3.6" in abbreviated["versions"]
    latest = json.loads(gzip.decompress((REGISTRY / "npm__vite__latest.json.gz").read_bytes()))
    assert latest["repository"] == {"url": "git+https://github.com/vitejs/vite.git", "type": "git",
                                    "directory": "packages/vite"}


def test_nvd_s_record_names_two_products_of_vitejs_and_no_package() -> None:
    cve = _record()["cve"]
    assert (cve["id"], cve["sourceIdentifier"], cve["cisaExploitAdd"], cve["cisaActionDue"]) == (
        VITE_CVE, nvd_feed.GITHUB_CNA, "2026-12-11", "2026-12-14")
    pairs = [(a["vendor"], a["product"]) for block in cve["affected"] for a in block["affectedData"]]
    assert pairs == [("vitejs", "vite"), ("vitejs", "vite-plus")]
    assert nvd_feed.record_packages(_record(), _rows_without_vite()) == []


# -- the reviewed row --------------------------------------------------------------------------------------


def test_the_reviewed_row_maps_vite_and_nothing_maps_vite_plus() -> None:
    assert nvd_feed.record_packages(_record(), nvd_feed.load_package_map()) == [("npm", "vite", "map")]


# -- step 4 without the row ----------------------------------------------------------------------------------


def test_without_its_row_vite_maps_from_its_folder_and_create_vite_does_not() -> None:
    registry = _Registry()
    fetched = _fetch(registry)
    assert [(e["name"], e["id"], e["mapped_by"]) for e in fetched.entries] == [("vite", VITE_CVE, "registry-repo-folder")]
    assert registry.asked == [
        (f"{nvd_feed.NPM_REGISTRY}/vite-plus", JSON),       # npm's vite-plus names voidzero-dev/vite-plus
        (f"{nvd_feed.PYPI_REGISTRY}/vite-plus/json", JSON),  # 404
        (f"{nvd_feed.NPM_REGISTRY}/-/v1/search?text=vite-plus&size=250", JSON),  # no hit links vitejs/vite-plus
        (VITE_URL, JSON),                                   # 39 MB in full: over the cap
        (VITE_URL, nvd_feed.NPM_ABBREVIATED),               # its releases
        (f"{VITE_URL}/latest", JSON),                       # its repository: vitejs/vite, packages/vite
        (f"{nvd_feed.PYPI_REGISTRY}/vite/json", JSON),      # PyPI's vite is icyphox/vite
        (f"{nvd_feed.NPM_REGISTRY}/-/v1/search?text=vite&size=250", JSON),
        (f"{nvd_feed.NPM_REGISTRY}/create-vite", JSON),     # the one search hit linking the repository
    ]
    found = fetched.tally.registry
    assert found is not None and (found.mapped, found.review, found.read, found.failed) == (1, 0, 2, 0)
    assert found.reviews == {}


@pytest.mark.parametrize("version, expected", [
    ("8.3.6", [VITE_CVE]), ("7.3.7", [VITE_CVE]), ("6.4.5", [VITE_CVE]),
    ("8.3.7", []), ("7.3.8", []), ("8.4.2", []), ("3.2.11", []),
])
def test_the_folder_mapped_entry_is_judged_by_github_s_ranges(version: str, expected: list[str]) -> None:
    assert _flagged(_fetch(_Registry()).entries, version) == expected


def test_the_folder_mapped_entry_keeps_nvd_s_kev_dates() -> None:
    (entry,) = _fetch(_Registry()).entries
    assert (entry["kev_added"], entry["kev_due"], entry["severity"], entry["scored_by"]) == (
        "2026-12-11", "2026-12-14", "CRITICAL", "nvd-label")


def test_a_document_over_the_cap_with_no_abbreviated_answer_is_not_read() -> None:
    registry = _Registry({(VITE_URL, nvd_feed.NPM_ABBREVIATED): _not_found(VITE_URL)})
    fetched = _fetch(registry)
    assert fetched.entries == []
    found = fetched.tally.registry
    assert found is not None and found.reviews[("vitejs", "vite")].unread == [("npm", "vite")]
    assert (f"{VITE_URL}/latest", JSON) not in registry.asked


@pytest.mark.parametrize("replaced", [
    {(VITE_URL, nvd_feed.NPM_ABBREVIATED): _over_the_cap()},
    {(f"{VITE_URL}/latest", JSON): _over_the_cap()},
    {(f"{VITE_URL}/latest", JSON): _not_found(f"{VITE_URL}/latest")},
], ids=["abbreviated-over-the-cap", "latest-over-the-cap", "no-latest"])
def test_either_part_over_the_cap_or_missing_leaves_the_package_not_read(replaced: dict[tuple[str, str], object]) -> None:
    fetched = _fetch(_Registry(replaced))
    assert fetched.entries == []
    found = fetched.tally.registry
    assert found is not None and ("npm", "vite") in found.reviews[("vitejs", "vite")].unread


def test_the_abbreviated_request_asks_npm_for_its_install_document() -> None:
    registry = _Registry()
    _fetch(registry)
    (abbreviated,) = [r for r in registry.requests if r.get_header("Accept") == nvd_feed.NPM_ABBREVIATED]
    assert abbreviated.full_url == VITE_URL and abbreviated.get_header("User-agent").startswith("agent-audit-kit/")


def test_end_to_end_an_offline_update_from_the_saved_answers_makes_a_vite_lock_critical(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """`aak update --ecosystems npm --nvd-days 2` with every answer saved (NVD's record, the
    registries', the KEV slice the tests read; OSV's export stubbed as empty) and the map
    without the vite row, so the record maps from its folder; then a vite 8.3.6 lockfile."""
    from click.testing import CliRunner

    from agent_audit_kit import malicious_feed, vuln_db
    from agent_audit_kit.cli import cli
    from agent_audit_kit.scanners import known_vulns

    nvd, registry = _Nvd(_record()), _Registry()

    def route(request: urllib.request.Request, timeout: float | None = None) -> io.BytesIO:
        return (nvd if request.full_url.startswith(nvd_feed.NVD_API) else registry)(request, timeout)

    def no_osv(**_kwargs: object) -> malicious_feed.Refreshed:
        return malicious_feed.Refreshed(malicious_feed.cache_path(), "2026-12-12T12:00:00Z", {"OSV npm": 0}, "skipped")

    without_vite = _rows_without_vite()
    monkeypatch.setattr(vuln_db, "update_database", lambda: 1)
    monkeypatch.setattr(malicious_feed, "refresh", no_osv)
    monkeypatch.setattr(nvd_feed, "_default_opener", lambda: route)
    monkeypatch.setattr(nvd_feed, "load_package_map", lambda path=nvd_feed.PACKAGE_MAP: without_vite)
    result = CliRunner().invoke(cli, ["update", "--ecosystems", "npm", "--nvd-days", "2"])
    assert result.exit_code == 0, result.output
    assert "CISA KEV catalog updated: 1 entries, catalog 2026.12.11" in result.output
    lock = tmp_path / "package-lock.json"
    lock.write_text(json.dumps({"lockfileVersion": 3, "packages": {"": {"name": "x"},
                                                                    "node_modules/vite": {"version": "8.3.6"}}}))
    (finding,) = [f for f in known_vulns.scan(tmp_path)[0] if VITE_CVE in f.evidence]
    assert finding.rule_id == "AAK-KNOWN-VULN-001" and finding.severity.name == "CRITICAL"
    assert "CISA KEV, added 2026-12-11, due 2026-12-14" in finding.evidence
    assert "Feed: the cached copy" in finding.evidence


# -- the decision, offline ------------------------------------------------------------------------------


def _decide(candidates: tuple[nvd_feed.Candidate, ...], product: str = "vite", vendor: str = "vitejs",
            unread: tuple[tuple[str, str], ...] = ()) -> tuple[list[tuple[str, str, str]], nvd_feed.RegistryTally]:
    lookup = nvd_feed.RegistryLookup(limit=0, opener=lambda *_a, **_k: None, sleep=lambda _s: None, now=DEC_12)
    repo = nvd_feed.github_repo({"vendor": vendor, "product": product})
    assert repo is not None
    lookup.answers[repo[0]] = nvd_feed.PairAnswer("2026-12-12T12:00:00Z", candidates, unread)
    affected = {"vendor": vendor, "product": product, "versions": [{"version": "< 9.0.0", "status": "affected"}]}
    return lookup.packages("CVE-2026-990010", affected), lookup.finish()


def _candidate(name: str, folder: str, repo: str = VITE_REPO, ecosystem: str = "npm") -> nvd_feed.Candidate:
    return nvd_feed.Candidate(ecosystem, name, repo, ("1.0.0",), folder)


@pytest.mark.parametrize("candidates, product, mapped", [
    ((_candidate("vite", "packages/vite"),), "vite", [("npm", "vite", "registry-repo-folder")]),
    ((_candidate("vite", "packages/vite"), _candidate("create-vite", "packages/create-vite")), "vite",
     [("npm", "vite", "registry-repo-folder")]),
    ((_candidate("vite", "packages/vite"),), "Vite", [("npm", "vite", "registry-repo-folder")]),  # case-folded
    ((_candidate("vite", "packages/vite"), _candidate("vite-root", "")), "vite", []),       # one at the root
    ((_candidate("vite", "packages/vite"), _candidate("vite", "plugins/vite", ecosystem="PyPI")), "vite", []),
    ((_candidate("@vitejs/vite", "packages/vite"),), "vite", []),                           # not named the product
    ((_candidate("vite", "packages/vite-core"),), "vite", []),                              # nor its folder
    ((_candidate("create-vite", "packages/create-vite"),), "vite", []),
], ids=["vite", "vite-beside-create-vite", "case", "root-too", "two-named", "scoped", "folder-name",
        "create-vite-alone"])
def test_a_folder_package_maps_only_when_named_as_the_product_and_its_folder(
        candidates: tuple[nvd_feed.Candidate, ...], product: str, mapped: list[tuple[str, str, str]]) -> None:
    got, tally = _decide(candidates, product)
    assert got == mapped
    assert (tally.mapped, tally.review) == ((1, 0) if mapped else (0, 1))


def test_misskey_s_record_stays_a_review_case() -> None:
    """misskey-dev/misskey's record is about its server, which npm does not hold; npm's
    misskey-js is the SDK in packages/misskey-js, not named the product."""
    candidate = _candidate("misskey-js", "packages/misskey-js", repo="github.com/misskey-dev/misskey")
    got, tally = _decide((candidate,), product="misskey", vendor="misskey-dev")
    assert got == [] and tally.reviews == {("misskey-dev", "misskey"): nvd_feed.Review(
        [("npm", "misskey-js", "packages/misskey-js")], [], ["CVE-2026-990010"])}


def test_a_package_left_unread_keeps_the_folder_rule_from_mapping() -> None:
    got, tally = _decide((_candidate("vite", "packages/vite"),), unread=(("npm", "vite-other"),))
    assert got == [] and tally.review == 1
