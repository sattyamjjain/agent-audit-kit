"""CISA's Known Exploited Vulnerabilities catalog in the advisory feed (AAK-KNOWN-VULN-001, -002, -003).

On 0.7.3 a vite 8.3.6 lockfile gave no vite finding, offline or after `aak update
--ecosystems npm`, though CISA added Vite's CVE-2026-140097 to the catalog on 11 Dec
2026 with a due date of 14 Dec: the advisory feed rated each record by CVSS or GitHub's
label and never read KEV, the bundle lane dropped a KEV record whose package carries no
agent token, and no reviewed row mapped NVD's vitejs / vite. The catalog now sits beside
the feed (`advisory_feed`, "Known exploited"); a finding on a listed advisory is CRITICAL
and names CISA's dates.

Fixtures, read on 2026-12-12: tests/fixtures/known_vulns/kev/kev-cisa-2026.12.11-slice.json
holds CISA's rows for CVE-2026-140097 and CVE-2026-40217 (LiteLLM, whose OSV record the
bundled feed holds) unedited, with the catalog's header (`count` is the slice's);
tests/fixtures/nvd_cna/CVE-2026-140097.json is NVD's record as its API returned it; the
GHSA-x574-m823-4x7w record is OSV's, unedited (a vite advisory CISA does not list); the
vite-<version> folders hold a package-lock.json resolving that release.
"""

from __future__ import annotations

import io
import json
import shutil
import urllib.error
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from agent_audit_kit import advisory_feed, feed_bundle, malicious_feed, nvd_feed
from agent_audit_kit.cli import cli
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import SCANNER_FAIL_RULE_ID, Finding, Severity
from agent_audit_kit.scanners import known_vulns, known_vulns_launch

HERE = Path(__file__).resolve().parent
KEV_FIXTURES = HERE / "fixtures" / "known_vulns" / "kev"
CISA_SLICE = KEV_FIXTURES / "kev-cisa-2026.12.11-slice.json"
NVD_VITE = HERE / "fixtures" / "nvd_cna" / "CVE-2026-140097.json"
OSV_VITE_NOT_KEV = KEV_FIXTURES / "GHSA-x574-m823-4x7w.json"
OSV_LITELLM = HERE / "fixtures" / "osv" / "GHSA-wxxx-gvqv-xp7p.json"
VITE_CVE, LITELLM_CVE = "CVE-2026-140097", "CVE-2026-40217"
KEV_TEXT = "CISA KEV, added 2026-12-11, due 2026-12-14"
RULE, RULE_LAUNCH, RULE_UNPINNED = "AAK-KNOWN-VULN-001", "AAK-KNOWN-VULN-002", "AAK-KNOWN-VULN-003"
NOW = datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc)


def _vite_nvd_entries() -> list[dict[str, Any]]:
    """NVD's record converted as `aak update` converts it, through the reviewed vitejs / vite row."""
    vuln = json.loads(NVD_VITE.read_text(encoding="utf-8"))["vulnerabilities"][0]
    return nvd_feed.record_entries(vuln, nvd_feed.load_package_map(), nvd_feed.Tally(), nvd_feed.load_launch_map())


def _without_nvd_kev(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{k: v for k, v in entry.items() if k not in ("kev_added", "kev_due")} for entry in entries]


def _osv(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _cache_feed(*records: dict[str, Any], nvd: list[dict[str, Any]] = (),  # type: ignore[assignment]
                launch: list[dict[str, Any]] = ()) -> None:  # type: ignore[assignment]
    """The cached feed `aak update` writes, holding these OSV records and NVD entries (HOME is per test)."""
    collector = advisory_feed.Collector()
    for record in records:
        for ecosystem in sorted({a["package"]["ecosystem"] for a in record["affected"]}):
            collector.add(ecosystem, record)
    collector.nvd, collector.launch = list(nvd), list(launch)
    collector.write(now=NOW)


def _cache_kev(*rows: dict[str, Any], version: str = "2026.12.11") -> None:
    """A cached kev.json listing these slim rows."""
    advisory_feed.write_kev({"catalogVersion": version, "dateReleased": "2026-12-11T20:18:40.5654Z",
                             "read_at": "2026-12-12T12:00:00Z", "source": advisory_feed.KEV_URL,
                             "count": len(rows), "vulnerabilities": list(rows)})


def _slice_kev() -> None:
    """The two CISA rows of the fixture, slimmed as `aak update` slims the catalog, cached."""
    advisory_feed.write_kev(advisory_feed.slim_kev(_osv(CISA_SLICE), "2026-12-12T12:00:00Z"))


def _row(cve: str, added: str = "2026-12-01", due: str = "2026-12-22", ransomware: str = "Unknown",
         ghsa: tuple[str, ...] = ()) -> dict[str, Any]:
    return {"cveID": cve, "vendorProject": "Test", "product": "Test", "dateAdded": added, "dueDate": due,
            "knownRansomwareCampaignUse": ransomware, "ghsa": list(ghsa)}


def _known(root: Path, rule: str = RULE) -> list[Finding]:
    return sorted((f for f in run_scan(root).findings if f.rule_id == rule), key=lambda f: (f.file_path, f.evidence))


def _project(tmp_path: Path, fixture: str) -> Path:
    root = tmp_path / fixture
    shutil.copytree(KEV_FIXTURES / fixture, root)
    return root


# ---- the catalog --------------------------------------------------------------------------------------


def test_the_slim_copy_keeps_the_fields_the_findings_name_and_the_ghsa_ids_cisa_s_notes_give() -> None:
    raw = _osv(CISA_SLICE)
    slim = advisory_feed.slim_kev(raw, "2026-12-12T12:00:00Z")
    assert (slim["catalogVersion"], slim["dateReleased"], slim["read_at"], slim["count"]) == (
        "2026.12.11", "2026-12-11T20:18:40.5654Z", "2026-12-12T12:00:00Z", 2)
    assert slim["vulnerabilities"] == [
        {"cveID": VITE_CVE, "vendorProject": "Vite", "product": "Vite", "dateAdded": "2026-12-11",
         "dueDate": "2026-12-14", "knownRansomwareCampaignUse": "Unknown", "ghsa": ["GHSA-p4f5-76q4-ffq7"]},
        {"cveID": LITELLM_CVE, "vendorProject": "BerriAI", "product": "LiteLLM", "dateAdded": "2026-11-18",
         "dueDate": "2026-12-02", "knownRansomwareCampaignUse": "Unknown", "ghsa": ["GHSA-wxxx-gvqv-xp7p"]},
    ]
    catalog = advisory_feed.parse_kev(slim, "cached", Path("kev.json"))
    assert catalog.entry_for(["GHSA-P4F5-76Q4-FFQ7"]) == catalog.entry_for([VITE_CVE.lower()])
    assert catalog.entry_for(["CVE-2026-1"]) is None


@pytest.mark.shipped_feeds
def test_the_shipped_catalog_is_one_entry_a_line_sorted_and_parses() -> None:
    """The shipped kev.json's form, not its entries (they change every week)."""
    text = advisory_feed.BUNDLED_KEV.read_text(encoding="utf-8")
    data = json.loads(text)
    catalog = advisory_feed.parse_kev(data, "bundled", advisory_feed.BUNDLED_KEV)
    rows = data["vulnerabilities"]
    assert data["count"] == len(rows) == catalog.entries > 1000
    assert [row["cveID"] for row in rows] == sorted(row["cveID"] for row in rows)
    assert text.count("\n") == len(rows) + 9 and data["source"] == advisory_feed.KEV_URL
    assert set(rows[0]) == {"cveID", "vendorProject", "product", "dateAdded", "dueDate",
                            "knownRansomwareCampaignUse", "ghsa"}
    assert advisory_feed.BUNDLED_KEV.stat().st_size < 2_000_000  # in the wheel and the image


@pytest.mark.parametrize("data", [[], {"vulnerabilities": []}, {"catalogVersion": "x"}, {"catalogVersion": " ",
                                                                                          "vulnerabilities": []}])
def test_a_document_that_is_not_a_catalog_is_refused(data: object) -> None:
    with pytest.raises(malicious_feed.FeedError):
        advisory_feed.parse_kev(data, "cached", Path("kev.json"))


def test_an_entry_without_an_id_or_a_date_costs_only_itself() -> None:
    catalog = advisory_feed.parse_kev({"catalogVersion": "v", "vulnerabilities": [
        {"cveID": "CVE-2026-990101"}, {"dateAdded": "2026-01-01"}, "x", {"cveID": 5, "dateAdded": "2026-01-01"},
        {"cveID": "CVE-2026-990102", "dateAdded": "yesterday"}, _row("CVE-2026-990103")]}, "cached", Path("kev.json"))
    assert catalog.entries == 1 and catalog.entry_for(["CVE-2026-990103"]) is not None


# ---- severity and wording -------------------------------------------------------------------------------


@pytest.mark.parametrize("fixture, expected", [
    ("vite-8.3.6", Severity.CRITICAL),
    ("vite-6.4.5", Severity.CRITICAL),
    ("vite-8.3.7", None),   # the fix on the 8.3 line
    ("vite-8.4.2", None),   # npm's `latest` on 2026-12-12
])
def test_a_vite_lock_is_critical_and_names_cisa_s_dates(tmp_path: Path, fixture: str,
                                                         expected: Severity | None) -> None:
    _cache_feed(nvd=_vite_nvd_entries())
    _slice_kev()
    found = [f for f in _known(_project(tmp_path, fixture)) if VITE_CVE in f.evidence]
    if expected is None:
        assert found == []
        return
    (finding,) = found
    assert finding.severity is expected and finding.file_path == "package-lock.json"
    assert f"{VITE_CVE} (NVD CNA record, NVD rates it CRITICAL; {KEV_TEXT})" in finding.evidence


def test_a_kev_listed_advisory_rated_high_is_critical_and_without_the_catalog_keeps_its_own_level(
        tmp_path: Path) -> None:
    """LiteLLM's GHSA record (CVSS 3.x 8.8, HIGH), which the bundled feed holds; CISA added
    CVE-2026-40217 on 18 Nov 2026."""
    (tmp_path / "uv.lock").write_text('version = 1\n\n[[package]]\nname = "litellm"\nversion = "1.83.8"\n'
                                      'source = { registry = "https://pypi.org/simple" }\n', encoding="utf-8")
    _cache_feed(_osv(OSV_LITELLM))
    before = known_vulns.scan(tmp_path)[0]
    assert [(f.severity, "CISA KEV" in f.evidence) for f in before] == [(Severity.HIGH, False)]
    _slice_kev()
    (after,) = known_vulns.scan(tmp_path)[0]
    assert after.severity is Severity.CRITICAL
    assert "GHSA-wxxx-gvqv-xp7p (CVE-2026-40217, PYSEC-2026-2601, CVSS 3.x 8.8; CISA KEV, added 2026-11-18, due 2026-12-02)" \
        in after.evidence


def test_the_same_version_with_no_kev_data_is_the_old_level_with_no_kev_text(tmp_path: Path) -> None:
    """The catalog the tests read lists Vite's CVE alone; LiteLLM's record is not marked."""
    (tmp_path / "uv.lock").write_text('version = 1\n\n[[package]]\nname = "litellm"\nversion = "1.83.8"\n'
                                      'source = { registry = "https://pypi.org/simple" }\n', encoding="utf-8")
    _cache_feed(_osv(OSV_LITELLM))
    (finding,) = known_vulns.scan(tmp_path)[0]
    assert finding.severity is Severity.HIGH and "KEV" not in finding.evidence


def test_a_pin_rule_at_high_no_longer_stands_a_kev_listed_advisory_down(tmp_path: Path) -> None:
    """tests/test_cve_batch_2026_12_02.py measured, with no catalog, that the LiteLLM pin (HIGH)
    on the line stood the feed's finding down. With CISA's listing the feed's finding is
    CRITICAL, above the pin, so both are reported: the pin, and the KEV finding that says
    CISA lists the flaw as exploited."""
    (tmp_path / "uv.lock").write_text('version = 1\n\n[[package]]\nname = "litellm"\nversion = "1.83.8"\n'
                                      'source = { registry = "https://pypi.org/simple" }\n', encoding="utf-8")
    _cache_feed(_osv(OSV_LITELLM))
    _slice_kev()
    findings = run_scan(tmp_path).findings
    assert ("AAK-MCP-LITELLM-CVE-2026-40217-001", Severity.HIGH) in {(f.rule_id, f.severity) for f in findings}
    assert [(f.severity, LITELLM_CVE in f.evidence) for f in findings if f.rule_id == RULE] == [
        (Severity.CRITICAL, True)]


def test_a_non_kev_vite_advisory_keeps_its_own_severity(tmp_path: Path) -> None:
    (tmp_path / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "x"}, "node_modules/vite": {"version": "6.2.0"}}}, indent=2), encoding="utf-8")
    _cache_feed(_osv(OSV_VITE_NOT_KEV), nvd=_vite_nvd_entries())
    _slice_kev()
    (finding,) = known_vulns.scan(tmp_path)[0]
    group = known_vulns.feed_group(finding)
    assert group is not None and finding.severity is Severity.CRITICAL
    found = {part.advisory.id: part for part in group.parts}
    assert {ident: part.level for ident, part in found.items()} == {
        "GHSA-x574-m823-4x7w": "MEDIUM", VITE_CVE: "CRITICAL"}
    assert "KEV" not in found["GHSA-x574-m823-4x7w"].text and KEV_TEXT in found[VITE_CVE].text
    # The KEV-listed advisory, the highest level, is named first.
    assert finding.evidence.index(VITE_CVE) < finding.evidence.index("GHSA-x574-m823-4x7w")


def test_a_test_catalog_listing_a_pypi_cve_outside_the_agent_lane_turns_that_lockfile_hit_critical(
        tmp_path: Path) -> None:
    record = {"id": "GHSA-aaaa-bbbb-kev1", "aliases": ["CVE-2026-990001"], "modified": "2026-12-01T00:00:00Z",
              "database_specific": {"severity": "MODERATE"},
              "affected": [{"package": {"ecosystem": "PyPI", "name": "plain-yaml-lib"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]}]}
    (tmp_path / "requirements.txt").write_text("plain-yaml-lib==1.4.0\n", encoding="utf-8")
    _cache_feed(record)
    (before,) = known_vulns.scan(tmp_path)[0]
    assert before.severity is Severity.MEDIUM
    _cache_kev(_row("CVE-2026-990001", ransomware="Known"))
    (after,) = known_vulns.scan(tmp_path)[0]
    assert after.severity is Severity.CRITICAL
    assert ("(CVE-2026-990001, GitHub rates it MODERATE; CISA KEV, added 2026-12-01, due 2026-12-22; "
            "ransomware use known)") in after.evidence


def test_a_kev_entry_named_only_by_its_ghsa_id_marks_the_advisory(tmp_path: Path) -> None:
    record = {"id": "GHSA-aaaa-bbbb-kev2", "aliases": [], "affected": [
        {"package": {"ecosystem": "npm", "name": "plain-npm-lib"}, "versions": ["1.0.0"]}]}
    _cache_feed(record)
    _cache_kev(_row("CVE-2026-990002", ghsa=("GHSA-aaaa-bbbb-kev2",)))
    (advisory,) = advisory_feed.load_feed().match("npm", "plain-npm-lib", "1.0.0")
    assert (advisory.level, advisory.severity, advisory.kev_added) == ("CRITICAL", "MEDIUM", "2026-12-01")


def test_a_range_that_stays_info_stays_info_and_names_kev(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(json.dumps({"devDependencies": {"vite": ">=8.3.0"}}), encoding="utf-8")
    _cache_feed(nvd=_vite_nvd_entries())
    _slice_kev()
    (finding,) = known_vulns.scan(tmp_path)[0]
    assert finding.severity is Severity.INFO and KEV_TEXT in finding.evidence


def test_nvd_s_own_kev_dates_mark_the_entry_when_the_catalog_does_not_list_it(tmp_path: Path) -> None:
    """NVD carries cisaExploitAdd and cisaActionDue on CVE-2026-140097; `nvd_feed` keeps them."""
    entries = _vite_nvd_entries()
    assert [(e["name"], e["kev_added"], e["kev_due"]) for e in entries] == [("vite", "2026-12-11", "2026-12-14")]
    _cache_feed(nvd=entries)
    _cache_kev(_row("CVE-2026-990003"))  # a catalog that does not list Vite's CVE
    (advisory,) = advisory_feed.load_feed().match("npm", "vite", "8.3.6")
    assert advisory.level == "CRITICAL" and advisory.kev_text() == f"; {KEV_TEXT}"
    _cache_feed(nvd=_without_nvd_kev(entries))
    (advisory,) = advisory_feed.load_feed().match("npm", "vite", "8.3.6")
    assert advisory.kev_added is None and "KEV" not in advisory.label()


def test_the_unpinned_launch_rule_keeps_medium_and_names_kev_and_is_critical_when_every_release_is_affected(
        tmp_path: Path) -> None:
    (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": {
        "v": {"command": "npx", "args": ["-y", "vite"]},
        "o": {"command": "npx", "args": ["-y", "plain-open-lib"]}}}), encoding="utf-8")
    open_ended = {"id": "GHSA-aaaa-bbbb-kev4", "aliases": ["CVE-2026-990004"], "affected": [
        {"package": {"ecosystem": "npm", "name": "plain-open-lib"},
         "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}],
        "database_specific": {"severity": "LOW"}}
    _cache_feed(open_ended, nvd=_vite_nvd_entries())
    _cache_kev(_row("CVE-2026-990004"), _row(VITE_CVE, "2026-12-11", "2026-12-14"))
    found = {f.evidence.split("`")[1]: f for f in known_vulns.scan(tmp_path)[0] if f.rule_id == RULE_UNPINNED}
    assert {key: f.severity for key, f in found.items()} == {
        "npx vite": Severity.MEDIUM, "npx plain-open-lib": Severity.CRITICAL}
    assert all("CISA KEV, added" in f.evidence for f in found.values())


def test_a_launched_binary_a_kev_listed_record_names_is_critical(tmp_path: Path) -> None:
    launch = {"id": "CVE-2026-990005", "aliases": [], "ecosystem": "launch", "name": "test/kevtool",
              "ranges": [{"introduced": "0", "fixed": "2.0.0"}], "versions": [], "fixed": ["2.0.0"],
              "severity": "MEDIUM", "score": None, "scored_by": "", "modified": "", "url": "", "source": "nvd",
              "repo": "", "match": {"commands": [], "go_modules": [], "images": ["test/kevtool"]}}
    (tmp_path / "compose.yaml").write_text("services:\n  a:\n    image: test/kevtool:1.0.0\n"
                                           "  b:\n    image: test/kevtool:latest\n", encoding="utf-8")
    _cache_feed(launch=[launch])
    (before,) = known_vulns_launch.scan(tmp_path)[0]
    assert before.severity is Severity.MEDIUM and "KEV" not in before.evidence
    _cache_kev(_row("CVE-2026-990005"))
    (after,) = known_vulns_launch.scan(tmp_path)[0]
    assert after.severity is Severity.CRITICAL and "CISA KEV, added 2026-12-01, due 2026-12-22" in after.evidence
    (tmp_path / "compose.yaml").write_text("services:\n  b:\n    image: test/kevtool:latest\n", encoding="utf-8")
    (unread,) = known_vulns_launch.scan(tmp_path)[0]
    assert unread.severity is Severity.MEDIUM and "CISA KEV, added" in unread.evidence


# ---- a catalog that cannot be read --------------------------------------------------------------------


@pytest.mark.parametrize("state", ["missing", "corrupt", "not-a-catalog"])
def test_a_missing_or_corrupt_catalog_leaves_the_scan_running_with_one_info_note(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, state: str) -> None:
    bundled = tmp_path / "data" / "kev.json"
    bundled.parent.mkdir()
    if state == "corrupt":
        bundled.write_text('{"catalogVersion": "2026.12.11", "vulnerabilities": [', encoding="utf-8")
    elif state == "not-a-catalog":
        bundled.write_text("[]", encoding="utf-8")
    monkeypatch.setattr(advisory_feed, "BUNDLED_KEV", bundled)
    root = _project(tmp_path, "vite-8.3.6")
    _cache_feed(nvd=_without_nvd_kev(_vite_nvd_entries()))
    result = run_scan(root)
    notes = [f for f in result.findings if f.rule_id == SCANNER_FAIL_RULE_ID]
    assert len(notes) == 1 and notes[0].severity is Severity.INFO
    assert "CISA's KEV catalog could not be read" in notes[0].evidence
    assert "reported at its own severity" in notes[0].evidence
    (finding,) = [f for f in result.findings if f.rule_id == RULE]
    assert finding.severity is Severity.CRITICAL and "KEV" not in finding.evidence  # NVD's CVSS 4.0 label
    assert result.data_feeds["knownVulnerabilities"]["kevCatalog"].startswith("not read (")


def test_a_corrupt_cached_catalog_falls_back_to_the_bundled_one(tmp_path: Path) -> None:
    advisory_feed.kev_cache_path().parent.mkdir(parents=True, exist_ok=True)
    advisory_feed.kev_cache_path().write_text("{", encoding="utf-8")
    catalog = advisory_feed.load_kev()
    assert (catalog.origin, catalog.problem, catalog.catalog_version) == ("bundled", "", "2026.12.11")


def test_a_catalog_over_the_cap_is_not_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    big = tmp_path / "kev.json"
    big.write_text(json.dumps({"catalogVersion": "x", "vulnerabilities": [], "pad": "a" * 2000}), encoding="utf-8")
    monkeypatch.setattr(advisory_feed, "KEV_MAX_BYTES", 1000)
    monkeypatch.setattr(advisory_feed, "BUNDLED_KEV", big)
    assert "larger than 1,000 bytes" in advisory_feed.load_kev().problem


def test_the_benchmarks_read_an_empty_catalog_so_their_figures_stay_as_measured() -> None:
    import sys

    sys.path.insert(0, str(HERE.parent))
    from benchmarks import feed_snapshot

    with feed_snapshot.pinned_feeds():
        catalog = advisory_feed.load_kev()
        assert (catalog.origin, catalog.entries, catalog.problem) == ("bundled", 0, "")
    assert set(feed_snapshot.snapshot_record()["sha256"]) == {"advisories.json", "malicious_releases.json"}


def test_the_scan_report_names_the_catalog_it_read(tmp_path: Path) -> None:
    feeds = run_scan(tmp_path).data_feeds
    assert feeds["knownVulnerabilities"]["kevCatalog"] == "2026.12.11, the bundled copy, released 2026-12-11"


# ---- aak update ------------------------------------------------------------------------------------------


def _offline_update(monkeypatch: pytest.MonkeyPatch, kev_opener: Any) -> Any:
    from agent_audit_kit import vuln_db

    def no_exports(*_args: object, **kwargs: object) -> object:
        raise malicious_feed.FeedUpdateError("offline")

    monkeypatch.setattr(vuln_db, "update_database", lambda: 1)
    monkeypatch.setattr(malicious_feed, "refresh", lambda **_: (_ for _ in ()).throw(
        malicious_feed.FeedUpdateError("URLError: offline")))
    monkeypatch.setattr(advisory_feed, "_default_kev_opener", lambda: kev_opener)
    return CliRunner().invoke(cli, ["update", "--nvd-days", "0"])


def test_aak_update_reads_the_catalog_into_aak_home(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[Any] = []

    def opener(request: Any, timeout: float | None = None) -> io.BytesIO:
        seen.append((request.full_url, request.get_header("User-agent"), timeout))
        return io.BytesIO(CISA_SLICE.read_bytes())

    result = _offline_update(monkeypatch, opener)
    assert [(url, agent.startswith("agent-audit-kit/")) for url, agent, _ in seen] == [(advisory_feed.KEV_URL, True)]
    assert "CISA KEV catalog updated: 2 entries, catalog 2026.12.11 released 2026-12-11, written to " in result.output
    catalog = advisory_feed.load_kev()
    assert (catalog.origin, catalog.entries) == ("cached", 2)


@pytest.mark.parametrize("answer", [
    urllib.error.URLError("offline"),
    urllib.error.HTTPError(advisory_feed.KEV_URL, 503, "Service Unavailable", {}, None),  # type: ignore[arg-type]
    b"<html>maintenance</html>",
    b'{"title": "not a catalog"}',
], ids=["offline", "http-503", "html", "not-a-catalog"])  # ids: 3.9's pytest cannot name an HTTPError
def test_a_failed_catalog_read_keeps_the_copy_scans_read_and_says_so(monkeypatch: pytest.MonkeyPatch,
                                                                     answer: object) -> None:
    _cache_kev(_row("CVE-2026-990006"), version="2026.12.01")
    before = advisory_feed.kev_cache_path().read_bytes()

    def opener(_request: Any, timeout: float | None = None) -> io.BytesIO:
        if isinstance(answer, BaseException):
            raise answer
        return io.BytesIO(answer)  # type: ignore[arg-type]

    result = _offline_update(monkeypatch, opener)
    assert result.exit_code == 2
    assert "CISA KEV catalog read failed: KevUpdateError: " in result.output
    assert "Scans keep using the cached copy, catalog 2026.12.01." in result.output
    assert advisory_feed.kev_cache_path().read_bytes() == before


def test_a_catalog_over_the_cap_is_refused_by_aak_update(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(advisory_feed, "KEV_MAX_BYTES", 100)
    with pytest.raises(advisory_feed.KevUpdateError, match="larger than 100 bytes"):
        advisory_feed.fetch_kev(opener=lambda _r, timeout=None: io.BytesIO(CISA_SLICE.read_bytes()))


def test_the_rebuilt_feed_names_the_catalog_and_its_cut_keeps_kev_listed_records() -> None:
    collector = advisory_feed.Collector()
    collector.kev = advisory_feed.parse_kev(advisory_feed.slim_kev(_osv(CISA_SLICE), "t"), "cached", Path("k"))
    for ident, label, cve in (("GHSA-1", "HIGH", "CVE-2026-1"), ("GHSA-2", "MODERATE", "CVE-2026-2"),
                              ("GHSA-3", "MODERATE", VITE_CVE)):
        collector.add("npm", {"id": ident, "aliases": [cve], "database_specific": {"severity": label}, "affected": [
            {"package": {"ecosystem": "npm", "name": "aak-x"}, "versions": ["1.0.0"]}]})
    built = collector.build(NOW, limit=100)
    document = built.document
    assert document["kev_catalog"] == {"catalogVersion": "2026.12.11", "dateReleased": "2026-12-11T20:18:40.5654Z"}
    assert document["severity_floor"] == "HIGH" and [e["id"] for e in document["entries"]] == ["GHSA-1", "GHSA-3"]
    assert "and any CISA lists as known exploited" in document["source"]


# ---- the feed bundle and the release gate --------------------------------------------------------------


def test_the_catalog_travels_through_export_and_import(tmp_path: Path) -> None:
    _cache_feed(nvd=_vite_nvd_entries())
    _slice_kev()
    exported = feed_bundle.export_bundle(tmp_path / "feeds.tar.gz")
    rows = {row["name"]: row for row in exported.manifest["files"]}
    assert (rows["kev.json"]["entries"], rows["kev.json"]["generatedAt"]) == (2, "2026-12-12T12:00:00Z")
    assert "(catalog 2026.12.11)" in rows["kev.json"]["source"]
    target = tmp_path / "other-home"
    installed = feed_bundle.import_bundle(tmp_path / "feeds.tar.gz", to=target)
    assert "kev.json" in {item.name for item in installed.files}
    assert (target / "kev.json").read_bytes() == advisory_feed.kev_cache_path().read_bytes()


def test_a_bundle_manifest_may_list_the_catalog() -> None:
    schema = json.loads((HERE.parent / "schema" / "feed-bundle-v1.schema.json").read_text(encoding="utf-8"))
    files = schema["properties"]["files"]
    assert "kev.json" in files["items"]["properties"]["name"]["enum"]
    assert files["maxItems"] == len(feed_bundle.FEED_FILES) == 5


# ---- the bundled lane -----------------------------------------------------------------------------------


def _refresh_module() -> Any:
    import importlib.util

    spec = importlib.util.spec_from_file_location("_kev_refresh_bundled_advisories",
                                                  HERE.parent / "scripts" / "refresh_bundled_advisories.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_lane_admits_a_kev_listed_record_outside_it_and_counts_it() -> None:
    refresh = _refresh_module()
    catalog = advisory_feed.parse_kev(advisory_feed.slim_kev(_osv(CISA_SLICE), "t"), "bundled", Path("k"))
    assert refresh.bundle_lane("npm", "vite", ["GHSA-p4f5-76q4-ffq7"], catalog) == "KEV"
    assert refresh.bundle_lane("npm", "vite", ["GHSA-x574-m823-4x7w", "CVE-2025-30208"], catalog) is None
    assert refresh.bundle_lane("npm", "@modelcontextprotocol/sdk", ["CVE-2026-140097"], catalog) == "EXTRA_SCOPES"
    collector = refresh.LaneCollector(lambda ecosystem, name: False, catalog)
    collector.add("npm", _osv(OSV_VITE_NOT_KEV))
    assert collector.entries == []
    collector.lane_nvd(_without_nvd_kev(_vite_nvd_entries()), None, "")
    assert [(e["id"], e["name"]) for e in collector.nvd] == [(VITE_CVE, "vite")]
    assert collector.kev_only == {("nvd", VITE_CVE, "npm", "vite")}


@pytest.mark.shipped_feeds
def test_the_bundled_feed_reports_vite_8_3_6_offline_with_cisa_s_dates(tmp_path: Path) -> None:
    """The order's offline case, on the feed and catalog this checkout ships: the KEV lane
    keeps every KEV-listed record, so a scan with no `aak update` reports it while CISA
    lists CVE-2026-140097 and NVD's or OSV's record of it is in the bundle's window."""
    (finding,) = [f for f in _known(_project(tmp_path, "vite-8.3.6")) if VITE_CVE in f.evidence]
    assert finding.severity is Severity.CRITICAL and KEV_TEXT in finding.evidence
    assert "Feed: the bundled copy" in finding.evidence
    assert [f for f in _known(_project(tmp_path, "vite-8.3.7")) if VITE_CVE in f.evidence] == []
