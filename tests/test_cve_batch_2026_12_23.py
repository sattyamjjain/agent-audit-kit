"""The 23 Dec 2026 ledger section: OpenClaw's seven records, the repository advisories the new
fastmcp, Eve and gitlab-mcp rows bring in, the MCP-named records of 22 December, the Flowise and
SGLang records a dry run of the watcher prints, and DB-GPT's launch record, whose closed range the
NVD fix of this change reads.

GitHub reviewed seven OpenClaw advisories on 22 December between 22:43 and 22:46 UTC, and the
watcher filed five from OSV as #1587 to #1591; its cap held back the other two. All seven were in
the feed 0.7.15 ships already. fastmcp's five advisories of 22 December and Eve's of 18 December
name no CVE and reach the feed only through this change's rows, as do zereight/gitlab-mcp's. No
record gets a pin: this change adds no rule. NVD's records are saved unedited under
tests/fixtures/nvd_cna, OSV's for OpenClaw under tests/fixtures/osv, and the repositories'
advisories, trimmed, under tests/fixtures/repo_advisories, all read on 2026-12-23. Nothing touches
the network.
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
from _feed_parts import advisories

HERE = Path(__file__).parent
REPO = HERE.parent
NVD_CNA = HERE / "fixtures" / "nvd_cna"
OSV = HERE / "fixtures" / "osv"
CANNED = HERE / "fixtures" / "repo_advisories"
LEDGER = REPO / "CHANGELOG.cves.md"
NOW = datetime(2026, 12, 23, 6, 0, tzinfo=timezone.utc)
KNOWN = "AAK-KNOWN-VULN-001"


def _cve(n: int) -> str:
    return f"CVE-2026-{n}"


#: OpenClaw's records and the GitHub advisory each cites; the first five are #1587 to #1591.
OPENCLAW = {_cve(100580): "GHSA-8xxh-v4vc-qvm4", _cve(100570): "GHSA-5mrc-77hj-xjxv",
            _cve(100597): "GHSA-crg9-c62w-j2p5", _cve(100579): "GHSA-4wvr-f35r-f8w4",
            _cve(59261): "GHSA-4pqj-3c56-5fqq", _cve(100593): "GHSA-q9j5-4xr6-xqqw",
            _cve(100574): "GHSA-72p2-79fg-pvph"}
ISSUES = {_cve(100580): 1587, _cve(100570): 1588, _cve(100597): 1589, _cve(100579): 1590, _cve(59261): 1591,
          # Filed at 06:02 UTC on 23 Dec, before the section reached main.
          _cve(158256): 1593, _cve(158234): 1594, _cve(158327): 1595, _cve(158328): 1596, _cve(157949): 1597}
FIXED_IN_2026_7_1 = (_cve(100580), _cve(100597), _cve(100579), _cve(100593))
FIXED_IN_2026_8_1 = (_cve(100570), _cve(100574))
DOTENV = _cve(59261)
FASTMCP_CVE, MCPCONTROL, QUARKUS = _cve(156830), _cve(157062), _cve(157949)
SNIPEIT, BOOST, TIDEWAVE = _cve(158275), _cve(158277), _cve(158256)
GITLAB_CVE, REPOMIX_CVE, DBGPT = _cve(61462), _cve(59702), _cve(73034)
FLOWISE, SGLANG_LORA, SGLANG_QWEN = _cve(158234), _cve(158327), _cve(158328)
#: fastmcp's five advisories of 22 Dec for `fastmcp` and `fastmcp-slim`, and Eve's of 18 Dec.
FASTMCP_DEC_22 = ("GHSA-c2xp-w798-5c6j", "GHSA-6hqr-xhrp-282v", "GHSA-rr78-9cpj-xghq",
                  "GHSA-7mhg-vrpr-rxvq", "GHSA-qj57-rjw3-rgx3")
EVE = "GHSA-jhmh-wq24-gp3p"
#: The two gitlab-mcp advisories with a CVE row already (CVE-2026-61568, CVE-2026-137187).
GITLAB_OLD_ROWS = ("GHSA-vmp7-252j-cwp7", "GHSA-5xhm-p3jx-2fmc")
GITLAB_IN_OSV = "GHSA-5648-rgj9-v224"

NVD_RECORDS = (*OPENCLAW, FASTMCP_CVE, MCPCONTROL, QUARKUS, SNIPEIT, BOOST, TIDEWAVE, GITLAB_CVE, REPOMIX_CVE,
               DBGPT, FLOWISE, SGLANG_LORA, SGLANG_QWEN)
NOT_REPORTED = (MCPCONTROL, QUARKUS, SNIPEIT)
#: The NVD records published inside the watcher's window, all on 22 Dec.
THIS_WEEK = (FASTMCP_CVE, MCPCONTROL, QUARKUS, SNIPEIT, BOOST, TIDEWAVE, FLOWISE, SGLANG_LORA, SGLANG_QWEN)
#: Of those, the ones the watcher files: its text filter wants "MCP" or another keyword in the
#: description, which fastmcp's and MCPControl's records spell only as product names; Flowise and
#: SGLang come in by name, from the pin tables.
WATCHED = (QUARKUS, SNIPEIT, BOOST, TIDEWAVE, FLOWISE, SGLANG_LORA, SGLANG_QWEN)


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _osv(ghsa: str) -> dict[str, Any]:
    record: dict[str, Any] = json.loads((OSV / f"{ghsa}.json").read_text(encoding="utf-8"))
    return record


def _page(repo: str) -> list[dict[str, Any]]:
    data: list[dict[str, Any]] = json.loads((CANNED / f"{repo.replace('/', '_')}.json").read_text(encoding="utf-8"))
    return data


def _gitlab_advisories() -> list[str]:
    """The gitlab-mcp advisories the row reads that this section gives a row: every one but the two
    whose CVE has a row already."""
    rows = advisory_feed.load_repo_sources()
    return sorted(a["ghsa_id"] for a in _page("zereight/gitlab-mcp")
                  if advisory_feed.repo_advisory_entries(a, "zereight/gitlab-mcp", rows)
                  and a["ghsa_id"] not in GITLAB_OLD_ROWS)


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1223", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # measures the dedup, not the cap
    return module


def _write(tmp_path: Path, name: str, text: str) -> Path:
    root = tmp_path / "project"
    root.mkdir(exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return root


def _package_json(tmp_path: Path, name: str, version: str) -> Path:
    return _write(tmp_path, "package.json",
                  json.dumps({"name": "demo", "version": "1.0.0", "dependencies": {name: version}}))


def _gemfile_lock(name: str, version: str) -> str:
    return f"GEM\n  remote: https://rubygems.org/\n  specs:\n    {name} ({version})\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  {name}\n"


def _composer_lock(name: str, version: str) -> str:
    return json.dumps({"packages": [{"name": name, "version": version}]}, indent=4)


def _known(root: Path) -> dict[str, str]:
    """Each id AAK-KNOWN-VULN-001 names in a scan of `root`, with its level."""
    named: dict[str, str] = {}
    for f in run_scan(project_root=root, rules=[KNOWN]).findings:
        for text, level in advisories(f):
            for ident in evidence_ids(text):
                named[ident] = level.value
    return named


# ---- NVD's and OSV's records ----------------------------------------------------------------


def test_the_saved_nvd_records() -> None:
    days = {GITLAB_CVE: "2026-07", REPOMIX_CVE: "2026-07", DOTENV: "2026-07", DBGPT: "2026-08",
            **{c: "2026-09" for c in OPENCLAW if c != DOTENV}}
    for cve in NVD_RECORDS:
        record = _nvd(cve)["cve"]
        assert record["id"] == cve, cve
        assert record["published"].startswith(days.get(cve, "2026-12-2")), cve
    for cve in THIS_WEEK:
        assert _nvd(cve)["cve"]["published"][:10] in ("2026-12-22", "2026-12-23"), cve
    for cve, ghsa in OPENCLAW.items():
        assert nvd_feed.cited_advisories(_nvd(cve)["cve"]) == [ghsa], cve


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def test_what_nvd_maps() -> None:
    mapped = {cve: [(e["ecosystem"], e["name"], e["ranges"], e["versions"]) for e in _entries(cve)]
              for cve in NVD_RECORDS}
    for cve in FIXED_IN_2026_7_1:
        assert mapped[cve] == [("npm", "openclaw", [{"introduced": "0", "fixed": "2026.7.1"}], [])], cve
    assert mapped[_cve(100570)] == [("npm", "openclaw", [{"introduced": "2026.3.28", "fixed": "2026.8.1"}], [])]
    assert mapped[_cve(100574)] == [("npm", "openclaw", [{"introduced": "0", "fixed": "2026.8.1"}], [])]
    # The closed range of the fix in this change: no longer every release.
    assert mapped[DOTENV] == [("npm", "openclaw", [{"introduced": "0", "fixed": "2026.5.28"}], [])]
    assert mapped[GITLAB_CVE] == [("npm", "@zereight/mcp-gitlab", [{"introduced": "0", "fixed": "2.1.18"}], [])]
    assert mapped[REPOMIX_CVE] == [("npm", "repomix", [{"introduced": "0", "fixed": "1.14.1"}], [])]
    # VulDB names vendor and product alone: the reviewed PrefectHQ / fastmcp row maps it.
    assert mapped[FASTMCP_CVE] == [("PyPI", "fastmcp", [], [f"4.2.{n}" for n in range(8)])]
    assert mapped[BOOST] == [("Packagist", "laravel/boost", [{"introduced": "0", "fixed": "2.11.2"}], [])]
    assert mapped[TIDEWAVE] == [("RubyGems", "tidewave", [{"introduced": "0.2.0", "fixed": "0.9.2"}], [])]
    assert mapped[FLOWISE] == [("npm", "flowise", [{"introduced": "3.1.0", "last_affected": "3.1.4"}], [])]
    assert mapped[SGLANG_LORA] == [("PyPI", "sglang", [{"introduced": "0", "fixed": "1.0.1"}], [])]
    assert mapped[SGLANG_QWEN] == [("PyPI", "sglang", [{"introduced": "0", "last_affected": "1.0.1"}], [])]
    # DB-GPT's reviewed launch row: up to 0.8.1, which this change no longer reads as every release.
    (launch,) = _entries(DBGPT)
    assert (launch["ecosystem"], launch["name"], launch["ranges"]) == (
        "launch", "eosphoros-ai/DB-GPT", [{"introduced": "0", "last_affected": "0.8.1"}])
    assert launch["match"]["images"] == ["eosphorosai/dbgpt-openai", "eosphorosai/dbgpt"]
    for cve in NOT_REPORTED:
        assert mapped[cve] == [], cve


def test_osv_holds_github_s_reviewed_openclaw_advisories() -> None:
    for cve, ghsa in OPENCLAW.items():
        record = _osv(ghsa)
        assert record["id"] == ghsa and record["aliases"] == [cve], ghsa
        assert record["published"].startswith("2026-12-22T22:4"), ghsa
        (entry,) = advisory_feed.advisory_entries(record, "npm")
        assert entry["name"] == "openclaw"
        assert entry["ranges"] == [r for e in _entries(cve) for r in e["ranges"]], ghsa


def _update() -> None:
    """The cached feed `aak update` writes from these records (HOME is per test)."""
    collector = advisory_feed.Collector()
    for ghsa in OPENCLAW.values():
        collector.add("npm", _osv(ghsa))
    collector.add_nvd([e for cve in NVD_RECORDS for e in _entries(cve)], None)
    collector.write(now=NOW)


@pytest.mark.parametrize(("version", "named"), [
    ("2026.3.27", {*FIXED_IN_2026_7_1, _cve(100574), DOTENV}),    # below 100570's 2026.3.28
    ("2026.5.27", {*FIXED_IN_2026_7_1, *FIXED_IN_2026_8_1, DOTENV}),
    ("2026.5.28", {*FIXED_IN_2026_7_1, *FIXED_IN_2026_8_1}),
    ("2026.7.0", {*FIXED_IN_2026_7_1, *FIXED_IN_2026_8_1}),
    ("2026.7.1", set(FIXED_IN_2026_8_1)),
    ("2026.8.1", set()),
    ("2026.12.18", set()),
])
def test_after_aak_update_openclaw(tmp_path: Path, version: str, named: set[str]) -> None:
    _update()
    found = _known(_package_json(tmp_path, "openclaw", version))
    assert {ident for ident in found if ident.startswith("CVE-")} | {
        cve for cve, ghsa in OPENCLAW.items() if ghsa in found} == named


@pytest.mark.parametrize(("name", "text", "named"), [
    ("requirements.txt", "fastmcp==4.2.7\n", {FASTMCP_CVE: "medium"}),
    ("requirements.txt", "fastmcp==4.2.0\n", {FASTMCP_CVE: "medium"}),
    ("requirements.txt", "fastmcp==4.2.8\n", {}),
    ("requirements.txt", "fastmcp-slim==4.2.7\n", {}),          # the record names fastmcp alone
    ("composer.lock", _composer_lock("laravel/boost", "v2.11.1"), {BOOST: "medium"}),
    ("composer.lock", _composer_lock("laravel/boost", "v2.11.2"), {}),
    ("Gemfile.lock", _gemfile_lock("tidewave", "0.9.1"), {TIDEWAVE: "high"}),
    ("Gemfile.lock", _gemfile_lock("tidewave", "0.2.0"), {TIDEWAVE: "high"}),
    ("Gemfile.lock", _gemfile_lock("tidewave", "0.9.2"), {}),
    ("Gemfile.lock", _gemfile_lock("tidewave", "0.1.3"), {}),
    ("requirements.txt", "sglang==1.0.0\n", {SGLANG_LORA: "high", SGLANG_QWEN: "high"}),
    ("requirements.txt", "sglang==1.0.1\n", {SGLANG_QWEN: "high"}),      # through 1.0.1, the latest
    ("package.json", json.dumps({"dependencies": {"flowise": "3.1.4"}}), {FLOWISE: "high"}),
    ("package.json", json.dumps({"dependencies": {"flowise": "3.0.13"}}), {}),
])
def test_after_aak_update_the_other_records(tmp_path: Path, name: str, text: str, named: dict[str, str]) -> None:
    _update()
    assert _known(_write(tmp_path, name, text)) == named


def test_after_aak_update_nothing_reports_mcpcontrol(tmp_path: Path) -> None:
    _update()
    assert _known(_package_json(tmp_path, "mcp-control", "0.2.0")) == {}


@pytest.mark.parametrize(("tag", "reported"), [("v0.8.1", True), ("v0.8.2", False), ("v0.8.3", False)])
def test_after_aak_update_dbgpt_s_image_is_reported_up_to_0_8_1(tmp_path: Path, tag: str, reported: bool) -> None:
    """The fix, e0c741b, is first in v0.8.2; v0.8.3 is the image's current tag."""
    _update()
    root = _write(tmp_path, "docker-compose.yml", f"services:\n  app:\n    image: eosphorosai/dbgpt:{tag}\n")
    ids = {i for f in run_scan(project_root=root, rules=["AAK-KNOWN-VULN-002"]).findings
           for i in evidence_ids(f.evidence)}
    assert (DBGPT in ids) is reported


# ---- the repositories' advisories -----------------------------------------------------------


@pytest.fixture
def repo_bundled(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A bundled feed holding only what the shipped rows read from the three saved pages."""
    rows = advisory_feed.load_repo_sources()
    entries = [e for repo in ("PrefectHQ/fastmcp", "vercel/eve", "zereight/gitlab-mcp") for a in _page(repo)
               for e in advisory_feed.repo_advisory_entries(a, repo, rows)]
    path = tmp_path / "feed" / "advisories.json"
    path.parent.mkdir()
    path.write_text(json.dumps({"generated_at": "2026-12-23T06:00:00Z", "source": "test", "entries": [], "nvd": [],
                                "launch": [], "repo_advisories": entries}), encoding="utf-8")
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", path)
    return path


def test_the_canned_dec_22_advisories() -> None:
    by_ghsa = {a["ghsa_id"]: a for a in _page("PrefectHQ/fastmcp")}
    for ghsa in FASTMCP_DEC_22:
        advisory = by_ghsa[ghsa]
        assert advisory["published_at"].startswith("2026-12-22T05:1") and advisory["cve_id"] is None, ghsa
        assert {v["package"]["name"] for v in advisory["vulnerabilities"]} & {"fastmcp", "fastmcp-slim"}, ghsa
    (eve,) = _page("vercel/eve")
    assert (eve["ghsa_id"], eve["cve_id"], eve["published_at"][:10]) == (EVE, None, "2026-12-18")


@pytest.mark.parametrize(("version", "named"), [
    ("4.2.10", {"GHSA-c2xp-w798-5c6j": "high", "GHSA-6hqr-xhrp-282v": "high",
                "GHSA-7mhg-vrpr-rxvq": "medium", "GHSA-qj57-rjw3-rgx3": "medium"}),
    ("3.4.16", {"GHSA-c2xp-w798-5c6j": "high", "GHSA-rr78-9cpj-xghq": "high",
                "GHSA-7mhg-vrpr-rxvq": "medium", "GHSA-qj57-rjw3-rgx3": "medium"}),
    ("4.2.11", {}),
    ("3.4.17", {}),
])
def test_fastmcp_s_advisories_of_22_december(tmp_path: Path, repo_bundled: Path, version: str,
                                             named: dict[str, str]) -> None:
    found = _known(_write(tmp_path, "requirements.txt", f"fastmcp=={version}\n"))
    assert {k: v for k, v in found.items() if k in FASTMCP_DEC_22} == named


@pytest.mark.parametrize(("version", "named"), [("0.82.0", {EVE: "critical"}), ("0.7.0", {EVE: "critical"}),
                                                ("0.83.0", {}), ("0.6.0", {})])
def test_eve(tmp_path: Path, repo_bundled: Path, version: str, named: dict[str, str]) -> None:
    assert _known(_package_json(tmp_path, "eve", version)) == named


def _row_range(row: str) -> tuple[str, str, str]:
    """(low, end, kind) from a gitlab-mcp row's `reports ... at` phrase."""
    match = re.search(r"reports (?:every release |from (\S+) )(below|up to) (\S+) at ", row)
    assert match, row
    return match.group(1) or "0", match.group(3), "fixed" if match.group(2) == "below" else "last_affected"


def test_each_gitlab_mcp_row_states_the_advisory_s_range_and_the_feed_reports_it(
        tmp_path: Path, repo_bundled: Path) -> None:
    rows = _rows()
    feed = advisory_feed.load_feed()
    shipped = advisory_feed.load_repo_sources()
    for advisory in _page("zereight/gitlab-mcp"):
        ghsa = advisory["ghsa_id"]
        entries = advisory_feed.repo_advisory_entries(advisory, "zereight/gitlab-mcp", shipped)
        if not entries or ghsa in GITLAB_OLD_ROWS:
            continue
        (entry,) = entries
        (span,) = entry["ranges"]
        low, end, kind = _row_range(rows[ghsa])
        assert (span.get("introduced"), span.get(kind)) == (low, end), ghsa
        inside = end if kind == "last_affected" else (low if low != "0" else None)
        if inside:
            assert any(row.id == ghsa for row in feed.match("npm", "@zereight/mcp-gitlab", inside)), ghsa
        if kind == "fixed":
            assert not any(row.id == ghsa for row in feed.match("npm", "@zereight/mcp-gitlab", end)), ghsa


@pytest.mark.parametrize(("version", "reported"), [("2.1.17", True), ("2.1.18", True), ("2.1.30", True),
                                                   ("2.1.38", False)])
def test_gitlab_mcp_s_job_id_advisory_covers_what_nvd_s_range_leaves(
        tmp_path: Path, repo_bundled: Path, version: str, reported: bool) -> None:
    assert ("GHSA-7c3w-fxgh-frc7" in _known(_package_json(tmp_path, "@zereight/mcp-gitlab", version))) is reported


def test_no_rule_names_the_records() -> None:
    for ident in (*NVD_RECORDS, *OPENCLAW.values(), *FASTMCP_DEC_22, EVE, *_gitlab_advisories()):
        assert not [r for r in RULES.values() if ident in (*r.cve_references, *r.incident_references)], ident


# ---- the watcher ----------------------------------------------------------------------------


def _osv_http(url: str, payload: object = None) -> object:
    if payload is not None:
        return {"results": [{"vulns": [{"id": g, "modified": _osv(g)["modified"]} for g in OPENCLAW.values()]}
                            for _query in payload["queries"]]}   # type: ignore[index]
    return _osv(url.rstrip("/").rsplit("/", 1)[1])


def _repo_http(url: str, _token: str) -> object:
    for repo in ("PrefectHQ/fastmcp", "vercel/eve", "zereight/gitlab-mcp"):
        if f"/repos/{repo}/security-advisories" in url:
            return _page(repo)
    return []


def _dry_run(w: Any, ledger: Path, state: Path) -> list[str]:
    records = [_nvd(cve) for cve in THIS_WEEK]
    repos = ("PrefectHQ/fastmcp", "vercel/eve", "zereight/gitlab-mcp")
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: records,
        osv_source=lambda suppressed: w.osv_records(
            suppressed, packages=[("npm", "openclaw")], http=_osv_http, scorer=lambda _cve: None,
            ghsa_scorer=lambda _ghsa: None, now=NOW),
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": records}], now=NOW),
        repo_source=lambda suppressed: w.repo_advisory_records(
            suppressed, sources=[s for s in w.advisory_feed.load_repo_sources() if s.repo in repos],
            http=_repo_http, token="t", now=NOW),
    )
    return sorted(entry["id"] for entry in found)


_HEADING = re.compile(r"\n## 2026-12-23 \((?:unreleased|v\d+\.\d+\.\d+)\): 55 records, 10 filed as #1587 to #1591 "
                      r"and #1593 to #1597")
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


def test_without_this_section_the_watcher_files_what_this_week_brought(tmp_path: Path) -> None:
    """The OpenClaw seven from OSV, the six repository advisories published this week, and the
    week's NVD records the watcher keeps; the older gitlab-mcp advisories are outside the window,
    and so are NVD's copy of each OpenClaw record and DB-GPT's."""
    (tmp_path / "ledger.md").write_text(_without_section(), encoding="utf-8")
    found = _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json")
    assert found == sorted({*OPENCLAW, *FASTMCP_DEC_22, EVE, *WATCHED})


# ---- the ledger -----------------------------------------------------------------------------


def _rows() -> dict[str, str]:
    return {line.split(" | ")[0][2:]: line for line in _section().splitlines()
            if line.startswith(("| CVE-", "| GHSA-"))}


def _score(row: str) -> float:
    cell = row.split(" | ")[1].split(" ")[0]
    return -1.0 if cell == "n/a" else float(cell)


def test_one_row_per_record_by_score() -> None:
    rows = _rows()
    expected = {*OPENCLAW, *FASTMCP_DEC_22, EVE, FASTMCP_CVE, MCPCONTROL, QUARKUS, SNIPEIT, BOOST, TIDEWAVE,
                GITLAB_CVE, REPOMIX_CVE, DBGPT, FLOWISE, SGLANG_LORA, SGLANG_QWEN, *_gitlab_advisories()}
    assert set(rows) == expected and len(rows) == 55
    scores = [_score(row) for row in rows.values()]
    assert scores == sorted(scores, reverse=True)
    for ident, row in rows.items():
        issue = f"#{ISSUES[ident]}" if ident in ISSUES else "not filed"
        assert row.rstrip().endswith(f"| {issue} |"), row
        assert "out of scope" not in row.lower() and "**New pin**" not in row, ident
        assert ("**Not reported**" in row) is (ident in NOT_REPORTED), ident
        assert ("**Advisory feed**" in row) is (ident not in NOT_REPORTED), ident


def test_every_id_the_section_names_has_a_row_or_an_older_one() -> None:
    named = set(_IDS.findall(_section()))
    older = set(_IDS.findall(_without_section()))
    rows = set(_rows())
    # A GHSA id the section cites for a CVE row stands for that record.
    cited = {*OPENCLAW.values(), *GITLAB_OLD_ROWS}
    assert named - rows - cited <= older, sorted(named - rows - cited - older)


def test_the_heading_counts_match_the_rows() -> None:
    rows = _rows()
    filed = [i for i in rows if i in ISSUES]
    feed = [i for i, r in rows.items() if "**Advisory feed**" in r]
    quiet = [i for i, r in rows.items() if "**Not reported**" in r]
    heading = _section().splitlines()[1]
    assert re.sub(r"\([^)]*\)", "(LABEL)", heading, count=1) == (
        f"## 2026-12-23 (LABEL): {len(rows)} records, {len(filed)} filed as #1587 to #1591 and #1593 to #1597, "
        f"{len(rows) - len(filed)} the watcher has not filed, {len(feed)} left to the advisory feed, "
        f"{len(quiet)} not reported")
