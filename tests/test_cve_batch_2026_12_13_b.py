"""2026-12-13, second section: fourteen records published on 12 and 13 December that no section had
disposed of and the watcher has not filed.

The section of CHANGELOG.cves.md rules on each:

* SGLang's Mori backend (CVE-2026-150648), Nezha's four dashboard records (CVE-2026-150668 to
  CVE-2026-150671) and Better Auth's Electron plugin (CVE-2026-150675) are left to the advisory
  feed, which reports them after `aak update` from NVD's entries;
* ORBIT (CVE-2026-150647), heym's SSRF guard (CVE-2026-150655), localGPT-Vision (CVE-2026-150440)
  and the Postiz support bot's five records (CVE-2026-150703 and CVE-2026-150729 to
  CVE-2026-150732) are out of scope.

NVD's API records are saved unedited under tests/fixtures/nvd_cna and OSV's records of the six
feed CVEs under tests/fixtures/osv, as the APIs returned them on 2026-12-13. Nothing here touches
the network.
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
from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import container_image_pins
from agent_audit_kit.scanners.known_vulns import evidence_cves
from _feed_parts import advisories

HERE = Path(__file__).parent
REPO = HERE.parent
NVD_CNA = HERE / "fixtures" / "nvd_cna"
OSV = HERE / "fixtures" / "osv"
LEDGER = REPO / "CHANGELOG.cves.md"
NOW = datetime(2026, 12, 13, 20, 0, tzinfo=timezone.utc)

SGLANG = "CVE-2026-150648"
NEZHA_DDNS, NEZHA_CRON, NEZHA_OAUTH, NEZHA_NAT = (
    "CVE-2026-150668", "CVE-2026-150669", "CVE-2026-150670", "CVE-2026-150671")
NEZHA = (NEZHA_DDNS, NEZHA_CRON, NEZHA_OAUTH, NEZHA_NAT)
ELECTRON = "CVE-2026-150675"
ORBIT, HEYM, LOCALGPT = "CVE-2026-150647", "CVE-2026-150655", "CVE-2026-150440"
POSTIZ_BOT = ("CVE-2026-150703", "CVE-2026-150729", "CVE-2026-150730", "CVE-2026-150731", "CVE-2026-150732")
AFTER_UPDATE = (SGLANG, *NEZHA, ELECTRON)
OUT_OF_SCOPE = (ORBIT, HEYM, LOCALGPT, *POSTIZ_BOT)
RECORDS = (*AFTER_UPDATE, *OUT_OF_SCOPE)

KNOWN = "AAK-KNOWN-VULN-001"
NEZHA_RULE = "AAK-MCP-NEZHA-CVE-2026-111385-001"
HEYM_RULE = "AAK-MCP-HEYM-CVE-2026-100858-001"
BETTERAUTH_RULE = "AAK-MCP-BETTERAUTH-CVE-2026-53512-001"
NEZHA_GO = "github.com/nezhahq/nezha"


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _osv(cve: str) -> dict[str, Any]:
    return json.loads((OSV / f"{cve}.json").read_text(encoding="utf-8"))


def _text(cve: str) -> str:
    (text,) = [d["value"] for d in _nvd(cve)["cve"]["descriptions"] if d["lang"] == "en"]
    return text


def _write(root: Path, name: str, text: str) -> Path:
    (root / name).parent.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return root


def _package_json(root: Path, name: str, version: str) -> Path:
    return _write(root, "package.json", json.dumps({"name": "app", "dependencies": {name: version}}))


def _requirements(root: Path, line: str) -> Path:
    return _write(root, "requirements.txt", f"{line}\n")


def _go_mod(root: Path, module: str, version: str) -> Path:
    return _write(root, "go.mod", f"module example.com/app\n\ngo 1.22\n\nrequire {module} v{version}\n")


def _compose(root: Path, ref: str) -> Path:
    return _write(root, "docker-compose.yml", f"services:\n  app:\n    image: {ref}\n")


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def _update() -> None:
    """The feed `aak update` writes (HOME is per test) from these NVD records: OSV holds each with
    git ranges alone, so NVD's entries are the ones it keeps."""
    collector = advisory_feed.Collector()
    collector.add_nvd([e for cve in AFTER_UPDATE for e in _entries(cve)], None)
    collector.write(now=NOW)


def _feed(findings: list[Finding]) -> dict[str, Severity]:
    """The batch's records the feed rule names, at the severity it reports them."""
    named: dict[str, Severity] = {}
    for f in findings:
        if f.rule_id == KNOWN:
            for text, level in advisories(f):
                for cve in evidence_cves(text):
                    if cve in RECORDS:
                        named[cve] = level
    return named


# ---- the saved records ----------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "source", "published"), [
    (SGLANG, "disclosure@vulncheck.com", "2026-12-12T17:19:23.350"),
    (ORBIT, "disclosure@vulncheck.com", "2026-12-12T17:19:23.167"),
    (HEYM, "disclosure@vulncheck.com", "2026-12-12T17:19:24.670"),
    (LOCALGPT, "cna@vuldb.com", "2026-12-13T02:18:02.277"),
    (NEZHA_DDNS, "disclosure@vulncheck.com", "2026-12-12T17:19:27.217"),
    (NEZHA_CRON, "disclosure@vulncheck.com", "2026-12-12T17:19:27.387"),
    (NEZHA_OAUTH, "disclosure@vulncheck.com", "2026-12-12T17:19:27.587"),
    (NEZHA_NAT, "disclosure@vulncheck.com", "2026-12-12T17:19:27.773"),
    (ELECTRON, "disclosure@vulncheck.com", "2026-12-12T17:19:28.610"),
    (POSTIZ_BOT[0], "4cdc9741-f887-419a-a2fd-acbbd2729276", "2026-12-12T19:19:47.927"),
    (POSTIZ_BOT[1], "4cdc9741-f887-419a-a2fd-acbbd2729276", "2026-12-12T19:19:49.233"),
    (POSTIZ_BOT[2], "4cdc9741-f887-419a-a2fd-acbbd2729276", "2026-12-12T19:19:49.357"),
    (POSTIZ_BOT[3], "4cdc9741-f887-419a-a2fd-acbbd2729276", "2026-12-12T19:19:49.473"),
    (POSTIZ_BOT[4], "4cdc9741-f887-419a-a2fd-acbbd2729276", "2026-12-12T19:19:49.587"),
])
def test_the_saved_record(cve: str, source: str, published: str) -> None:
    record = _nvd(cve)["cve"]
    assert (record["id"], record["sourceIdentifier"], record["published"]) == (cve, source, published)


def test_the_records_say_what_the_section_quotes() -> None:
    assert _text(SGLANG).startswith("SGLang 0.5.9 through 1.0.0 with the Mori disaggregation backend")
    assert "Schmitech ORBIT before 2.22.0" in _text(ORBIT)
    assert "Heym from 0.0.73 before 0.0.91" in _text(HEYM) and "HTTP node URLs" in _text(HEYM)
    assert "rolling release approach" in _text(LOCALGPT)
    for cve in (NEZHA_DDNS, NEZHA_CRON):
        assert _text(cve).startswith("Nezha Dashboard from 2.1.0 before 2.6.0")
    for cve in (NEZHA_OAUTH, NEZHA_NAT):
        assert _text(cve).startswith("Nezha Dashboard before 2.6.0")
    assert _text(ELECTRON).startswith(
        "@better-auth/electron 1.5.0-beta.12 before 1.7.16 and 1.8.0-beta.0 before 1.8.0-beta.5")
    for cve in POSTIZ_BOT:
        assert "Postiz support bot" in _text(cve)


@pytest.mark.parametrize("cve", AFTER_UPDATE)
def test_osv_holds_the_feed_records_with_git_ranges_alone(cve: str) -> None:
    record = _osv(cve)
    assert record["id"] == cve
    assert {r["type"] for a in record["affected"] for r in a.get("ranges", [])} == {"GIT"}
    assert not any(a.get("package") for a in record["affected"])


# ---- what NVD names -------------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "packages"), [
    (SGLANG, [("PyPI", "sglang", "packageURL")]),
    *[(cve, [("Go", NEZHA_GO, "packageURL")]) for cve in NEZHA],
    (ELECTRON, [("npm", "@better-auth/electron", "packageURL")]),
])
def test_the_records_nvd_maps_to_a_package(cve: str, packages: list[tuple[str, str, str]]) -> None:
    assert nvd_feed.record_packages(_nvd(cve), nvd_feed.load_package_map()) == packages


@pytest.mark.parametrize("cve", OUT_OF_SCOPE)
def test_the_records_nvd_maps_to_nothing(cve: str) -> None:
    assert nvd_feed.record_packages(_nvd(cve), nvd_feed.load_package_map()) == []
    assert _entries(cve) == []


def test_the_feed_entries_keep_nvd_s_ranges() -> None:
    (sglang,) = _entries(SGLANG)
    assert (sglang["ranges"], sglang["fixed"], sglang["severity"]) == (
        [{"introduced": "0.5.9", "last_affected": "1.0.0"}], [], "HIGH")
    (electron,) = _entries(ELECTRON)
    assert electron["ranges"] == [{"introduced": "1.5.0-beta.12", "fixed": "1.7.16"},
                                  {"introduced": "1.8.0-beta.0", "fixed": "1.8.0-beta.5"}]


# ---- the advisory feed, before and after `aak update` -------------------------------------


_PROJECTS: list[tuple[Any, dict[str, Severity]]] = [
    (lambda r: _requirements(r, "sglang==0.5.8"), {}),
    (lambda r: _requirements(r, "sglang==0.5.9"), {SGLANG: Severity.HIGH}),
    (lambda r: _requirements(r, "sglang==0.5.19"), {SGLANG: Severity.HIGH}),
    (lambda r: _requirements(r, "sglang==1.0.0"), {SGLANG: Severity.HIGH}),
    (lambda r: _go_mod(r, NEZHA_GO, "2.0.0"), {NEZHA_OAUTH: Severity.MEDIUM, NEZHA_NAT: Severity.HIGH}),
    (lambda r: _go_mod(r, NEZHA_GO, "2.1.0"), {NEZHA_DDNS: Severity.MEDIUM, NEZHA_CRON: Severity.HIGH,
                                               NEZHA_OAUTH: Severity.MEDIUM, NEZHA_NAT: Severity.HIGH}),
    (lambda r: _go_mod(r, NEZHA_GO, "2.5.0"), {NEZHA_DDNS: Severity.MEDIUM, NEZHA_CRON: Severity.HIGH,
                                               NEZHA_OAUTH: Severity.MEDIUM, NEZHA_NAT: Severity.HIGH}),
    (lambda r: _go_mod(r, NEZHA_GO, "2.6.0"), {}),
    (lambda r: _package_json(r, "@better-auth/electron", "1.5.0-beta.12"), {ELECTRON: Severity.HIGH}),
    (lambda r: _package_json(r, "@better-auth/electron", "1.7.15"), {ELECTRON: Severity.HIGH}),
    (lambda r: _package_json(r, "@better-auth/electron", "1.7.16"), {}),
    (lambda r: _package_json(r, "@better-auth/electron", "1.8.0-beta.4"), {ELECTRON: Severity.HIGH}),
    (lambda r: _package_json(r, "@better-auth/electron", "1.8.0-beta.5"), {}),
]


@pytest.mark.parametrize(("make", "named"), _PROJECTS)
def test_after_aak_update_the_feed_reports_them(tmp_path: Path, make: Any, named: dict[str, Severity]) -> None:
    _update()
    assert _feed(run_scan(make(tmp_path)).findings) == named


@pytest.mark.parametrize(("make", "_named"), _PROJECTS)
def test_before_aak_update_nothing_reports_them(tmp_path: Path, make: Any, _named: dict[str, Severity]) -> None:
    assert _feed(run_scan(make(tmp_path)).findings) == {}


@pytest.mark.parametrize(("tag", "reported"), [("v2.3.14", True), ("v2.3.15", False), ("v2.5.0", False)])
def test_the_nezha_image_rule_keeps_its_floor_and_names_none_of_the_four(tmp_path: Path, tag: str,
                                                                          reported: bool) -> None:
    _update()
    findings = run_scan(_compose(tmp_path, f"ghcr.io/nezhahq/nezha:{tag}")).findings
    assert (NEZHA_RULE in {f.rule_id for f in findings}) is reported
    assert _feed(findings) == {}
    (row,) = [p for p in container_image_pins._PINS if p.rule_id == NEZHA_RULE]
    assert (row.introduced, row.floor) == ((2, 1, 0), (2, 3, 15)) and not set(NEZHA) & set(row.cves)


@pytest.mark.parametrize("tag", ["0.0.73", "0.0.90", "0.0.91"])
def test_every_heym_image_the_record_names_is_reported_for_another_flaw(tmp_path: Path, tag: str) -> None:
    findings = run_scan(_compose(tmp_path, f"ghcr.io/heymrun/heym:{tag}")).findings
    assert HEYM_RULE in {f.rule_id for f in findings}
    assert not [f for f in findings if HEYM in f.evidence]


def test_the_floors_stay() -> None:
    from agent_audit_kit.scanners import mcp_cve_pins_2026_07
    (row,) = [p for p in mcp_cve_pins_2026_07._PINS if p.rule_id == BETTERAUTH_RULE]
    assert row.floor == (1, 6, 13)


@pytest.mark.parametrize("cve", RECORDS)
def test_no_rule_names_them(cve: str) -> None:
    assert not [r for r, rule in RULES.items() if cve in rule.cve_references]


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1213b", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # measures the dedup, not the cap
    return module


def _dry_run(w: Any, ledger: Path, state: Path) -> list[str]:
    """NVD's keyword feed and its package source serve the fourteen saved records. No issue is
    read (`owner_repo=None`): the ledger alone decides."""
    records = [_nvd(cve) for cve in RECORDS]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: records,
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": records}]),
    )
    return sorted(entry["id"] for entry in found)


_HEADING = re.compile(r"\n## 2026-12-13 \((?:unreleased|v\d+\.\d+\.\d+)\): 14 records")
_LABEL = re.compile(r"\((?:unreleased|v\d+\.\d+\.\d+)\)")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")
_DATED = re.compile(r"\n## (\d{4}-\d{2}-\d{2}) ")


def _section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    return text[match.start():text.index("\n## ", match.start() + 1)]


def _without_section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    return text[:match.start()] + text[text.index("\n## ", match.start() + 1):]


def test_the_watcher_files_none(tmp_path: Path) -> None:
    w = _watcher()
    w.CHANGELOG_PATH = LEDGER
    assert set(RECORDS) <= w._already_tracked()
    assert _dry_run(w, LEDGER, tmp_path / "state.json") == []


def test_without_this_section_the_watcher_would_file_none_either(tmp_path: Path) -> None:
    """None of the fourteen matches the watcher's keywords, and when they were disposed none
    named a package the pin tables carried, which is why none was filed: the section is what
    disposes of them. Since the 2026-12-15 section pinned `sglang`, the watcher's package source
    reads NVD's records naming it, so without this section it would now file SGLang's Mori
    record alone."""
    (tmp_path / "ledger.md").write_text(_without_section(), encoding="utf-8")
    assert _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json") == ["CVE-2026-150648"]
    w = _watcher()
    for cve in RECORDS:
        assert not w.is_relevant(_text(cve)), cve


# ---- the ledger -----------------------------------------------------------------------------


def _rows() -> list[str]:
    return [line for line in _section().splitlines() if line.startswith("| CVE-")]


def _row(record: str) -> str:
    (row,) = [line for line in _rows() if line.startswith(f"| {record} ")]
    return row


def _score(record: str) -> str:
    """NVD's first CVSS 3.1 score, or its CVSS 4.0 score where the record has no other."""
    metrics = _nvd(record)["cve"]["metrics"]
    if metrics.get("cvssMetricV31"):
        return str(metrics["cvssMetricV31"][0]["cvssData"]["baseScore"])
    return f"{metrics['cvssMetricV40'][0]['cvssData']['baseScore']} (4.0)"


def test_the_rows_are_the_records_and_no_others() -> None:
    assert sorted(line.split(" | ")[0][2:] for line in _rows()) == sorted(RECORDS)


@pytest.mark.parametrize("record", RECORDS)
def test_each_row(record: str) -> None:
    row = _row(record)
    assert row.startswith(f"| {record} | {_score(record)} | ") and row.rstrip().endswith("| not filed |")
    if record in AFTER_UPDATE:
        assert f"| **Advisory feed**: `{KNOWN}` reports " in row and "after `aak update`, measured" in row
        assert "No pin" in row and "out of scope" not in row.lower()
    else:
        assert "| **Out of scope**, non-pinnable: " in row


def test_the_rows_run_by_score() -> None:
    scores = [float(line.split(" | ")[1].split()[0]) for line in _rows()]
    assert scores == sorted(scores, reverse=True)


def test_the_headings() -> None:
    headings = [line for line in _section().splitlines() if line.startswith("### ")]
    assert headings == [
        f"### {SGLANG} (not filed): left to the advisory feed",
        f"### {NEZHA_DDNS}, {NEZHA_CRON}, {NEZHA_OAUTH} and {NEZHA_NAT} (not filed): left to the advisory feed",
        f"### {ELECTRON} (not filed): left to the advisory feed",
        f"### {ORBIT} (not filed): out of scope",
        f"### {HEYM} (not filed): out of scope",
        f"### {LOCALGPT} (not filed): out of scope",
        f"### {', '.join(POSTIZ_BOT[:-1])} and {POSTIZ_BOT[-1]} (not filed): out of scope",
    ]


def test_the_title_counts_the_outcomes() -> None:
    assert _LABEL.sub("(LABEL)", _section().splitlines()[1], count=1) == (
        "## 2026-12-13 (LABEL): 14 records the watcher has not filed, 6 left to the advisory feed, 8 out of scope")
    assert (len(AFTER_UPDATE), len(OUT_OF_SCOPE)) == (6, 8)
    named = {rule_id for line in _rows() for rule_id in RULES if f"`{rule_id}`" in line}
    assert named == {KNOWN}


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    """Any id the ledger names is never filed, so the section names its records and none of the
    earlier CVE ids OSV links three of their advisories to. The rules and the earlier heym record
    it cites were disposed by earlier sections, and it names the Postiz app's image rule in words:
    its id would stop the 5 December section's dry run from seeing that rule's record."""
    assert set(_IDS.findall(_section())) == {
        *RECORDS, "CVE-2026-111385", "CVE-2026-53512", "CVE-2026-100858", "CVE-2026-67545"}


def test_the_section_states_what_was_read() -> None:
    section = " ".join(_section().split())
    for text in ("PyPI's newest release is 1.0.0 (2026-12-01), so no release holds one",
                 "`sglang` 0.5.9, 0.5.19 and 1.0.0 at HIGH, and nothing on 0.5.8",
                 "2.0.0 for CVE-2026-150670 and CVE-2026-150671 alone, and 2.6.0 for none",
                 "v2.3.15 and v2.5.0 get nothing, measured",
                 "1.5.0-beta.12 (2026-02-07) is the package's first release",
                 "whose newest tag is 2.19.1 (2026-10-22, also `latest`), so no image holds the fix",
                 "finds the guard in the HTTP, Slack, Discord and Crawler workflow nodes and other services, and "
                 "in no MCP file",
                 "the repository has no tag, release or package on 2026-12-13",
                 "with this section it files none, and it would file none without it either"):
        assert text in section, text


def test_the_section_sits_above_the_morning_s_batch() -> None:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    assert all(m.group(1) >= "2026-12-13" for m in _DATED.finditer(text) if m.start() < match.start())
    morning = re.compile(r"\n## 2026-12-13 \((?:unreleased|v\d+\.\d+\.\d+)\): 5 records").search(text)
    assert morning and match.start() < morning.start()


# ---- the latency page and CHANGELOG.md --------------------------------------------------------


def _latency() -> Any:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1213b", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_latency_page_reads_the_section() -> None:
    shipped, out_of_scope = _latency().parse_ledger(LEDGER.read_text(encoding="utf-8"))
    page = (REPO / "docs" / "cve-latency.md").read_text(encoding="utf-8")
    for cve in RECORDS:
        if cve in OUT_OF_SCOPE:
            assert cve in out_of_scope and cve not in shipped
            continue
        assert shipped[cve][0] == date(2026, 12, 13) and cve not in out_of_scope, cve
        assert len([line for line in page.splitlines() if line.startswith(f"| {cve} |")]) == 1, cve


def test_the_published_dates_come_from_the_saved_records() -> None:
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    for cve in RECORDS:
        assert published[cve] == _nvd(cve)["cve"]["published"], cve


def _unreleased() -> list[str]:
    # Up to 0.7.4's heading: the release that ships these lines moves them under its own heading,
    # and they must still be found there.
    text = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    return text[text.index("## [Unreleased]"):text.index("## [0.7.4]")].splitlines()


def test_the_changelog_names_every_record() -> None:
    (line,) = [line for line in _unreleased() if line.startswith("- 14 more records published 12 and 13 December")]
    for record in RECORDS:
        assert record in line, record


# ---- the malicious-release feed -------------------------------------------------------------

# The bot's refresh of 13 December (#1443) took both PyPI packages GitHub's malware advisories
# published that morning: the agent lane admits each by its name.
_AGENT_LANE = [("anthropic-utils", "MAL-2026-21797", ["0.28.1", "0.28.2"], "anthropic"),
               ("claude-utils", "MAL-2026-21798", ["1.0.0", "1.0.2", "1.0.3"], "claude")]


@pytest.mark.parametrize(("name", "ident", "versions", "_token"), _AGENT_LANE)
def test_the_bundled_malicious_feed_holds_the_agent_lane_packages(name: str, ident: str, versions: list[str],
                                                                  _token: str) -> None:
    data = json.loads((REPO / "agent_audit_kit" / "data" / "malicious_releases.json").read_text(encoding="utf-8"))
    (entry,) = [e for e in data["entries"] if e["name"] == name]
    assert (entry["id"], entry["ecosystem"], entry["versions"]) == (ident, "PyPI", versions)
    assert entry["url"] == f"https://osv.dev/vulnerability/{ident}"
    assert data["checked_at"] >= data["generated_at"] >= "2026-12-13T16:04:19Z"


@pytest.mark.parametrize(("line", "ident", "reported"), [
    ("anthropic-utils==0.28.2", "MAL-2026-21797", True), ("anthropic-utils==0.28.0", "MAL-2026-21797", False),
    ("claude-utils==1.0.3", "MAL-2026-21798", True), ("claude-utils==1.0.1", "MAL-2026-21798", False),
])
def test_they_are_reported_offline(tmp_path: Path, line: str, ident: str, reported: bool) -> None:
    findings = run_scan(_requirements(tmp_path, line)).findings
    hits = [f for f in findings if f.rule_id == "AAK-MALICIOUS-RELEASE-001" and ident in f.evidence]
    assert bool(hits) is reported
    assert all(f.severity is Severity.CRITICAL for f in hits)


@pytest.mark.parametrize(("name", "_ident", "_versions", "token"), _AGENT_LANE)
def test_the_lane_admits_them_by_name(name: str, _ident: str, _versions: list[str], token: str) -> None:
    spec = importlib.util.spec_from_file_location("refresh_bundled_malicious_1213b",
                                                  REPO / "scripts" / "refresh_bundled_malicious.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    match = module.agent_lane("PyPI", name)
    assert match is not None and match.token == token and match.source == "AGENT_LANE_TOKENS"
