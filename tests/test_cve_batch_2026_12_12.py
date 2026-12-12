"""2026-12-12: five records the CVE watcher filed as #1416 to #1420.

The watcher filed them at 15:19 UTC on 2026-12-11, while both 2026-12-11 ledger sections were in
review, so its dedup read neither section's rows. Four have rows there and their rulings stand:

* CVE-2026-133995 (#1416): `AAK-LMSTUDIO-CVE-2026-133995-001` reads the installed LM Studio
  (tests/test_host_versions.py).
* CVE-2026-95856 (#1417), CVE-2026-95855 (#1418) and CVE-2026-95857 (#1419), CircleCI's MCP
  server: left to the advisory feed (tests/test_cve_batch_2026_12_11.py).

The fifth is new:

* CVE-2026-123885 (#1420), Spring Tools' live information mode, which leaves a Spring Boot
  application it starts open to remote code execution over JMX: IDE extensions, which no project
  file declares at a version, and NVD names no package. Out of scope.

NVD's API record of CVE-2026-123885 is saved unedited under tests/fixtures/nvd_cna, as the API
returned it on 2026-12-12; the other four were saved by the 2026-12-11 sections. `CHANGELOG.cves.md`
holds the reasoning. Nothing here touches the network.
"""

from __future__ import annotations

import importlib.util
import json
import re
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

from agent_audit_kit import advisory_feed, nvd_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import malicious_extensions

HERE = Path(__file__).parent
REPO = HERE.parent
PACKAGE_DIR = REPO / "agent_audit_kit"
NVD_CNA = HERE / "fixtures" / "nvd_cna"
LEDGER = REPO / "CHANGELOG.cves.md"
NOW = datetime(2026, 12, 12, 6, 0, tzinfo=timezone.utc)

LMSTUDIO = "CVE-2026-133995"
CIRCLE_SHELL, CIRCLE_REBIND, CIRCLE_PATHS = "CVE-2026-95856", "CVE-2026-95855", "CVE-2026-95857"
SPRING = "CVE-2026-123885"
LMSTUDIO_RULE = "AAK-LMSTUDIO-CVE-2026-133995-001"
KNOWN = "AAK-KNOWN-VULN-001"
EXTENSION_RULE = "AAK-MALICIOUS-EXTENSION-001"
VENDOR = "Spring"
PRODUCTS = ("Spring Tools for Eclipse", "Spring Tools for VSCode / Cursor / Theia")
EXTENSION = "vmware.vscode-spring-boot"
# Continue's IDE extension record, ruled out of scope on 2026-11-14: the precedent the section cites.
CONTINUE = "CVE-2026-116109"

# record -> the issue the watcher filed it under.
ISSUES: dict[str, str] = {LMSTUDIO: "#1416", CIRCLE_SHELL: "#1417", CIRCLE_REBIND: "#1418",
                          CIRCLE_PATHS: "#1419", SPRING: "#1420"}
RULED_1211 = (LMSTUDIO, CIRCLE_SHELL, CIRCLE_REBIND, CIRCLE_PATHS)


def _nvd(cve: str = SPRING) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _text(cve: str = SPRING) -> str:
    (text,) = [d["value"] for d in _nvd(cve)["cve"]["descriptions"] if d["lang"] == "en"]
    return text


def _write(root: Path, name: str, text: str) -> Path:
    (root / name).parent.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return root


def _names_the_record(finding: Finding) -> bool:
    return SPRING in finding.evidence or SPRING in (
        RULES[finding.rule_id].cve_references if finding.rule_id in RULES else [])


# ---- the saved record -----------------------------------------------------------------------


def test_the_saved_record() -> None:
    record = _nvd()["cve"]
    assert record["id"] == SPRING and record["sourceIdentifier"] == "security@vmware.com"
    assert record["published"] == "2026-12-11T03:20:20.773"
    assert _text().startswith("Starting Spring Boot applications in Spring Tools with live information mode")
    for text in ("JMX-based remote code execution", "(Eclipse, VS Code, Theia, Cursor)",
                 "except the recently introduced extension for Claude Code",
                 "Spring Tools for Eclipse: 5.4.1 and earlier",
                 "Spring Tools for VSCode / Cursor / Theia: 2.4.1 and earlier"):
        assert text in _text(), text


def test_the_score_the_ledger_states() -> None:
    metrics = _nvd()["cve"]["metrics"]
    assert [key for key in metrics if key.startswith("cvssMetric")] == ["cvssMetricV31"]
    (scored,) = metrics["cvssMetricV31"]
    assert scored["source"] == "security@vmware.com"
    assert (scored["cvssData"]["baseScore"], scored["cvssData"]["baseSeverity"]) == (7.8, "HIGH")
    assert scored["cvssData"]["vectorString"] == "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"
    assert [d["value"] for w in _nvd()["cve"]["weaknesses"] for d in w["description"]] == ["CWE-94"]


def test_the_record_cites_spring_s_advisory_alone() -> None:
    assert [r["url"] for r in _nvd()["cve"]["references"]] == ["https://spring.io/security/cve-2026-123885"]


def test_the_record_names_two_products_and_no_package() -> None:
    (affected,) = _nvd()["cve"]["affected"]
    rows = affected["affectedData"]
    assert [(row["vendor"], row["product"]) for row in rows] == [(VENDOR, product) for product in PRODUCTS]
    for row, top in zip(rows, ("5.4.1", "2.4.1")):
        assert "packageURL" not in row and "collectionURL" not in row and "repo" not in row
        assert row["versions"] == [{"version": "0", "lessThanOrEqual": top, "versionType": "custom",
                                    "status": "affected"}]


# ---- why the watcher filed it ---------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1212", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # measures the dedup, not the cap
    return module


def test_the_watcher_matched_claude_code_in_the_clause_that_rules_it_out() -> None:
    """`claude code` is the one keyword in the text, and the only relevance match is the
    extension for Claude Code, which the record names as not affected."""
    w = _watcher()
    assert [keyword for keyword in w.KEYWORDS if keyword in _text().lower()] == ["claude code"]
    assert w.is_relevant(_text())
    assert [m.group(0) for m in w._RELEVANCE_RE.finditer(_text())] == ["Claude Code"]
    assert "except the recently introduced extension for Claude Code" in _text()


# ---- what AAK reads -------------------------------------------------------------------------


def test_the_nvd_half_maps_nothing() -> None:
    package_map = nvd_feed.load_package_map()
    assert nvd_feed.record_packages(_nvd(), package_map) == []
    tally = nvd_feed.Tally()
    assert nvd_feed.record_entries(_nvd(), package_map, tally, nvd_feed.load_launch_map()) == []
    assert tally.unmapped == 1 and tally.unmapped_pairs == {(VENDOR, product): 1 for product in PRODUCTS}
    assert tally.launch == 0 and tally.entries == 0


def test_the_registry_lookup_asks_nothing_about_a_vmware_record() -> None:
    """`aak update` asks npm and PyPI about GitHub's records alone."""
    assert nvd_feed._registry_asks(_nvd(), nvd_feed.load_package_map(), nvd_feed.load_launch_map()) == []


def test_no_package_map_row_or_launch_row_names_spring_tools() -> None:
    document = json.loads((PACKAGE_DIR / "data" / "cna_package_map.json").read_text(encoding="utf-8"))
    for row in [*document["rows"], *document["launch"]]:
        assert row.get("vendor") != VENDOR, row
        assert "spring tools" not in json.dumps(row).lower(), row


def test_aak_update_adds_nothing() -> None:
    """The feed `aak update` writes (HOME is per test) after reading NVD's record; OSV holds no
    record of the CVE."""
    collector = advisory_feed.Collector()
    collector.add_nvd(nvd_feed.merged(nvd_feed.record_entries(
        _nvd(), nvd_feed.load_package_map(), nvd_feed.Tally(), nvd_feed.load_launch_map())), None)
    written = collector.write(now=NOW)
    assert written.nvd == 0
    cached = json.loads(advisory_feed.cache_path().read_text(encoding="utf-8"))
    assert [e for e in cached["nvd"] if e["id"] == SPRING] == []


def test_no_rule_names_the_record() -> None:
    assert not [r for r, rule in RULES.items() if SPRING in rule.cve_references]
    for rule_id, rule in RULES.items():
        for text in (rule.title, rule.description, rule.remediation, rule.limitations):
            assert SPRING not in (text or ""), rule_id


def test_nothing_shipped_names_the_record_or_the_extension() -> None:
    for path in sorted(PACKAGE_DIR.rglob("*")):
        if path.suffix not in (".py", ".json", ".yaml", ".yml", ".toml", ".txt"):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for needle in (SPRING, EXTENSION, "vscode-spring-boot", "Spring Tools"):
            assert needle not in text, (path, needle)


def test_the_host_version_reader_judges_lm_studio_alone() -> None:
    from agent_audit_kit.scanners import host_versions

    assert host_versions.SUBJECT == "lm-studio"
    document = json.loads((PACKAGE_DIR / "data" / "host_advisories.json").read_text(encoding="utf-8"))
    assert {row["subject"] for row in document["advisories"]} == {"lm-studio"}


def _installed(root: Path, version: str) -> Path:
    for editor in (".vscode", ".cursor"):
        _write(root, f"{editor}/extensions/{EXTENSION}-{version}/package.json", json.dumps({
            "name": "vscode-spring-boot", "publisher": "vmware", "version": version}))
        _write(root, f"{editor}/extensions/extensions.json", json.dumps([{
            "identifier": {"id": EXTENSION}, "version": version,
            "relativeLocation": f"{EXTENSION}-{version}"}]))
    _write(root, "project/.vscode/extensions.json", json.dumps({"recommendations": [EXTENSION]}))
    return root


def test_an_installed_affected_extension_is_read_against_the_malicious_feed_alone(tmp_path: Path) -> None:
    """A home with Spring Tools 2.4.1 installed in VS Code and Cursor, and a workspace that
    recommends it: the extension reader reads the folders and the recommendation and reports
    nothing, and no rule of a full scan names the record."""
    root = _installed(tmp_path, "2.4.1")
    findings, scanned = malicious_extensions.scan(root)
    assert findings == []
    assert scanned == {".vscode/extensions/extensions.json", ".cursor/extensions/extensions.json",
                       "project/.vscode/extensions.json"}
    full = run_scan(root).findings
    assert not [f for f in full if _names_the_record(f)]
    assert not [f for f in full if f.rule_id == EXTENSION_RULE]


# ---- the four ruled on 2026-12-11 -----------------------------------------------------------


def test_the_lm_studio_rule_still_names_its_record() -> None:
    rule = RULES[LMSTUDIO_RULE]
    assert LMSTUDIO in rule.cve_references and rule.severity is Severity.CRITICAL


def test_no_pin_names_the_circleci_records() -> None:
    for cve in (CIRCLE_SHELL, CIRCLE_REBIND, CIRCLE_PATHS):
        assert not [r for r in RULES.values() if cve in r.cve_references], cve


def _section_of(heading: re.Pattern[str]) -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = heading.search(text)
    assert match
    end = text.index("\n## ", match.start() + 1)
    return text[match.start():end]


_LMSTUDIO_SECTION = re.compile(r"\n## 2026-12-11 \((?:unreleased|v\d+\.\d+\.\d+)\): LM Studio's two records")
_BATCH_1211 = re.compile(r"\n## 2026-12-11 \((?:unreleased|v\d+\.\d+\.\d+)\): 3 records filed as #1404 to #1406")


def test_the_2026_12_11_rows_stay_as_written() -> None:
    """Dated facts: each keeps its "not filed" cell and its ruling."""
    rows = {line.split(" | ")[0][2:]: line for heading in (_LMSTUDIO_SECTION, _BATCH_1211)
            for line in _section_of(heading).splitlines() if line.startswith("| CVE-")}
    for cve in RULED_1211:
        assert rows[cve].rstrip().endswith("| not filed |"), cve
    assert f"**New rule** `{LMSTUDIO_RULE}` (CRITICAL)" in rows[LMSTUDIO]
    for cve in (CIRCLE_SHELL, CIRCLE_REBIND, CIRCLE_PATHS):
        assert f"| **Advisory feed**: `{KNOWN}` reports" in rows[cve] and "No pin" in rows[cve], cve


# ---- the watcher ----------------------------------------------------------------------------


def _dry_run(w: Any, ledger: Path, state: Path) -> list[str]:
    """NVD's keyword feed and its package source serve the five saved records. No issue is read
    (`owner_repo=None`): the ledger alone decides."""
    records = [_nvd(cve) for cve in ISSUES]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: records,
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": records}]),
    )
    return sorted(entry["id"] for entry in found)


def _cut(*headings: re.Pattern[str]) -> str:
    text = LEDGER.read_text(encoding="utf-8")
    for heading in headings:
        start = heading.search(text)
        assert start
        end = text.index("\n## ", start.start() + 1)
        text = text[:start.start()] + text[end:]
    return text


def test_the_watcher_files_none(tmp_path: Path) -> None:
    w = _watcher()
    w.CHANGELOG_PATH = LEDGER
    assert set(ISSUES) <= w._already_tracked()
    assert _dry_run(w, LEDGER, tmp_path / "state.json") == []


def test_without_this_section_the_watcher_files_the_spring_record_alone(tmp_path: Path) -> None:
    """The 2026-12-11 rows already keep the other four from being filed."""
    (tmp_path / "ledger.md").write_text(_cut(_HEADING), encoding="utf-8")
    assert _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json") == [SPRING]


def test_without_the_three_sections_the_watcher_files_all_five(tmp_path: Path) -> None:
    """Not vacuous: each of the five is a record the watcher files."""
    (tmp_path / "ledger.md").write_text(_cut(_HEADING, _LMSTUDIO_SECTION, _BATCH_1211), encoding="utf-8")
    assert _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json") == sorted(ISSUES)


# ---- the ledger -----------------------------------------------------------------------------

_LABEL = re.compile(r"\((?:unreleased|v\d+\.\d+\.\d+)\)")
_HEADING = re.compile(r"\n## 2026-12-12 \((?:unreleased|v\d+\.\d+\.\d+)\): 5 records filed as #1416 to #1420")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")
_DATED = re.compile(r"\n## (\d{4}-\d{2}-\d{2}) ")


def _ledger_section() -> str:
    return _section_of(_HEADING)


def _ledger_section_rows() -> list[str]:
    return [line for line in _ledger_section().splitlines() if line.startswith("| CVE-")]


def _row(record: str) -> str:
    (row,) = [line for line in _ledger_section_rows() if line.startswith(f"| {record} ")]
    return row


def test_the_rows_are_the_five_records_by_score() -> None:
    assert [line.split(" | ")[0][2:] for line in _ledger_section_rows()] == [
        LMSTUDIO, CIRCLE_SHELL, CIRCLE_REBIND, CIRCLE_PATHS, SPRING]
    scores = [float(line.split(" | ")[1].split()[0]) for line in _ledger_section_rows()]
    assert scores == sorted(scores, reverse=True)


def test_each_row_names_its_issue() -> None:
    for record, issue in ISSUES.items():
        assert _row(record).rstrip().endswith(f"| {issue} |"), record


def test_the_rows_state_the_rulings() -> None:
    assert _row(SPRING).startswith(f"| {SPRING} | 7.8 | ")
    assert "| **Out of scope**, non-pinnable" in _row(SPRING)
    assert "Upgrade Spring Tools for Eclipse to 5.5.0, and the VS Code, Cursor and Theia extension to 2.5.0" in _row(SPRING)
    assert _row(LMSTUDIO).startswith(f"| {LMSTUDIO} | 9.8 | ")
    assert f"| **Ruled 2026-12-11**: `{LMSTUDIO_RULE}` (CRITICAL)" in _row(LMSTUDIO)
    for cve, score, bound, level in ((CIRCLE_SHELL, "9.5 (4.0)", "0.16.1", "CRITICAL"),
                                     (CIRCLE_REBIND, "9.0 (4.0)", "0.17.0", "CRITICAL"),
                                     (CIRCLE_PATHS, "8.8", "0.19.1", "HIGH")):
        assert _row(cve).startswith(f"| {cve} | {score} | `@circleci/mcp-server-circleci` (npm) | ")
        assert "| **Ruled 2026-12-11**: left to the advisory feed." in _row(cve)
        assert f"`{KNOWN}` reports below {bound} at {level} after `aak update`" in _row(cve)
    for cve in RULED_1211:
        assert "No pin, no change." in _row(cve)
        assert "out of scope" not in _row(cve).lower(), cve   # the latency page would read it so


def test_the_headings() -> None:
    headings = [line for line in _ledger_section().splitlines() if line.startswith("### ")]
    assert headings == [
        f"### {LMSTUDIO} (#1416): ruled on 2026-12-11, `{LMSTUDIO_RULE}`",
        f"### {CIRCLE_SHELL} (#1417), {CIRCLE_REBIND} (#1418) and {CIRCLE_PATHS} (#1419): left to the "
        "advisory feed on 2026-12-11",
        f"### {SPRING} (#1420): out of scope",
    ]


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    """Any id the ledger names is never filed; the one other id is Continue's, ledgered before."""
    assert set(_IDS.findall(_ledger_section())) == {*ISSUES, CONTINUE}
    ledger = LEDGER.read_text(encoding="utf-8")
    assert ledger.count(CONTINUE) > _ledger_section().count(CONTINUE)


def test_the_section_states_what_was_read() -> None:
    section = " ".join(_ledger_section().split())
    for text in ("from 15:19:16 to 15:19:19 UTC on 2026-12-11",
                 "the LM Studio section merged at 17:24 UTC that day, the CVE batch at 03:48 UTC on 2026-12-12",
                 "it counts each record once, at its earliest in-scope row",
                 "with this section it files none, and without it CVE-2026-123885 alone",
                 "fixed in 5.5.0", "fixed in 2.5.0", "every release before 5 is affected too",
                 "The watcher filed it on its `claude code` keyword",
                 "with no packageURL or collectionURL", "`aak update` maps nothing, measured",
                 "OSV answered 404 for the CVE", "`VMware.vscode-spring-boot` (2.4.1 dated 15 Oct, 2.5.0 dated 9 Dec)",
                 "npm and PyPI answered 404 for `vscode-spring-boot` and `spring-tools`",
                 "Maven Central has no `spring-boot-language-server`",
                 f"only against the malicious-release feed (`{EXTENSION_RULE}`",
                 "(`scanners/host_versions.py` judges LM Studio alone)",
                 "the advisory feed 0.7.2 bundles holds none of the three"):
        assert text.lower() in section.lower(), text


def test_the_title_counts_the_outcomes() -> None:
    assert _LABEL.sub("(LABEL)", _ledger_section().splitlines()[1], count=1) == (
        "## 2026-12-12 (LABEL): 5 records filed as #1416 to #1420, four the 2026-12-11 sections had "
        "disposed and Spring Tools' live information mode out of scope, no new rule")
    named = {rule_id for line in _ledger_section_rows() for rule_id in RULES if f"`{rule_id}`" in line}
    assert named == {LMSTUDIO_RULE, KNOWN}


def test_the_section_sits_at_the_top_of_the_ledger() -> None:
    """Above both 2026-12-11 sections; any section above it is dated 2026-12-12 or later."""
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    assert all(m.group(1) >= "2026-12-12" for m in _DATED.finditer(text) if m.start() < match.start())
    for older in (_LMSTUDIO_SECTION, _BATCH_1211):
        found = older.search(text)
        assert found and match.start() < found.start()


def _latency() -> Any:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1212", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_latency_page_reads_spring_tools_out_of_scope_and_the_four_once_at_2026_12_11() -> None:
    shipped, out_of_scope = _latency().parse_ledger(LEDGER.read_text(encoding="utf-8"))
    assert SPRING in out_of_scope and SPRING not in shipped
    for cve in RULED_1211:
        assert shipped[cve][0] == date(2026, 12, 11) and cve not in out_of_scope, cve


def test_the_latency_page_lists_each_of_the_four_once() -> None:
    page = (REPO / "docs" / "cve-latency.md").read_text(encoding="utf-8")
    for cve in RULED_1211:
        assert len([line for line in page.splitlines() if line.startswith(f"| {cve} |")]) == 1, cve
    assert not [line for line in page.splitlines() if line.startswith(f"| {SPRING} |")]


def test_the_published_date_comes_from_the_saved_record() -> None:
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    for cve in ISSUES:
        assert published[cve] == _nvd(cve)["cve"]["published"], cve


def test_the_changelog_line_sits_under_unreleased() -> None:
    text = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    unreleased, released = text.index("## [Unreleased]"), text.index("## [0.7.2]")
    assert unreleased < text.index(SPRING) < released
    (line,) = [line for line in text[unreleased:released].splitlines() if SPRING in line]
    for issue in ("issue 1416", "issues 1417 to 1419", "issue 1420"):
        assert issue in line, issue
