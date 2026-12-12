"""2026-12-12: five records the CVE watcher filed as #1416 to #1420, and four it would file next.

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

A dry run of the watcher with its caps lifted found four more on 2026-12-12, disposed here before
its next run:

* CVE-2026-149781, Pydantic AI: data shaped as a file came back as one. New pin
  `AAK-PYDANTICAI-CVE-2026-149781-001`, read in the wheels.
* CVE-2026-149104, MetaMCP's server log: joins `AAK-MCP-METAMCP-CVE-2026-79538-001` on image tags
  from 2.2.0, as CVE-2026-149103 did (tests/test_cve_batch_2026_12_10_b.py).
* CVE-2026-149043 (`mcp-media-processor`) and CVE-2026-149044 (`@ckvv/mcp-server-music`), shell
  injection in two MCP servers with no fixed release: presence-only npm pins, read in the tarballs.

NVD's API records of CVE-2026-123885 and the four are saved unedited under tests/fixtures/nvd_cna,
as the API returned them on 2026-12-12; the other four were saved by the 2026-12-11 sections.
`CHANGELOG.cves.md` holds the reasoning. Nothing here touches the network.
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
from agent_audit_kit.rules.fixable import PIN_TABLE_FIXABLE
from agent_audit_kit.scanners import container_image_pins, malicious_extensions, mcp_cve_pins_2026_07
from agent_audit_kit.scanners.known_vulns import evidence_cves

HERE = Path(__file__).parent
REPO = HERE.parent
PACKAGE_DIR = REPO / "agent_audit_kit"
NVD_CNA = HERE / "fixtures" / "nvd_cna"
CVES = HERE / "fixtures" / "cves"
LIMITS = HERE / "fixtures" / "limitations"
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

PYDANTIC, METAMCP, MEDIA, MUSIC = "CVE-2026-149781", "CVE-2026-149104", "CVE-2026-149043", "CVE-2026-149044"
PYDANTIC_RULE = "AAK-PYDANTICAI-CVE-2026-149781-001"
METAMCP_RULE = "AAK-MCP-METAMCP-CVE-2026-79538-001"
MEDIA_RULE = "AAK-MCP-MEDIAPROCESSOR-CVE-2026-149043-001"
MUSIC_RULE = "AAK-MCP-CKVVMUSIC-CVE-2026-149044-001"
NEW_RULES = (PYDANTIC_RULE, MEDIA_RULE, MUSIC_RULE)
# The older Pydantic AI rules whose ranges also hold releases the new one reports.
OLDER_PYDANTIC = ("AAK-PYDANTICAI-CVE-2026-148142-001", "AAK-PYDANTICAI-CVE-2026-148247-001")
HARNESS_RULE = "AAK-PYDANTICAI-HARNESS-CVE-2026-148141-001"
CAP_ENDING = "a lockfile entry keeps its line at any depth."

# record -> the issue the watcher filed it under ("not filed" for a record it has not).
ISSUES: dict[str, str] = {LMSTUDIO: "#1416", CIRCLE_SHELL: "#1417", CIRCLE_REBIND: "#1418",
                          CIRCLE_PATHS: "#1419", SPRING: "#1420", PYDANTIC: "not filed",
                          METAMCP: "not filed", MEDIA: "not filed", MUSIC: "not filed"}
RULED_1211 = (LMSTUDIO, CIRCLE_SHELL, CIRCLE_REBIND, CIRCLE_PATHS)
FOUR = (PYDANTIC, METAMCP, MEDIA, MUSIC)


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
    """NVD's keyword feed and its package source serve the nine saved records. No issue is read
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


def test_without_this_section_the_watcher_files_the_five_with_no_earlier_row(tmp_path: Path) -> None:
    """The 2026-12-11 rows already keep the other four from being filed."""
    (tmp_path / "ledger.md").write_text(_cut(_HEADING), encoding="utf-8")
    assert _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json") == sorted([SPRING, *FOUR])


def test_the_four_match_on_the_mcp_keyword() -> None:
    w = _watcher()
    for cve in FOUR:
        assert "mcp" in [keyword for keyword in w.KEYWORDS if keyword in _text(cve).lower()], cve
        assert w.is_relevant(_text(cve)), cve


def test_without_the_three_sections_the_watcher_files_all_nine(tmp_path: Path) -> None:
    """Not vacuous: each of the nine is a record the watcher files."""
    (tmp_path / "ledger.md").write_text(_cut(_HEADING, _LMSTUDIO_SECTION, _BATCH_1211), encoding="utf-8")
    assert _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json") == sorted(ISSUES)


# ---- the ledger -----------------------------------------------------------------------------

_LABEL = re.compile(r"\((?:unreleased|v\d+\.\d+\.\d+)\)")
_HEADING = re.compile(r"\n## 2026-12-12 \((?:unreleased|v\d+\.\d+\.\d+)\): 9 records")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")
_DATED = re.compile(r"\n## (\d{4}-\d{2}-\d{2}) ")


def _ledger_section() -> str:
    return _section_of(_HEADING)


def _ledger_section_rows() -> list[str]:
    return [line for line in _ledger_section().splitlines() if line.startswith("| CVE-")]


def _row(record: str) -> str:
    (row,) = [line for line in _ledger_section_rows() if line.startswith(f"| {record} ")]
    return row


def test_the_rows_are_the_nine_records_by_score() -> None:
    assert [line.split(" | ")[0][2:] for line in _ledger_section_rows()] == [
        LMSTUDIO, CIRCLE_SHELL, CIRCLE_REBIND, CIRCLE_PATHS, SPRING, PYDANTIC, METAMCP, MEDIA, MUSIC]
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


def test_the_rows_state_the_four_rulings() -> None:
    assert _row(PYDANTIC).startswith(
        f"| {PYDANTIC} | 6.8 | `pydantic-ai`, `pydantic-ai-slim`, `pydantic-ai-harness` (PyPI) | "
        f"**New pin** `{PYDANTIC_RULE}` (MEDIUM): from 2.68.0 below 2.80.0, and the harness below 0.80.0")
    assert _row(METAMCP).startswith(
        f"| {METAMCP} | 5.4 | `ghcr.io/metatool-ai/metamcp` (image) | **Joins** `{METAMCP_RULE}` (CRITICAL) on "
        "image tags from 2.2.0 and `latest`; no fixed release.")
    assert _row(MEDIA).startswith(
        f"| {MEDIA} | 5.3 | `mcp-media-processor` (npm) | **New pin** `{MEDIA_RULE}` (MEDIUM): every release "
        "from 1.0.2, read in the tarballs (the record gives 1.0.0 to 1.0.8); no fixed release")
    assert _row(MUSIC).startswith(
        f"| {MUSIC} | 5.3 | `@ckvv/mcp-server-music` (npm) | **New pin** `{MUSIC_RULE}` (MEDIUM): every "
        "release, read in the tarballs; no fixed release")
    assert "Unscoped npm `mcp-server-music`, another project, is not matched." in _row(MUSIC)
    for cve in FOUR:
        assert "out of scope" not in _row(cve).lower(), cve


def test_the_headings() -> None:
    headings = [line for line in _ledger_section().splitlines() if line.startswith("### ")]
    assert headings == [
        f"### {LMSTUDIO} (#1416): ruled on 2026-12-11, `{LMSTUDIO_RULE}`",
        f"### {CIRCLE_SHELL} (#1417), {CIRCLE_REBIND} (#1418) and {CIRCLE_PATHS} (#1419): left to the "
        "advisory feed on 2026-12-11",
        f"### {SPRING} (#1420): out of scope",
        f"### {PYDANTIC} ({_issue(PYDANTIC)}): new pin",
        f"### {METAMCP} ({_issue(METAMCP)}): joins the MetaMCP image rule",
        f"### {MEDIA} ({_issue(MEDIA)}): new pin",
        f"### {MUSIC} ({_issue(MUSIC)}): new pin",
    ]


def _issue(cve: str) -> str:
    return ISSUES[cve] if ISSUES[cve].startswith("#") else "not filed"


# Ids the section cites that earlier sections disposed: Continue's precedent, the Pydantic AI and
# MetaMCP records ruled on 2026-12-10, and the MetaMCP rule's first record, inside its id.
CITED = (CONTINUE, "CVE-2026-148247", "CVE-2026-149103", "CVE-2026-79538")


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    """Any id the ledger names is never filed. Besides the nine and the Pydantic AI record's
    advisory, the section names only records ledgered before."""
    assert set(_IDS.findall(_ledger_section())) == {*ISSUES, *CITED, "GHSA-985j-fggj-xw7r"}
    ledger = LEDGER.read_text(encoding="utf-8")
    for cve in CITED:
        assert ledger.count(cve) > _ledger_section().count(cve), cve


def test_the_section_states_what_was_read() -> None:
    section = " ".join(_ledger_section().split())
    for text in ("from 15:19:16 to 15:19:19 UTC on 2026-12-11",
                 "the LM Studio section merged at 17:24 UTC that day, the CVE batch at 03:48 UTC on 2026-12-12",
                 "it counts each record once, at its earliest in-scope row",
                 "with this section it files none, and without it the five with no earlier row",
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


def test_the_section_states_what_was_read_for_the_four() -> None:
    section = " ".join(_ledger_section().split())
    for text in ("`pydantic-ai-slim` 2.67.0 has no `external_events.py` or `RequestInput`, 2.68.0 adds both",
                 "every harness release from 0.1.1, the first (2026-04-13), validates a CodeMode result "
                 "through `TypeAdapter(ToolReturnContent)`",
                 "`pydantic-ai` requires its own `pydantic-ai-slim` version",
                 "`AAK-KNOWN-VULN-001` holds it and stands down on the rule's lines, measured",
                 "The advisory feed 0.7.2 bundles does not hold it",
                 "arrive in 2.1.0 and are byte-identical to 2.4.22",
                 "ec54ade7 (12 Nov) partitions `get`, makes `clear` admin-only and is in no tag",
                 "GHCR's `latest`, `2`, `2.4` and `2.4.22` were one digest on 2026-12-12",
                 "the v2.5.x git tags sit on an older side line and have no image",
                 "names it on 2.2.0, 2.4.22 and `latest` and not on 2.1.1, measured",
                 "1.0.0 and 1.0.1 call ImageMagick through the `imagemagick` module",
                 "1.0.2 runs `pngquant` through `exec` with the path in the command",
                 "All nine releases are dated 2025-02-14",
                 "both scoped releases ship the same `dist/index.js`",
                 "closed unmerged on 2026-11-18",
                 "unscoped `mcp-server-music` (0.0.1, 2026-01-11) names another project's repository"):
        assert text.lower() in section.lower(), text
    for cve in (METAMCP, MEDIA, MUSIC):
        start = section.index(f"### {cve} ")
        end = section.index("### ", start + 4) if "### " in section[start + 4:] else len(section)
        assert "`aak update` adds nothing for it" in section[start:end], cve


def test_the_title_counts_the_outcomes() -> None:
    filed = sorted((ISSUES[cve] for cve in FOUR if ISSUES[cve].startswith("#")), key=lambda s: int(s[1:]))
    who = (f"9 records filed as #1416 to #1420 and {filed[0]} to {filed[-1]}" if len(filed) == 4
           else "9 records, 5 filed as #1416 to #1420 and 4 the watcher has not filed")
    assert _LABEL.sub("(LABEL)", _ledger_section().splitlines()[1], count=1) == (
        f"## 2026-12-12 (LABEL): {who}, 3 pinned by new rules, 1 joins the MetaMCP image rule, 4 ruled on "
        "2026-12-11, 1 out of scope, 3 new rules")
    named = {rule_id for line in _ledger_section_rows() for rule_id in RULES if f"`{rule_id}`" in line}
    assert named == {LMSTUDIO_RULE, KNOWN, METAMCP_RULE, *NEW_RULES}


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


def test_the_latency_page_reads_the_four_new_records_as_shipped_on_2026_12_12() -> None:
    shipped, out_of_scope = _latency().parse_ledger(LEDGER.read_text(encoding="utf-8"))
    page = (REPO / "docs" / "cve-latency.md").read_text(encoding="utf-8")
    for cve in FOUR:
        assert shipped[cve][0] == date(2026, 12, 12) and cve not in out_of_scope, cve
        assert len([line for line in page.splitlines() if line.startswith(f"| {cve} |")]) == 1, cve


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


def test_the_changelog_names_the_new_rules_and_the_join_under_unreleased() -> None:
    text = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    unreleased, released = text.index("## [Unreleased]"), text.index("## [0.7.2]")
    lines = text[unreleased:released].splitlines()
    (pins,) = [line for line in lines if PYDANTIC_RULE in line]
    assert MEDIA_RULE in pins and MUSIC_RULE in pins
    (join,) = [line for line in lines if METAMCP in line]
    assert join.startswith(f"- {METAMCP_RULE} (CRITICAL) now also names {METAMCP} on MetaMCP image tags from 2.2.0")
    for cve, issue in ISSUES.items():
        if cve in FOUR and issue.startswith("#"):
            assert f"issue {issue[1:]}" in (pins + join), cve


# ---- the four records the watcher would file next: the saved records -------------------------


def test_the_four_saved_records() -> None:
    expected = {
        PYDANTIC: ("7cec5f2f-3032-4006-8740-31f605ffab5f", "2026-12-11T15:19:43.663", 6.8, ["CWE-843", "CWE-918"]),
        METAMCP: ("disclosure@vulncheck.com", "2026-12-09T20:25:04.377", 5.4, ["CWE-862"]),
        MEDIA: ("cna@vuldb.com", "2026-12-10T01:17:37.840", 5.3, ["CWE-77", "CWE-78"]),
        MUSIC: ("cna@vuldb.com", "2026-12-10T01:17:38.097", 5.3, ["CWE-77", "CWE-78"]),
    }
    for cve, (source, published, score, cwes) in expected.items():
        record = _nvd(cve)["cve"]
        assert (record["id"], record["sourceIdentifier"], record["published"]) == (cve, source, published)
        (v31,) = record["metrics"]["cvssMetricV31"]
        assert (v31["source"], v31["cvssData"]["baseScore"]) == (source, score), cve
        assert [d["value"] for w in record["weaknesses"] for d in w["description"]] == cwes, cve


def test_what_the_four_records_say() -> None:
    assert "logs.get and logs.clear" in _text(METAMCP) and "metamcpLogStore" in _text(METAMCP)
    assert "outputFilename" in _text(MEDIA)
    assert "play-music" in _text(MUSIC)
    assert "GHSA-985j-fggj-xw7r" in json.dumps(_nvd(PYDANTIC)["cve"]["references"])


def test_what_nvd_names_for_the_four() -> None:
    package_map = nvd_feed.load_package_map()
    assert nvd_feed.record_packages(_nvd(PYDANTIC), package_map) == [
        ("PyPI", "pydantic-ai", "collectionURL"), ("PyPI", "pydantic-ai-harness", "collectionURL"),
        ("PyPI", "pydantic-ai-slim", "collectionURL")]
    for cve in (METAMCP, MEDIA, MUSIC):
        assert nvd_feed.record_packages(_nvd(cve), package_map) == [], cve
        assert nvd_feed._registry_asks(_nvd(cve), package_map, nvd_feed.load_launch_map()) == [], cve


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def test_aak_update_adds_nothing_for_the_three_with_no_package() -> None:
    collector = advisory_feed.Collector()
    collector.add_nvd([e for cve in (METAMCP, MEDIA, MUSIC) for e in _entries(cve)], None)
    assert collector.write(now=NOW).nvd == 0


def test_the_pydantic_ranges_nvd_gives() -> None:
    ranges = {e["name"]: e["ranges"] for e in _entries(PYDANTIC)}
    assert ranges == {
        "pydantic-ai": [{"introduced": "2.68.0", "last_affected": "2.79.0"}],
        "pydantic-ai-slim": [{"introduced": "2.68.0", "last_affected": "2.79.0"}],
        "pydantic-ai-harness": [{"introduced": "0", "last_affected": "0.79.0"}],
    }


# ---- the three new rules ----------------------------------------------------------------------


def _pins(root: Path, rule_id: str) -> list[str]:
    return [f.rule_id for f in mcp_cve_pins_2026_07.scan(root)[0] if f.rule_id == rule_id]


def _pin_rows(rule_id: str) -> list[Any]:
    return [p for p in mcp_cve_pins_2026_07._PINS if p.rule_id == rule_id]


def test_the_rules() -> None:
    for rule_id, cve in ((PYDANTIC_RULE, PYDANTIC), (MEDIA_RULE, MEDIA), (MUSIC_RULE, MUSIC)):
        rule = RULES[rule_id]
        assert rule.cve_references == [cve] and rule.severity is Severity.MEDIUM, rule_id
        assert rule.limitations.endswith(CAP_ENDING), rule_id
    for rule_id in (MEDIA_RULE, MUSIC_RULE):
        assert RULES[rule_id].owasp_mcp_references == ["MCP05:2025", "MCP04:2025"]
        assert RULES[rule_id].remediation.startswith("No fixed release exists.")
    assert RULES[PYDANTIC_RULE].owasp_mcp_references == []
    assert "Not an MCP surface" in RULES[PYDANTIC_RULE].limitations


def test_the_pin_rows() -> None:
    assert [(r.names, r.introduced, r.floor, r.ecosystem, r.requires_version) for r in _pin_rows(PYDANTIC_RULE)] == [
        (("pydantic-ai", "pydantic-ai-slim"), (2, 68, 0), (2, 80, 0), "py", True),
        (("pydantic-ai-harness",), None, (0, 80, 0), "py", True)]
    (media,) = _pin_rows(MEDIA_RULE)
    assert (media.names, media.introduced, media.floor, media.ecosystem) == (
        ("mcp-media-processor",), (1, 0, 2), None, "js")
    (music,) = _pin_rows(MUSIC_RULE)
    assert (music.names, music.introduced, music.floor, music.ecosystem) == (
        ("@ckvv/mcp-server-music",), None, None, "js")
    for row in (media, music):
        assert not row.requires_version and not row.no_release and not row.requires_arg and not row.records


def test_only_the_floored_rule_is_fixable() -> None:
    assert PYDANTIC_RULE in PIN_TABLE_FIXABLE
    assert MEDIA_RULE not in PIN_TABLE_FIXABLE and MUSIC_RULE not in PIN_TABLE_FIXABLE


@pytest.mark.parametrize(("line", "reported"), [
    ("pydantic-ai==2.67.0", False), ("pydantic-ai==2.68.0", True), ("pydantic-ai-slim==2.68.0", True),
    ("pydantic-ai-slim[mcp]==2.79.0", True), ("pydantic-ai==2.80.0", False), ("pydantic-ai-slim==1.107.11", False),
    ("pydantic-ai", False), ("pydantic-ai-harness==0.1.1", True), ("pydantic-ai-harness==0.73.0", True),
    ("pydantic-ai-harness==0.79.0", True), ("pydantic-ai-harness==0.80.0", False), ("pydantic-ai-harness", False)])
def test_pydantic_ai_versions(tmp_path: Path, line: str, reported: bool) -> None:
    root = _write(tmp_path, "requirements.txt", line + "\n")
    assert _pins(root, PYDANTIC_RULE) == ([PYDANTIC_RULE] if reported else [])


def test_one_pydantic_finding_per_family_in_a_file(tmp_path: Path) -> None:
    root = _write(tmp_path, "requirements.txt",
                  "pydantic-ai==2.79.0\npydantic-ai-slim==2.79.0\npydantic-ai-harness==0.79.0\n")
    assert _pins(root, PYDANTIC_RULE) == [PYDANTIC_RULE, PYDANTIC_RULE]


def test_the_older_pydantic_rules_fire_where_the_limitation_says(tmp_path: Path) -> None:
    root = _write(tmp_path, "requirements.txt", "pydantic-ai==2.68.0\npydantic-ai-harness==0.24.0\n")
    found = {f.rule_id for f in mcp_cve_pins_2026_07.scan(root)[0]}
    assert {PYDANTIC_RULE, *OLDER_PYDANTIC, HARNESS_RULE} <= found


@pytest.mark.parametrize(("version", "reported"), [
    ("1.0.0", False), ("1.0.1", False), ("1.0.2", True), ("1.0.5", True), ("1.0.8", True), ("^1.0.0", True),
    ("latest", True), ("*", True)])
def test_mcp_media_processor_versions(tmp_path: Path, version: str, reported: bool) -> None:
    root = _write(tmp_path, "package.json",
                  json.dumps({"name": "app", "dependencies": {"mcp-media-processor": version}}))
    assert _pins(root, MEDIA_RULE) == ([MEDIA_RULE] if reported else [])


@pytest.mark.parametrize(("version", "reported"), [("0.0.1", True), ("0.0.2", True), ("latest", True), ("*", True)])
def test_ckvv_music_versions(tmp_path: Path, version: str, reported: bool) -> None:
    root = _write(tmp_path, "package.json",
                  json.dumps({"name": "app", "dependencies": {"@ckvv/mcp-server-music": version}}))
    assert _pins(root, MUSIC_RULE) == ([MUSIC_RULE] if reported else [])


@pytest.mark.parametrize(("args", "rule_id", "reported"), [
    (["-y", "mcp-media-processor"], MEDIA_RULE, True), (["-y", "mcp-media-processor@1.0.8"], MEDIA_RULE, True),
    (["-y", "mcp-media-processor@1.0.1"], MEDIA_RULE, False), (["-y", "@ckvv/mcp-server-music"], MUSIC_RULE, True),
    (["-y", "@ckvv/mcp-server-music@0.0.2"], MUSIC_RULE, True), (["-y", "mcp-server-music"], MUSIC_RULE, False),
    (["-y", "mcp-server-music@0.0.1"], MUSIC_RULE, False)])
def test_npx_launches(tmp_path: Path, args: list[str], rule_id: str, reported: bool) -> None:
    root = _write(tmp_path, ".mcp.json", json.dumps({"mcpServers": {"s": {"command": "npx", "args": args}}}))
    assert _pins(root, rule_id) == ([rule_id] if reported else [])


def test_the_unscoped_music_package_is_not_matched_in_a_manifest(tmp_path: Path) -> None:
    root = _write(tmp_path, "package.json",
                  json.dumps({"name": "app", "dependencies": {"mcp-server-music": "0.0.1"}}))
    assert _pins(root, MUSIC_RULE) == []


def test_a_pypi_name_is_not_the_npm_package(tmp_path: Path) -> None:
    root = _write(tmp_path, "requirements.txt", "mcp-media-processor==1.0.8\n")
    assert _pins(root, MEDIA_RULE) == []


def test_a_lockfile_entry_is_read(tmp_path: Path) -> None:
    root = _write(tmp_path, "package-lock.json", json.dumps({
        "name": "app", "lockfileVersion": 3, "packages": {
            "": {"name": "app"},
            "node_modules/mcp-media-processor": {"version": "1.0.8"},
            "node_modules/@ckvv/mcp-server-music": {"version": "0.0.2"}}}))
    assert _pins(root, MEDIA_RULE) == [MEDIA_RULE] and _pins(root, MUSIC_RULE) == [MUSIC_RULE]


@pytest.mark.parametrize(("folder", "rule_id"), [
    ("cve-2026-149781-pydantic-ai", PYDANTIC_RULE), ("cve-2026-149043-mcp-media-processor", MEDIA_RULE),
    ("cve-2026-149044-ckvv-mcp-server-music", MUSIC_RULE)])
def test_cve_fixtures(folder: str, rule_id: str) -> None:
    assert rule_id in {f.rule_id for f in run_scan(CVES / folder / "vulnerable").findings}
    assert rule_id not in {f.rule_id for f in run_scan(CVES / folder / "negative").findings}


@pytest.mark.parametrize("rule_id", NEW_RULES)
def test_limitation_pairs(rule_id: str) -> None:
    def fires(case: str) -> bool:
        return any(f.rule_id == rule_id for f in run_scan(LIMITS / rule_id / case, rules=[rule_id]).findings)
    assert fires("positive") and not fires("blind_spot")


# ---- the Pydantic AI record and the advisory feed ---------------------------------------------


def _update() -> None:
    """The feed `aak update` writes (HOME is per test) after reading NVD's record."""
    collector = advisory_feed.Collector()
    collector.add_nvd(_entries(PYDANTIC), None)
    collector.write(now=NOW)


def _feed(findings: list[Finding]) -> dict[str, Severity]:
    return {cve: f.severity for f in findings if f.rule_id == KNOWN for cve in evidence_cves(f.evidence)}


@pytest.mark.parametrize("line", ["pydantic-ai==2.79.0", "pydantic-ai-slim==2.68.0", "pydantic-ai-harness==0.79.0",
                                  "pydantic-ai-harness==0.1.1"])
def test_the_feed_stands_down_on_the_pins_lines(tmp_path: Path, line: str) -> None:
    _update()
    _write(tmp_path, "requirements.txt", line + "\n")
    findings = run_scan(tmp_path).findings
    assert PYDANTIC_RULE in {f.rule_id for f in findings} and PYDANTIC not in _feed(findings)
    assert _feed(run_scan(tmp_path, rules=[KNOWN]).findings).get(PYDANTIC) == Severity.MEDIUM


@pytest.mark.parametrize("line", ["pydantic-ai==2.67.0", "pydantic-ai==2.80.0", "pydantic-ai-harness==0.80.0"])
def test_neither_reports_outside_the_range(tmp_path: Path, line: str) -> None:
    _update()
    _write(tmp_path, "requirements.txt", line + "\n")
    findings = run_scan(tmp_path).findings
    assert PYDANTIC_RULE not in {f.rule_id for f in findings} and PYDANTIC not in _feed(findings)


# ---- the MetaMCP join -------------------------------------------------------------------------


def _image(root: Path, ref: str) -> list[Finding]:
    _write(root, "docker-compose.yml", f"services:\n  app:\n    image: {ref}\n")
    return container_image_pins.scan(root)[0]


def test_the_metamcp_rule_names_the_record() -> None:
    rule = RULES[METAMCP_RULE]
    assert rule.cve_references[-1] == METAMCP and rule.severity is Severity.CRITICAL
    assert METAMCP in rule.description and METAMCP in rule.limitations
    assert f"AAK-MCP-METAMCP-{METAMCP}-001" not in RULES


def test_the_record_joins_the_2_2_0_row() -> None:
    first, owners = [p for p in container_image_pins._PINS if p.rule_id == METAMCP_RULE]
    assert METAMCP not in first.cves and first.floor == (2, 2, 0)
    assert owners.introduced == (2, 2, 0) and owners.floating_affected and owners.cves[-1] == METAMCP


@pytest.mark.parametrize(("tag", "names_it"), [
    ("2.0.6", False), ("2.1.0", False), ("2.1.1", False), ("2.1", False), ("2.2.0", True), ("2.2", True),
    ("2.4.22", True), ("latest", True)])
def test_metamcp_tags_name_the_record_from_2_2_0(tmp_path: Path, tag: str, names_it: bool) -> None:
    (finding,) = [f for f in _image(tmp_path, f"ghcr.io/metatool-ai/metamcp:{tag}") if f.rule_id == METAMCP_RULE]
    assert "CVE-2026-79538" in finding.evidence and (METAMCP in finding.evidence) is names_it


@pytest.mark.parametrize("tag", ["2", "2.4"])
def test_the_floating_tags_stay_unreported_as_the_limitation_says(tmp_path: Path, tag: str) -> None:
    """GHCR's `2` and `2.4` were 2.4.22's digest on 2026-12-12, as `latest` was."""
    assert not [f for f in _image(tmp_path, f"ghcr.io/metatool-ai/metamcp:{tag}") if f.rule_id == METAMCP_RULE]
    assert "The floating `2` and `2.4` tags are not reported" in RULES[METAMCP_RULE].limitations


def test_the_metamcp_fixtures() -> None:
    def evidence(case: str) -> str:
        (finding,) = [f for f in run_scan(CVES / "cve-2026-149104-metamcp" / case).findings
                      if f.rule_id == METAMCP_RULE]
        return finding.evidence
    assert METAMCP in evidence("vulnerable") and METAMCP not in evidence("negative")
