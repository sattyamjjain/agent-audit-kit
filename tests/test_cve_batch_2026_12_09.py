"""2026-12-09: one record the CVE watcher had not filed.

* CVE-2026-77631 (isaacgounton's sqlite-mcp-server): before 1.1.0 the `create_table` tool checked
  only that its SQL began with CREATE TABLE and never refused a second statement, so a client of a
  Streamable HTTP deployment ran any SQL on the configured database. The server is installed from
  its GitHub source: no package, image or launch spec AAK reads names an affected release, and
  NVD's record names a vendor and product with no packageURL or collectionURL. npm's
  `sqlite-mcp-server` is another maintainer's project, which no vendor statement names, so it is
  not pinned. Out of scope.

NVD's API record is saved unedited under tests/fixtures/nvd_cna, as the API returned it on
2026-12-09. `CHANGELOG.cves.md` holds the reasoning. Nothing here touches the network.
"""

from __future__ import annotations

import importlib.util
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agent_audit_kit import advisory_feed, nvd_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Finding
from agent_audit_kit.rules.builtin import RULES

HERE = Path(__file__).parent
REPO = HERE.parent
PACKAGE_DIR = REPO / "agent_audit_kit"
NVD_CNA = HERE / "fixtures" / "nvd_cna"
LEDGER = REPO / "CHANGELOG.cves.md"
NOW = datetime(2026, 12, 9, 6, 0, tzinfo=timezone.utc)

RECORD = "CVE-2026-77631"
GHSA = "GHSA-459m-cfmm-c26v"
VENDOR, PRODUCT = "isaacgounton", "sqlite-mcp-server"
REPO_URL = f"https://github.com/{VENDOR}/{PRODUCT}"
FIX_COMMIT = "5e5d8d77dc07779710cdb48fff8b2755f7df58b5"
# npm's package of the same name: another maintainer's project, which the record does not name.
NPM_TWIN = "sqlite-mcp-server"

# record -> the issue the watcher filed it under; disposed before filing.
ISSUES: dict[str, str] = {RECORD: "not filed"}


def _nvd() -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{RECORD}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _text() -> str:
    (text,) = [d["value"] for d in _nvd()["cve"]["descriptions"] if d["lang"] == "en"]
    return text


def _write(root: Path, name: str, text: str) -> Path:
    (root / name).parent.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return root


def _names_the_record(finding: Finding) -> bool:
    return RECORD in finding.evidence or GHSA in finding.evidence or RECORD in (
        RULES[finding.rule_id].cve_references if finding.rule_id in RULES else [])


# ---- the saved record -----------------------------------------------------------------------


def test_the_saved_record() -> None:
    record = _nvd()["cve"]
    assert record["id"] == RECORD and record["sourceIdentifier"] == "security-advisories@github.com"
    assert record["published"] == "2026-12-08T22:19:39.310"
    assert _text().startswith("SQLite MCP Server is a Model Context Protocol server")
    for text in ("create_table", "validateCreateTableQuery", "queryHasMultipleStatements",
                 "Streamable HTTP", "fixed in version 1.1.0"):
        assert text in _text()


def test_the_score_the_ledger_states() -> None:
    """GitHub's CVSS 4.0 score is the record's only one."""
    metrics = _nvd()["cve"]["metrics"]
    assert [key for key in metrics if key.startswith("cvssMetric")] == ["cvssMetricV40"]
    (scored,) = metrics["cvssMetricV40"]
    assert (scored["cvssData"]["baseScore"], scored["cvssData"]["baseSeverity"]) == (9.3, "CRITICAL")
    assert [d["value"] for w in _nvd()["cve"]["weaknesses"] for d in w["description"]] == ["CWE-89"]


def test_the_record_cites_the_advisory_the_fix_and_the_release() -> None:
    assert sorted(r["url"] for r in _nvd()["cve"]["references"]) == sorted([
        f"{REPO_URL}/commit/{FIX_COMMIT}",
        f"{REPO_URL}/issues/3",
        f"{REPO_URL}/releases/tag/v1.1.0",
        f"{REPO_URL}/security/advisories/{GHSA}",
    ])


def test_the_record_names_a_vendor_and_product_and_no_package() -> None:
    (affected,) = _nvd()["cve"]["affected"]
    (data,) = affected["affectedData"]
    assert (data["vendor"], data["product"]) == (VENDOR, PRODUCT)
    assert "packageURL" not in data and "collectionURL" not in data and "repo" not in data
    assert data["versions"] == [{"version": "< 1.1.0", "status": "affected"}]


# ---- what AAK reads -------------------------------------------------------------------------


def test_the_nvd_half_maps_nothing() -> None:
    package_map = nvd_feed.load_package_map()
    assert nvd_feed.record_packages(_nvd(), package_map) == []
    tally = nvd_feed.Tally()
    assert nvd_feed.record_entries(_nvd(), package_map, tally, nvd_feed.load_launch_map()) == []
    assert tally.unmapped == 1 and tally.unmapped_pairs == {(VENDOR, PRODUCT): 1}
    assert tally.launch == 0 and tally.entries == 0


def test_no_package_map_row_or_launch_row_names_the_server() -> None:
    document = json.loads((PACKAGE_DIR / "data" / "cna_package_map.json").read_text(encoding="utf-8"))
    for row in [*document["rows"], *document["launch"]]:
        assert row.get("vendor") != VENDOR, row
        assert PRODUCT not in json.dumps(row), row


def test_aak_update_adds_nothing() -> None:
    """The feed `aak update` writes (HOME is per test) after reading NVD's record; OSV holds it
    under its CVE id with a git range alone, which the feed does not read."""
    collector = advisory_feed.Collector()
    collector.add_nvd(nvd_feed.merged(nvd_feed.record_entries(
        _nvd(), nvd_feed.load_package_map(), nvd_feed.Tally(), nvd_feed.load_launch_map())), None)
    written = collector.write(now=NOW)
    assert written.nvd == 0
    cached = json.loads(advisory_feed.cache_path().read_text(encoding="utf-8"))
    assert [e for e in cached["nvd"] if e["id"] == RECORD] == []


def test_no_rule_names_the_record() -> None:
    assert not [r for r, rule in RULES.items() if RECORD in rule.cve_references]
    for rule_id, rule in RULES.items():
        for text in (rule.title, rule.description, rule.remediation, rule.limitations):
            assert RECORD not in (text or "") and GHSA not in (text or ""), rule_id


def test_nothing_shipped_names_the_record_or_the_npm_twin() -> None:
    """No pin table, launch row, bundled feed or reader names the record, its advisory or the npm
    name: a pin on the twin would claim a package the record does not name."""
    for path in sorted(PACKAGE_DIR.rglob("*")):
        if path.suffix not in (".py", ".json", ".yaml", ".yml", ".toml", ".txt"):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for needle in (RECORD, GHSA, NPM_TWIN, f"{VENDOR}/{PRODUCT}"):
            assert needle not in text, (path, needle)


def test_a_project_that_names_the_server_every_way_gets_no_finding_for_the_record(tmp_path: Path) -> None:
    """Measured after `aak update`: the README's launch (`node <clone>/build/index.js`), the npm
    twin at an affected-looking version, the repository URL at the affected tag, and the local image
    the README builds. Other rules may report these lines for what they are; none names the record."""
    collector = advisory_feed.Collector()
    collector.add_nvd([], None)
    collector.write(now=NOW)
    _write(tmp_path, "package.json", json.dumps({
        "name": "x", "version": "1.0.0", "dependencies": {NPM_TWIN: "1.0.0"}}, indent=2))
    _write(tmp_path, ".mcp.json", json.dumps({"mcpServers": {
        "sqlite-clone": {"command": "node", "args": [f"/opt/{PRODUCT}/build/index.js", "/data/app.db"]},
        "sqlite-npm": {"command": "npx", "args": ["-y", f"{NPM_TWIN}@1.0.0"]},
        "sqlite-git": {"command": "npx", "args": ["-y", f"git+{REPO_URL}#v1.0.0"]},
    }}, indent=2))
    _write(tmp_path, "docker-compose.yml",
           f"services:\n  sqlite:\n    image: {PRODUCT}\n  pinned:\n    image: {PRODUCT}:1.0.0\n")
    findings = run_scan(tmp_path).findings
    assert findings, "the project is read: other rules report its launches"
    assert not [f for f in findings if _names_the_record(f)]


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1209", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # measures the dedup, not the cap
    return module


def _dry_run(w: Any, ledger: Path, state: Path) -> list[str]:
    records = [_nvd()]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: records,
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": records}]),
    )
    return sorted(entry["id"] for entry in found)


def test_the_watcher_files_nothing(tmp_path: Path) -> None:
    w = _watcher()
    w.CHANGELOG_PATH = LEDGER
    assert set(ISSUES) <= w._already_tracked()
    assert _dry_run(w, LEDGER, tmp_path / "state.json") == []


def test_without_this_section_the_watcher_would_file_the_record(tmp_path: Path) -> None:
    """Not vacuous: the dry run, on the ledger with this section cut out, files the record."""
    text = LEDGER.read_text(encoding="utf-8")
    start = _HEADING.search(text)
    assert start
    end = text.index("\n## ", start.start() + 1)
    (tmp_path / "ledger.md").write_text(text[:start.start()] + text[end:], encoding="utf-8")
    assert _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json") == sorted(ISSUES)


# ---- the ledger -----------------------------------------------------------------------------

_LABEL = re.compile(r"\((?:unreleased|v\d+\.\d+\.\d+)\)")
_HEADING = re.compile(r"\n## 2026-12-09 \((?:unreleased|v\d+\.\d+\.\d+)\): 1 record the watcher has not filed, "
                      r"isaacgounton's sqlite-mcp-server out of scope")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")


def _ledger_section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match, "the 2026-12-09 section is missing"
    start = match.start()
    end = text.index("\n## ", start + 1)
    return text[start:end]


def _ledger_section_rows() -> list[str]:
    return [line for line in _ledger_section().splitlines() if line.startswith("| CVE-")]


def test_the_record_has_one_out_of_scope_row() -> None:
    (row,) = _ledger_section_rows()
    assert row.startswith(f"| {RECORD} | 9.3 (4.0) | ") and row.rstrip().endswith(f"| {ISSUES[RECORD]} |")
    assert "**Out of scope**, non-pinnable" in row
    assert f"npm's `{NPM_TWIN}` is another maintainer's project and is not pinned" in row
    assert "Upgrade to 1.1.0 or later" in row


def test_the_heading() -> None:
    headings = [line for line in _ledger_section().splitlines() if line.startswith("### ")]
    assert headings == [f"### {RECORD} (not filed): out of scope"]


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    """Any id the ledger names is never filed, so a sibling mentioned here would lose its issue.
    The same owner's bigcommerce-api-mcp is named by its package alone."""
    assert set(_IDS.findall(_ledger_section())) == {RECORD, GHSA}


def test_the_section_states_what_was_read() -> None:
    section = " ".join(_ledger_section().split())
    for text in ("CVSS 4.0 9.3, CWE-89; before 1.1.0", "v1.0.0 (7 Mar) has the bare prefix check",
                 "5e5d8d77", "v1.1.0, tagged the same day", "v1.1.1 (6 Dec)", "has no `bin`",
                 "1.0.3, all published on 26 May 2025", "No vendor statement names it, so it is not pinned",
                 "`node /path/to/sqlite-mcp-server/build/index.js`", "`docker build -t sqlite-mcp-server .`",
                 "404, Package not found", "AAK reads neither", "with no packageURL or collectionURL",
                 "`aak update` adds nothing for it, measured", "a git range alone"):
        assert text in section, text


def test_the_title_counts_the_outcomes() -> None:
    assert _LABEL.sub("(LABEL)", _ledger_section().splitlines()[1]) == (
        "## 2026-12-09 (LABEL): 1 record the watcher has not filed, isaacgounton's sqlite-mcp-server "
        "out of scope, no new rule")
    assert not {rule_id for line in _ledger_section_rows() for rule_id in RULES if f"`{rule_id}`" in line}


# The 2026-12-09 group b section, six flyto-core records and four re-judged, and the group a
# section, NocoDB's two MCP records and a fast-mcp-telegram advisory, came later and sit above
# this one (tests/test_cve_batch_2026_12_09_b.py, tests/test_cve_batch_2026_12_09_a.py).
_LATER_1209_B = re.compile(r"\n## 2026-12-09 \((?:unreleased|v\d+\.\d+\.\d+)\): 6 records the watcher has not "
                           r"filed and 4 re-judged, flyto-core's joined to its two rules")
_LATER_1209_A = re.compile(r"\n## 2026-12-09 \((?:unreleased|v\d+\.\d+\.\d+)\): 3 records the watcher has not filed "
                            r"and one it filed as #358, NocoDB's two MCP records")
# And the 2026-12-10 section (tests/test_cve_batch_2026_12_10.py).
_LATER_1210 = re.compile(r"\n## 2026-12-10 \((?:unreleased|v\d+\.\d+\.\d+)\): 5 records filed as #1389 "
                         r"to #1393 and 17 the watcher has not filed")
# And the 2026-12-10 (b) section (tests/test_cve_batch_2026_12_10_b.py).
_LATER_1210_B = re.compile(r"\n## 2026-12-10 \(b, (?:unreleased|v\d+\.\d+\.\d+)\): 19 records the watcher has "
                           r"not filed")
# And the 2026-12-11 LM Studio section (tests/test_host_versions.py).
_LATER_1211 = re.compile(r"\n## 2026-12-11 \((?:unreleased|v\d+\.\d+\.\d+)\): LM Studio's two records")
# And the 2026-12-11 CVE batch section (tests/test_cve_batch_2026_12_11.py).
_LATER_1211_B = re.compile(r"\n## 2026-12-11 \((?:unreleased|v\d+\.\d+\.\d+)\): 3 records filed as #1404 "
                           r"to #1406")
# And the 2026-12-12 section, five issues filed after the 2026-12-11 rulings (tests/test_cve_batch_2026_12_12.py).
_LATER_1212 = re.compile(r"\n## 2026-12-12 \((?:unreleased|v\d+\.\d+\.\d+)\): 9 records")
# Every later 2026-12-12 section, whatever it holds (the KEV one, tests/test_known_vulns_kev.py).
_LATER_1212_ANY = re.compile(r"\n## 2026-12-12 \((?:unreleased|v\d+\.\d+\.\d+)\): ")
_LATER_1213 = re.compile(r"\n## 2026-12-13 \((?:unreleased|v\d+\.\d+\.\d+)\): ")
_LATER_1214 = re.compile(r"\n## 2026-12-14 \((?:unreleased|v\d+\.\d+\.\d+)\): ")
# Every section dated 2026-12-15 or later, so a later day's batch needs no new pattern here.
_LATER_1215 = re.compile(r"\n## (?:2026-12-(?:1[5-9]|2\d|3[01])|20(?:2[7-9]|[3-9]\d)-\d{2}-\d{2}) \(")


def test_the_section_sits_at_the_top_of_the_ledger() -> None:
    """At the top but for the later group a and b sections, which sit directly above it."""
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    starts = [m.start() for m in re.finditer(r"\n## \d{4}-\d{2}-\d{2} ", text)
              if not any(later.match(text, m.start())
                         for later in (_LATER_1209_B, _LATER_1209_A, _LATER_1210, _LATER_1210_B, _LATER_1211, _LATER_1211_B,
                                       _LATER_1212, _LATER_1212_ANY, _LATER_1213,
                                       _LATER_1214, _LATER_1215))]
    assert match and starts and match.start() == starts[0]


def test_the_latency_page_reads_the_record_out_of_scope() -> None:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1209", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    shipped, out_of_scope = module.parse_ledger(LEDGER.read_text(encoding="utf-8"))
    assert RECORD in out_of_scope and RECORD not in shipped


def test_the_published_date_comes_from_the_saved_record() -> None:
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    assert published[RECORD] == _nvd()["cve"]["published"]


def test_the_changelog_line_sits_under_unreleased() -> None:
    text = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    unreleased, released = text.index("## [Unreleased]"), text.index("## [0.7.1]")
    assert unreleased < text.index(RECORD) < released
