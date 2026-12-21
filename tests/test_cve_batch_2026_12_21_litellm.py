"""2026-12-21: LiteLLM's Gemini managed agents routes (CVE-2026-156181, #1561), which the watcher
filed as a stale floor against AAK-MCP-LITELLM-CVE-2026-136535-001.

The flaw is in the proxy's checks on caller-supplied request fields, with no MCP path, so no pin
names it and the stdio rule keeps its 1.104.0 floor, as for LiteLLM's Entra ID record on
2026-12-07. AAK-KNOWN-VULN-001 reports it after `aak update`, from NVD's entry, measured here.

NVD's API record is saved unedited under tests/fixtures/nvd_cna, as the API returned it on
2026-12-21. `CHANGELOG.cves.md` holds the reasoning. Nothing here touches the network.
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
from agent_audit_kit.models import Finding, Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import mcp_cve_pins_2026_07
from agent_audit_kit.scanners.known_vulns import evidence_cves

HERE = Path(__file__).parent
REPO = HERE.parent
NVD_CNA = HERE / "fixtures" / "nvd_cna"
LEDGER = REPO / "CHANGELOG.cves.md"
KNOWN = "AAK-KNOWN-VULN-001"
AGENTS = "CVE-2026-156181"
ADVISORY = "GHSA-mr5r-2ffj-28wp"
STDIO_PIN = "AAK-MCP-LITELLM-CVE-2026-136535-001"
NOW = datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)


def _nvd() -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{AGENTS}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln["cve"]


def _text() -> str:
    (text,) = [d["value"] for d in _nvd()["descriptions"] if d["lang"] == "en"]
    return " ".join(text.split())


def _entries() -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def _update() -> None:
    """The feed `aak update` writes (HOME is per test) after reading NVD's record."""
    collector = advisory_feed.Collector()
    collector.add_nvd(_entries(), None)
    collector.write(now=NOW)


def _feed(findings: list[Finding]) -> dict[str, Severity]:
    return {cve: f.severity for f in findings if f.rule_id == KNOWN for cve in evidence_cves(f.evidence)}


def _write(root: Path, name: str, text: str) -> Path:
    (root / name).write_text(text, encoding="utf-8")
    return root


# ---- the saved record -----------------------------------------------------------------------


def test_the_record_is_vulncheck_s_and_published_on_20_december() -> None:
    record = _nvd()
    assert record["id"] == AGENTS and record["published"][:10] == "2026-12-20"
    assert record["sourceIdentifier"] == "disclosure@vulncheck.com"
    assert [w["description"][0]["value"] for w in record["weaknesses"]] == ["CWE-918"]
    assert any(ADVISORY in r["url"] for r in record["references"])


def test_what_the_record_says() -> None:
    for words in ("BerriAI LiteLLM 1.87.0 before 1.108.25, 1.109.0 before 1.112.2, and 1.113.0.dev1 before "
                  "1.113.0rc2", "Gemini managed agents /v1beta/agents routes",
                  "caller-supplied request fields such as the provider endpoint"):
        assert words in _text(), words


def test_the_score_is_the_primary_cvss_3_1() -> None:
    (metric,) = _nvd()["metrics"]["cvssMetricV31"]
    assert metric["type"] == "Primary" and metric["cvssData"]["baseScore"] == 8.8


def test_what_nvd_names() -> None:
    assert nvd_feed.record_packages(_nvd(), nvd_feed.load_package_map()) == [("PyPI", "litellm", "packageURL")]


def test_the_feed_entry_keeps_the_record_s_three_lines() -> None:
    (entry,) = _entries()
    assert (entry["ecosystem"], entry["name"], entry["severity"], entry["score"]) == ("PyPI", "litellm", "HIGH", 8.8)
    assert entry["ranges"] == [{"introduced": "1.87.0", "fixed": "1.108.25"},
                               {"introduced": "1.109.0", "fixed": "1.112.2"},
                               {"introduced": "1.113.0.dev1", "fixed": "1.113.0rc2"}]


# ---- no pin, and the floor stays --------------------------------------------------------------


def test_no_rule_names_it() -> None:
    assert [rule_id for rule_id, rule in RULES.items() if AGENTS in rule.cve_references] == []


def test_the_stdio_floor_the_watcher_called_stale_stays() -> None:
    rows = {p.rule_id: (p.floor, p.introduced) for p in mcp_cve_pins_2026_07._PINS}
    assert rows[STDIO_PIN] == ((1, 104, 0), (1, 74, 3))


def test_the_bundled_feed_does_not_hold_it() -> None:
    text = advisory_feed.BUNDLED_FEED.read_text(encoding="utf-8")
    assert AGENTS not in text and ADVISORY not in text


# ---- the feed after `aak update` ------------------------------------------------------------


_EDGES: list[tuple[str, bool]] = [
    ("1.86.7", False), ("1.87.0rc1", False), ("1.87.0", True), ("1.103.9", True), ("1.104.0", True),
    ("1.108.24", True), ("1.108.25", False), ("1.108.26", False), ("1.109.0", True), ("1.112.1", True),
    ("1.112.2", False), ("1.113.0rc1", True), ("1.113.0rc2", False), ("1.113.0", False), ("1.114.2", False),
]


@pytest.mark.parametrize(("version", "reported"), _EDGES)
def test_the_record_after_aak_update(tmp_path: Path, version: str, reported: bool) -> None:
    """HIGH inside the record's three lines and nowhere else. No LiteLLM pin stands it down: the
    pins' evidence names other records, so the full scan and the feed alone agree."""
    _update()
    root = _write(tmp_path, "requirements.txt", f"litellm=={version}\n")
    full = {cve: level for cve, level in _feed(run_scan(root).findings).items() if cve == AGENTS}
    alone = {cve: level for cve, level in _feed(run_scan(root, rules=[KNOWN]).findings).items() if cve == AGENTS}
    assert full == alone == ({AGENTS: Severity.HIGH} if reported else {})


def test_below_1_104_0_the_stdio_pin_reports_beside_it(tmp_path: Path) -> None:
    _update()
    findings = run_scan(_write(tmp_path, "requirements.txt", "litellm==1.103.9\n")).findings
    assert STDIO_PIN in {f.rule_id for f in findings} and _feed(findings).get(AGENTS) == Severity.HIGH


def test_without_aak_update_nothing_names_it(tmp_path: Path) -> None:
    findings = run_scan(_write(tmp_path, "requirements.txt", "litellm==1.108.24\n")).findings
    assert AGENTS not in _feed(findings)


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1221_litellm", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # measures the dedup, not the cap
    return module


def _dry_run(w: Any, ledger: Path, state: Path) -> list[dict[str, Any]]:
    records = [{"cve": _nvd()}]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: records,
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": records}]),
    )
    return list(found)


_HEADING = re.compile(r"\n## 2026-12-21 \((?:unreleased|v\d+\.\d+\.\d+)\): 1 record, filed as #1561")
_LABEL = re.compile(r"\((?:unreleased|v\d+\.\d+\.\d+)\)")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")
_DATED = re.compile(r"\n## (\d{4}-\d{2}-\d{2}) ")


def _bounds(text: str) -> tuple[int, int]:
    match = _HEADING.search(text)
    assert match
    return match.start(), text.index("\n## ", match.start() + 1)


def _section() -> str:
    text = LEDGER.read_text(encoding="utf-8")
    start, end = _bounds(text)
    return text[start:end]


def test_the_watcher_files_none(tmp_path: Path) -> None:
    w = _watcher()
    w.CHANGELOG_PATH = LEDGER
    assert AGENTS in w._already_tracked()
    assert _dry_run(w, LEDGER, tmp_path / "state.json") == []


def test_without_this_section_the_watcher_files_it(tmp_path: Path) -> None:
    """Filed as a stale floor against the stdio pin on 2026-12-20. The LiteLLM pin of
    2026-12-21 (tests/test_cve_batch_2026_12_21.py) reports every release the record names,
    so it would now be filed under the plain title."""
    text = LEDGER.read_text(encoding="utf-8")
    start, end = _bounds(text)
    (tmp_path / "ledger.md").write_text(text[:start] + text[end:], encoding="utf-8")
    (entry,) = _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json")
    assert entry["id"] == AGENTS and "title" not in entry


# ---- the ledger -----------------------------------------------------------------------------


def _row() -> str:
    (row,) = [line for line in _section().splitlines() if line.startswith("| CVE-")]
    return row


def test_the_row() -> None:
    row = _row()
    assert row.startswith(f"| {AGENTS} | 8.8 | `litellm` (PyPI) | **Advisory feed**: ")
    assert row.rstrip().endswith("| #1561 |")
    assert "out of scope" not in row
    for words in (KNOWN, "at HIGH", "No pin", "1.104.0"):
        assert words in row, words


def test_the_headings_and_title() -> None:
    headings = [line for line in _section().splitlines() if line.startswith("### ")]
    assert headings == [f"### {AGENTS} (#1561, filed as a stale floor): left to the advisory feed, no floor moves"]
    assert _LABEL.sub("(LABEL)", _section().splitlines()[1], count=1) == (
        "## 2026-12-21 (LABEL): 1 record, filed as #1561, 1 left to the advisory feed")


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    """The stdio rule's id carries its own, already disposed, record."""
    assert set(_IDS.findall(_section())) == {AGENTS, ADVISORY, "CVE-2026-136535"}


def test_the_section_states_what_was_read() -> None:
    section = " ".join(_section().split())
    for words in ("`litellm/proxy/google_endpoints/agents_endpoints.py` first ships at v1.87.0-dev.1",
                  "at v1.108.25, v1.112.2, v1.113.0-rc.2 and v1.113.0",
                  "not at v1.87.0, v1.108.24, v1.109.0, v1.112.1 or v1.113.0-rc.1",
                  "BerriAI's advisory gives the same three ranges and fixes",
                  "with no MCP path",
                  "OSV holds the CVE with git ranges alone",
                  "The bundled feed does not hold it",
                  "with this section it files none"):
        assert words in section, words


def test_the_section_sits_at_the_top_of_the_ledger() -> None:
    text = LEDGER.read_text(encoding="utf-8")
    start, _end = _bounds(text)
    assert all(m.group(1) >= "2026-12-21" for m in _DATED.finditer(text) if m.start() < start)


def _latency() -> Any:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1221_litellm", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_latency_page_reads_it_as_covered() -> None:
    shipped, out_of_scope = _latency().parse_ledger(LEDGER.read_text(encoding="utf-8"))
    assert AGENTS in shipped and AGENTS not in out_of_scope
    assert shipped[AGENTS][0].isoformat() == "2026-12-21"


def test_the_published_date_comes_from_the_saved_record() -> None:
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    assert published[AGENTS] == _nvd()["published"]


def test_the_changelog_line_sits_under_unreleased() -> None:
    text = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    unreleased, released = text.index("## [Unreleased]"), text.index("## [0.7.13]")
    assert unreleased < text.index(AGENTS) < released
