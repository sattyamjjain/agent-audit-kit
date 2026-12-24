"""2026-12-21: IBM ContextForge's A2A agent routes (CVE-2026-156321, #1569), which the watcher
filed as a stale floor against the LLM Chat rule, and Logfire's `instrument_mcp()` (CVE-2026-156489)
and logging handler (CVE-2026-156488), which it had not filed. It filed CVE-2026-156489 as #1573
before this section reached `main`.

ContextForge's A2A agent update, state and delete routes ignored an API token's team scope. The
LLM Chat rule's 1.1.2 floor stays, since the flaw is a different one with a later fix, and
AAK-MCP-CONTEXTFORGE-CVE-2026-156321-001 reports the package and the image from 0.8.0, where the
token middleware first holds a token to its team, below 1.1.3. Logfire put the name of a tool the
MCP server supplies into a span's message template; AAK-MCP-LOGFIRE-CVE-2026-156489-001 reports
`logfire` from 3.12.0 below 6.0.1, CRITICAL as the record scores it. The logging handler's flaw has
no MCP path and is left to the advisory feed.

NVD's API records are saved unedited under tests/fixtures/nvd_cna, as the API returned them on
2026-12-21. `CHANGELOG.cves.md` holds the reasoning and what was read in the wheels. Nothing here
touches the network.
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
from agent_audit_kit.rules.fixable import PIN_TABLE_FIXABLE
from agent_audit_kit.scanners import container_image_pins, mcp_cve_pins_2026_07
from agent_audit_kit.scanners.known_vulns import evidence_cves

HERE = Path(__file__).parent
REPO = HERE.parent
NVD_CNA = HERE / "fixtures" / "nvd_cna"
CVES = HERE / "fixtures" / "cves"
LEDGER = REPO / "CHANGELOG.cves.md"
NOW = datetime(2026, 12, 21, 21, 0, tzinfo=timezone.utc)
KNOWN = "AAK-KNOWN-VULN-001"

A2A = "CVE-2026-156321"
LOGFIRE = "CVE-2026-156489"
ADVISORY = "GHSA-rgqf-mf77-7rcf"
HANDLER = "CVE-2026-156488"
HANDLER_ADVISORY = "GHSA-jr2p-9px8-3rhq"
A2A_PIN = "AAK-MCP-CONTEXTFORGE-CVE-2026-156321-001"
LOGFIRE_PIN = "AAK-MCP-LOGFIRE-CVE-2026-156489-001"
IMAGE = "ghcr.io/ibm/mcp-context-forge"
# The rule whose floor the watcher called stale, by its id only here, in code.
LLMCHAT_PIN = "AAK-MCP-CONTEXTFORGE-CVE-2026-136657-001"
CONTEXTFORGE = "mcp-contextforge-gateway"


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln["cve"]


def _text(cve: str) -> str:
    (text,) = [d["value"] for d in _nvd(cve)["descriptions"] if d["lang"] == "en"]
    return " ".join(text.split())


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def _update() -> None:
    """The feed `aak update` writes (HOME is per test) after reading both NVD records."""
    collector = advisory_feed.Collector()
    collector.add_nvd(_entries(A2A) + _entries(LOGFIRE) + _entries(HANDLER), None)
    collector.write(now=NOW)


def _write(root: Path, name: str, text: str) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return root


def _requirements(root: Path, line: str) -> Path:
    return _write(root, "requirements.txt", line + "\n")


def _pin_ids(root: Path) -> list[str]:
    return [f.rule_id for f in mcp_cve_pins_2026_07.scan(root)[0]]


def _image_ids(root: Path) -> list[str]:
    return [f.rule_id for f in container_image_pins.scan(root)[0]]


def _feed(findings: list[Finding]) -> dict[str, Severity]:
    return {cve: f.severity for f in findings if f.rule_id == KNOWN for cve in evidence_cves(f.evidence)}


# ---- the saved records ----------------------------------------------------------------------


def test_contextforge_s_record_is_vulncheck_s() -> None:
    record = _nvd(A2A)
    assert record["published"][:10] == "2026-12-21" and record["sourceIdentifier"] == "disclosure@vulncheck.com"
    assert [w["description"][0]["value"] for w in record["weaknesses"]] == ["CWE-863"]
    (metric,) = record["metrics"]["cvssMetricV31"]
    assert metric["cvssData"]["baseScore"] == 5.4
    for words in ("IBM mcp-context-forge before 1.1.3", "A2A agent update, state and delete routes",
                  "ignores API token team scope", "when the token belongs to a platform administrator"):
        assert words in _text(A2A), words


def test_logfire_s_record_is_the_logfire_advisory() -> None:
    record = _nvd(LOGFIRE)
    assert record["published"] == "2026-12-21T19:18:58.950"
    assert [w["description"][0]["value"] for w in record["weaknesses"]] == ["CWE-134"]
    assert list(record["metrics"]) == ["cvssMetricV40", "ssvcV203"]
    assert record["metrics"]["cvssMetricV40"][0]["cvssData"]["baseScore"] == 9.2
    assert any(ADVISORY in r["url"] and "pydantic/logfire" in r["url"] for r in record["references"])
    for words in ("logfire.instrument_mcp()", "the name of the tool is used as part of the message template",
                  "Version 2 of the mcp package isn't affected",
                  "The Claude Agent SDK integration built the message template of tool spans in a similar way",
                  "The issue was fixed in commit 473677179b1e47308fcd87210ef2177e1caa8ac5"):
        assert words in _text(LOGFIRE), words


def test_logfire_s_handler_record() -> None:
    record = _nvd(HANDLER)
    assert record["published"] == "2026-12-21T19:18:58.757"
    assert [w["description"][0]["value"] for w in record["weaknesses"]] == ["CWE-134"]
    assert record["metrics"]["cvssMetricV40"][0]["cvssData"]["baseScore"] == 9.2
    assert any(HANDLER_ADVISORY in r["url"] and "pydantic/logfire" in r["url"] for r in record["references"])
    for words in ("logs a user-controlled mapping through the LogfireLoggingHandler",
                  "the keys of the mapping can overwrite the attributes the handler uses internally",
                  "The Loguru handler (only with enqueue=True) and the structlog processor are affected"):
        assert words in _text(HANDLER), words


def test_what_nvd_names() -> None:
    package_map = nvd_feed.load_package_map()
    assert nvd_feed.record_packages(_nvd(A2A), package_map) == [("PyPI", CONTEXTFORGE, "packageURL")]
    assert nvd_feed.record_packages(_nvd(LOGFIRE), package_map) == [("PyPI", "logfire", "collectionURL")]
    assert nvd_feed.record_packages(_nvd(HANDLER), package_map) == [("PyPI", "logfire", "collectionURL")]


def test_the_feed_entries() -> None:
    (a2a,) = _entries(A2A)
    assert (a2a["name"], a2a["severity"], a2a["ranges"]) == (CONTEXTFORGE, "MEDIUM", [{"introduced": "0", "fixed": "1.1.3"}])
    (logfire,) = _entries(LOGFIRE)
    assert (logfire["name"], logfire["severity"], logfire["ranges"]) == (
        "logfire", "CRITICAL", [{"introduced": "3.12.0", "fixed": "6.0.1"}])
    (handler,) = _entries(HANDLER)
    assert (handler["name"], handler["severity"], handler["ranges"]) == (
        "logfire", "CRITICAL", [{"introduced": "0.27.0", "fixed": "6.0.1"}])


# ---- the rules ------------------------------------------------------------------------------


def test_the_two_rules() -> None:
    a2a, logfire = RULES[A2A_PIN], RULES[LOGFIRE_PIN]
    # HIGH, and citing IBM's record of the same flaw, from the 24 Dec batch on.
    assert (a2a.severity, a2a.cve_references) == (Severity.HIGH, [A2A, "CVE-2026-128880"])
    assert (logfire.severity, logfire.cve_references) == (Severity.CRITICAL, [LOGFIRE])
    assert {A2A_PIN, LOGFIRE_PIN} <= PIN_TABLE_FIXABLE
    assert [rule_id for rule_id, rule in RULES.items() if A2A in rule.cve_references] == [A2A_PIN]
    assert [rule_id for rule_id, rule in RULES.items() if LOGFIRE in rule.cve_references] == [LOGFIRE_PIN]
    assert [rule_id for rule_id, rule in RULES.items() if HANDLER in rule.cve_references] == []


def test_the_pin_rows() -> None:
    rows = {p.rule_id: (p.names, p.floor, p.introduced, p.also, p.requires_version, p.ecosystem)
            for p in mcp_cve_pins_2026_07._PINS}
    assert rows[A2A_PIN] == ((CONTEXTFORGE,), (1, 1, 3), (0, 8, 0), (), True, "py")
    assert rows[LOGFIRE_PIN] == (("logfire",), (6, 0, 1), (3, 12, 0), (), True, "py")


def test_the_llmchat_floor_the_watcher_called_stale_stays() -> None:
    rows = {p.rule_id: (p.floor, p.introduced) for p in mcp_cve_pins_2026_07._PINS}
    assert rows[LLMCHAT_PIN] == ((1, 1, 2), (1, 0, 0))


def test_the_image_row() -> None:
    (row,) = [p for p in container_image_pins._PINS if p.rule_id == A2A_PIN]
    assert (row.image, row.floor, row.introduced, row.cves, row.floating_affected) == (
        IMAGE, (1, 1, 3), (0, 8, 0), (A2A, "CVE-2026-128880"), False)
    assert not [p for p in container_image_pins._PINS if p.rule_id == LOGFIRE_PIN]


@pytest.mark.parametrize(("fixture", "rule_id", "severity"), [
    ("cve-2026-156321-contextforge", A2A_PIN, Severity.HIGH),
    ("cve-2026-156489-logfire", LOGFIRE_PIN, Severity.CRITICAL),
])
def test_fixtures_positive_and_negative(fixture: str, rule_id: str, severity: Severity) -> None:
    """The vulnerable fixture states the last affected release and is reported by the new rule
    alone; the negative one states the fix and is reported by nothing."""
    found = run_scan(CVES / fixture / "vulnerable").findings
    assert [(f.rule_id, f.severity, f.line_number) for f in found] == [(rule_id, severity, 1)]
    assert run_scan(CVES / fixture / "negative").findings == []


# ---- ContextForge ---------------------------------------------------------------------------


@pytest.mark.parametrize(("line", "fires"), [
    (f"{CONTEXTFORGE}==0.7.0", False),           # tokens carry a team that no route reads
    (f"{CONTEXTFORGE}==0.8.0", True),            # the middleware holds a token to its team, not for A2A
    (f"{CONTEXTFORGE}==0.9.0", True),
    (f"{CONTEXTFORGE}==1.0.0rc1", True),         # a pre-release reads as 1.0.0
    (f"{CONTEXTFORGE}==1.0.7.post20260921", True),
    (f"{CONTEXTFORGE}==1.1.2", True),            # the last affected release
    (f"{CONTEXTFORGE}==1.1.3", False),           # PR 7690: A2A agents in the middleware
    (CONTEXTFORGE, False),                       # `latest` (1.1.3) is fixed
    (f"{CONTEXTFORGE}>=1.1", True),
    (f"{CONTEXTFORGE}>=1.1.3", False),
    ("mcp_contextforge_gateway==1.1.2", True),   # PEP 503 spelling
])
def test_contextforge_requirements(tmp_path: Path, line: str, fires: bool) -> None:
    assert (A2A_PIN in _pin_ids(_requirements(tmp_path, line))) is fires


def test_contextforge_1_1_2_fires_this_rule_alone(tmp_path: Path) -> None:
    ids = _pin_ids(_requirements(tmp_path, f"{CONTEXTFORGE}==1.1.2"))
    assert [i for i in ids if "CONTEXTFORGE" in i] == [A2A_PIN]


def test_contextforge_releases_below_0_8_0_stay_with_the_critical_row(tmp_path: Path) -> None:
    ids = _pin_ids(_requirements(tmp_path, f"{CONTEXTFORGE}==0.7.0"))
    assert "AAK-MCP-CONTEXTFORGE-CVE-2026-77822-001" in ids and A2A_PIN not in ids


@pytest.mark.parametrize(("image", "fires"), [
    (f"{IMAGE}:0.7.0", False),
    (f"{IMAGE}:0.8.0", True),             # the 0.x tags without the `v` too
    (f"{IMAGE}:v0.8.0", True),
    (f"{IMAGE}:v1.0.0-RC2", True),        # reads as 1.0.0
    (f"{IMAGE}:v1.1.2", True),
    (f"{IMAGE}:v1.1.3", False),
    (f"{IMAGE}:latest", False),           # the v1.1.3 digest on 2026-12-21
    (IMAGE, False),
    (f"{IMAGE}-ui:v1.1.2", False),        # another image
])
def test_contextforge_image_tags(tmp_path: Path, image: str, fires: bool) -> None:
    root = _write(tmp_path, "compose.yaml", f"services:\n  s:\n    image: {image}\n")
    assert (A2A_PIN in _image_ids(root)) is fires


def test_contextforge_lockfile_and_uvx_launch_are_judged(tmp_path: Path) -> None:
    lock = (f'version = 1\n\n[[package]]\nname = "{CONTEXTFORGE}"\nversion = "1.1.2"\n'
            'source = { registry = "https://pypi.org/simple" }\n')
    assert A2A_PIN in _pin_ids(_write(tmp_path / "a", "uv.lock", lock))
    launch = json.dumps({"mcpServers": {"s": {"command": "uvx", "args": [f"{CONTEXTFORGE}==1.1.0"]}}})
    assert A2A_PIN in _pin_ids(_write(tmp_path / "b", ".mcp.json", launch))
    npm = json.dumps({"dependencies": {CONTEXTFORGE: "1.1.2"}})
    assert A2A_PIN not in _pin_ids(_write(tmp_path / "c", "package.json", npm))


@pytest.mark.parametrize(("version", "feed_left"), [
    ("0.7.0", True),    # below the pin's range: the record's own range is left to the feed
    ("0.8.0", False),
    ("1.1.2", False),
    ("1.1.3", False),
])
def test_contextforge_feed_finding_stands_down_for_the_pin(tmp_path: Path, version: str, feed_left: bool) -> None:
    """NVD's entry gives every release below 1.1.3 at MEDIUM. On a line the pin reports,
    the feed's finding stands down; below 0.8.0 it stays, beside the CRITICAL row's."""
    _update()
    findings = run_scan(_requirements(tmp_path, f"{CONTEXTFORGE}=={version}")).findings
    assert (_feed(findings).get(A2A) == Severity.MEDIUM) is feed_left


# ---- Logfire --------------------------------------------------------------------------------


@pytest.mark.parametrize(("line", "fires"), [
    ("logfire==3.11.0", False),          # no instrument_mcp
    ("logfire==3.12.0", True),           # instrument_mcp arrives, the name in the template
    ("logfire==4.0.0", True),
    ("logfire==5.2.0", True),            # the last wheel with the code in it
    ("logfire==5.3.0", True),            # a meta-package over logfire-sdk 5.3.0
    ("logfire==6.0.0b2", True),          # a pre-release reads as 6.0.0
    ("logfire==6.0.0", True),            # the last affected release
    ("logfire==6.0.1", False),           # the template names the attribute instead
    ("logfire==6.3.0", False),
    ("logfire", False),                  # `latest` (6.3.0) is fixed
    ("logfire[fastapi]==5.6.0", True),   # extras
    ("logfire>=6", True),                # admits 6.0.0
    ("logfire>=6.0.1", False),
    ("logfire-sdk==6.0.0", False),       # the record names `logfire` alone
])
def test_logfire_requirements(tmp_path: Path, line: str, fires: bool) -> None:
    assert (LOGFIRE_PIN in _pin_ids(_requirements(tmp_path, line))) is fires


def test_logfire_pyproject_and_lockfile_are_judged(tmp_path: Path) -> None:
    pyproject = '[project]\nname = "app"\nversion = "0.1.0"\ndependencies = ["logfire==5.0.0"]\n'
    assert LOGFIRE_PIN in _pin_ids(_write(tmp_path / "a", "pyproject.toml", pyproject))
    lock = ('version = 1\n\n[[package]]\nname = "logfire"\nversion = "6.0.0"\n'
            'source = { registry = "https://pypi.org/simple" }\n')
    assert LOGFIRE_PIN in _pin_ids(_write(tmp_path / "b", "uv.lock", lock))
    npm = json.dumps({"dependencies": {"logfire": "6.0.0"}})
    assert LOGFIRE_PIN not in _pin_ids(_write(tmp_path / "c", "package.json", npm))


@pytest.mark.parametrize(("version", "pinned"), [("3.11.0", False), ("3.12.0", True), ("6.0.0", True), ("6.0.1", False)])
def test_logfire_after_aak_update_is_reported_once(tmp_path: Path, version: str, pinned: bool) -> None:
    """NVD's entry is CRITICAL from 3.12.0 below 6.0.1, the pin's range: on a line the pin
    reports, the feed's finding stands down, and elsewhere neither reports it."""
    _update()
    findings = run_scan(_requirements(tmp_path, f"logfire=={version}")).findings
    assert (LOGFIRE_PIN in {f.rule_id for f in findings}) is pinned
    assert LOGFIRE not in _feed(findings)


@pytest.mark.parametrize(("version", "reported"), [
    ("0.26.0", False), ("0.27.0", True), ("3.11.0", True), ("3.12.0", True), ("6.0.0", True),
    ("6.0.0b2", True), ("6.0.1", False), ("6.3.0", False),
])
def test_the_handler_record_after_aak_update(tmp_path: Path, version: str, reported: bool) -> None:
    """CRITICAL inside the record's range. No rule names it, so the pin's line keeps a feed
    finding, which names this record alone."""
    _update()
    findings = run_scan(_requirements(tmp_path, f"logfire=={version}")).findings
    feed = [f for f in findings if f.rule_id == KNOWN]
    if reported:
        assert [(f.severity, sorted(evidence_cves(f.evidence))) for f in feed] == [(Severity.CRITICAL, [HANDLER])]
    else:
        assert feed == []


def test_without_aak_update_nothing_names_the_handler_record(tmp_path: Path) -> None:
    findings = run_scan(_requirements(tmp_path, "logfire==3.11.0")).findings
    assert HANDLER not in _feed(findings) and findings == []


def test_logfire_without_aak_update_the_pin_reports_it(tmp_path: Path) -> None:
    findings = run_scan(_requirements(tmp_path, "logfire==6.0.0")).findings
    assert [f.rule_id for f in findings] == [LOGFIRE_PIN]


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1221_cf_lf", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # measures the dedup, not the cap
    return module


def _dry_run(w: Any, ledger: Path, state: Path) -> list[dict[str, Any]]:
    records = [{"cve": _nvd(A2A)}, {"cve": _nvd(LOGFIRE)}, {"cve": _nvd(HANDLER)}]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: records,
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": records}]),
    )
    return list(found)


_HEADING = re.compile(r"\n## 2026-12-21 \((?:unreleased|v\d+\.\d+\.\d+)\): 3 records, 2 filed as #1569 and #1573")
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
    assert {A2A, LOGFIRE, HANDLER} <= w._already_tracked()
    assert _dry_run(w, LEDGER, tmp_path / "state.json") == []


def test_without_this_section_the_watcher_files_all_three(tmp_path: Path) -> None:
    """#1569 was filed as a stale floor against the LLM Chat rule. The new rule reports every
    release up to the record's fix, so it would now be filed under the plain title, as would
    the two Logfire records."""
    text = LEDGER.read_text(encoding="utf-8")
    start, end = _bounds(text)
    (tmp_path / "ledger.md").write_text(text[:start] + text[end:], encoding="utf-8")
    found = _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json")
    assert sorted(entry["id"] for entry in found) == [A2A, HANDLER, LOGFIRE]
    assert all("title" not in entry for entry in found)


# ---- the ledger -----------------------------------------------------------------------------


def _rows() -> dict[str, str]:
    rows = [line for line in _section().splitlines() if line.startswith("| CVE-")]
    return {row.split(" | ")[0][2:]: row for row in rows}


def test_the_rows() -> None:
    rows = _rows()
    assert sorted(rows) == [A2A, HANDLER, LOGFIRE]
    assert rows[HANDLER].startswith(f"| {HANDLER} | 9.2 (4.0) | `logfire` (PyPI) | **Advisory feed**: ")
    assert rows[HANDLER].rstrip().endswith("| not filed |")
    assert rows[A2A].startswith(f"| {A2A} | 5.4 | `{CONTEXTFORGE}` (PyPI), `{IMAGE}` (image) | **New pin** `{A2A_PIN}` (MEDIUM): ")
    assert rows[A2A].rstrip().endswith("| #1569 |")
    assert rows[LOGFIRE].startswith(f"| {LOGFIRE} | 9.2 (4.0) | `logfire` (PyPI) | **New pin** `{LOGFIRE_PIN}` (CRITICAL): ")
    assert rows[LOGFIRE].rstrip().endswith("| #1573 |")
    for row in rows.values():
        assert "out of scope" not in row


def test_the_headings() -> None:
    headings = [line for line in _section().splitlines() if line.startswith("### ")]
    assert headings == [f"### {A2A} (#1569, filed as a stale floor): pinned by a new rule",
                        f"### {HANDLER} (not filed): left to the advisory feed",
                        f"### {LOGFIRE} (#1573): pinned by a new rule"]
    assert _LABEL.sub("(LABEL)", _section().splitlines()[1], count=1) == (
        "## 2026-12-21 (LABEL): 3 records, 2 filed as #1569 and #1573, 2 pinned by new rules, "
        "1 left to the advisory feed, 2 new rules")


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    """Older ContextForge rules are named in words: their ids embed their own records."""
    assert set(_IDS.findall(_section())) == {A2A, LOGFIRE, ADVISORY, HANDLER, HANDLER_ADVISORY}


def test_the_section_states_what_was_read() -> None:
    section = " ".join(_section().split())
    for words in ("0.7.0's API tokens carry a team in the token catalog, and no route reads it",
                  "(`_check_resource_team_ownership`)",
                  "1.1.2's `delete_agent` checks only that the user owns the agent",
                  "IBM/mcp-context-forge PR 7690 (a784f4ea), released in 1.1.3 on 2026-12-09",
                  "`latest` was the v1.1.3 digest on 2026-12-21",
                  "3.11.0 has no `instrument_mcp`; 3.12.0, 4.0.0 and 5.2.0 build the span name",
                  "From 5.3.0 `logfire` is a meta-package",
                  "`logfire-sdk` 5.3.0, 5.6.0, 6.0.0b8 and 6.0.0 carry the same line",
                  "under the own-MCP-code test",
                  "OSV holds the CVE with git ranges alone",
                  "filed CVE-2026-156489 and no other record",
                  "it filed CVE-2026-156488 alone",
                  "`logfire-sdk` 6.0.1 sets the template from `record.msg` after merging the mapping",
                  "0.26.0's handler merges the mapping the same way",
                  "with no MCP path",
                  "with this section it files none",
                  "The watcher filed CVE-2026-156489 as #1573 at 00:36 UTC on 2026-12-22"):
        assert words in section, words


def test_the_section_sits_at_the_top_of_the_ledger() -> None:
    text = LEDGER.read_text(encoding="utf-8")
    start, _end = _bounds(text)
    assert all(m.group(1) >= "2026-12-21" for m in _DATED.finditer(text) if m.start() < start)


def _latency() -> Any:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1221_cf_lf", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_latency_page_reads_all_three_as_covered() -> None:
    shipped, out_of_scope = _latency().parse_ledger(LEDGER.read_text(encoding="utf-8"))
    for cve in (A2A, HANDLER, LOGFIRE):
        assert cve in shipped and cve not in out_of_scope
        assert shipped[cve][0].isoformat() == "2026-12-21"


def test_the_published_dates_come_from_the_saved_records() -> None:
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    for cve in (A2A, HANDLER, LOGFIRE):
        assert published[cve] == _nvd(cve)["published"]


def test_the_changelog_lines_sit_under_unreleased() -> None:
    text = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    unreleased, released = text.index("## [Unreleased]"), text.index("## [0.7.13]")
    for rule_id in (A2A_PIN, LOGFIRE_PIN, HANDLER):
        assert unreleased < text.index(rule_id) < released
