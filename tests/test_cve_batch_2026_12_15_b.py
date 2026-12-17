"""2026-12-15 (b): the four records the watcher's dry run for 0.7.7 found, caps lifted.

Three SGLang denial-of-service records of 9 and 10 December came into the watcher's reach when the
2026-12-15 section pinned `sglang`, and an OpenClaw record was published on 14 December at 20:18Z.
The section of CHANGELOG.cves.md leaves all four to the advisory feed: each names its package by
packageURL, so after `aak update` AAK-KNOWN-VULN-001 reports it. No pin and no floor moves.

NVD's API records are saved unedited under tests/fixtures/nvd_cna, as the API returned them on
2026-12-15. Nothing here touches the network.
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
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import mcp_cve_pins_2026_07
from agent_audit_kit.scanners.known_vulns import evidence_cves

HERE = Path(__file__).parent
REPO = HERE.parent
NVD_CNA = HERE / "fixtures" / "nvd_cna"
LEDGER = REPO / "CHANGELOG.cves.md"
NOW = datetime(2026, 12, 15, 6, 0, tzinfo=timezone.utc)

SGLANG = ("CVE-2026-149106", "CVE-2026-149140", "CVE-2026-149693")
OPENCLAW = "CVE-2026-150227"
RECORDS = (*SGLANG, OPENCLAW)
KNOWN = "AAK-KNOWN-VULN-001"
SGLANG_PIN = "AAK-SGLANG-CVE-2026-126021-001"
OPENCLAW_PIN = "AAK-MCP-OPENCLAW-CVE-2026-62195-001"


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _text(cve: str) -> str:
    (text,) = [d["value"] for d in _nvd(cve)["cve"]["descriptions"] if d["lang"] == "en"]
    return text


def _write(root: Path, name: str, text: str) -> Path:
    (root / name).parent.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return root


# ---- the saved records ----------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "published", "score", "cwe"), [
    ("CVE-2026-149106", "2026-12-09T20:25:04.970", 7.5, "CWE-129"),
    ("CVE-2026-149140", "2026-12-09T23:17:19.740", 7.5, "CWE-129"),
    ("CVE-2026-149693", "2026-12-10T16:17:52.807", 7.5, "CWE-1284"),
    (OPENCLAW, "2026-12-14T20:18:39.140", 8.8, "CWE-494"),
])
def test_the_saved_record(cve: str, published: str, score: float, cwe: str) -> None:
    record = _nvd(cve)["cve"]
    assert (record["id"], record["sourceIdentifier"], record["published"]) == (cve, "disclosure@vulncheck.com", published)
    (v31,) = record["metrics"]["cvssMetricV31"]
    assert v31["cvssData"]["baseScore"] == score
    assert [w["description"][0]["value"] for w in record["weaknesses"]] == [cwe]
    assert f"| {cve} | {score} |" in _section()


@pytest.mark.parametrize(("cve", "words"), [
    ("CVE-2026-149106", ("SGLang through 1.0.0", "vocab_size", "/v1/completions")),
    ("CVE-2026-149140", ("SGLang through 1.0.0", "multi_item_delimiter_indices", "multi-item scoring")),
    ("CVE-2026-149693", ("SGLang through 1.0.0", "input_embeds", "--disable-radix-cache")),
    (OPENCLAW, ("OpenClaw before 2026.10.1", "loadWorkspaceDotEnvFile()", "HOMEBREW_BOTTLE_DOMAIN",
                "incomplete fix")),
])
def test_what_each_record_says(cve: str, words: tuple[str, ...]) -> None:
    for word in words:
        assert word in _text(cve), (cve, word)


def test_the_openclaw_record_cites_the_fix() -> None:
    refs = [r["url"] for r in _nvd(OPENCLAW)["cve"]["references"]]
    assert any("/commit/c5cb86044ab73de9246845921670316764aae6bb" in url for url in refs)
    assert any(url.endswith("/releases/tag/v2026.10.1") for url in refs)


# ---- what `aak update` adds -----------------------------------------------------------------


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def test_nvd_names_each_package_by_its_package_url() -> None:
    package_map = nvd_feed.load_package_map()
    for cve in SGLANG:
        assert nvd_feed.record_packages(_nvd(cve), package_map) == [("PyPI", "sglang", "packageURL")], cve
        (entry,) = _entries(cve)
        assert (entry["ranges"], entry["fixed"]) == ([{"introduced": "0", "last_affected": "1.0.0"}], []), cve
    assert nvd_feed.record_packages(_nvd(OPENCLAW), package_map) == [("npm", "openclaw", "packageURL")]
    (entry,) = _entries(OPENCLAW)
    assert (entry["ranges"], entry["fixed"]) == ([{"introduced": "0", "fixed": "2026.10.1"}], ["2026.10.1"])


def _update() -> None:
    collector = advisory_feed.Collector()
    collector.add_nvd([e for cve in RECORDS for e in _entries(cve)], None)
    collector.write(now=NOW)


def _reported(root: Path) -> set[str]:
    findings = run_scan(project_root=root, rules=[KNOWN]).findings
    return {cve for f in findings if f.rule_id == KNOWN for cve in evidence_cves(f.evidence)}


@pytest.mark.parametrize("version", ["0.5.9", "0.5.23", "1.0.0"])
def test_after_aak_update_every_sglang_release_through_1_0_0_is_reported(tmp_path: Path, version: str) -> None:
    _update()
    assert _reported(_write(tmp_path / "p", "requirements.txt", f"sglang=={version}\n")) == set(SGLANG)


@pytest.mark.parametrize(("version", "named"), [
    ("2026.9.30", True), ("2026.10.0", True), ("2026.10.1", False), ("2026.11.4", False),
])
def test_after_aak_update_openclaw_below_2026_10_1_is_reported(tmp_path: Path, version: str, named: bool) -> None:
    _update()
    root = _write(tmp_path / "p", "package.json", json.dumps({"dependencies": {"openclaw": version}}))
    assert (OPENCLAW in _reported(root)) is named


@pytest.mark.usefixtures("feed_as_shipped_in_0_7_7")
def test_the_bundled_feed_holds_none_of_them(tmp_path: Path) -> None:
    """The feed 0.7.7 shipped; 0.7.9's refresh brought these records in."""
    root = _write(tmp_path, "requirements.txt", "sglang==1.0.0\n")
    _write(root, "package.json", json.dumps({"dependencies": {"openclaw": "2026.10.0"}}))
    assert not _reported(root) & set(RECORDS)


# ---- no pin moves ---------------------------------------------------------------------------


def test_no_rule_names_them_and_no_floor_moves() -> None:
    for cve in RECORDS:
        assert not [r for r in RULES.values() if cve in r.cve_references], cve
    rows = {pin.rule_id: pin for pin in mcp_cve_pins_2026_07._PINS}
    assert (rows[SGLANG_PIN].floor, rows[SGLANG_PIN].introduced) == ((0, 5, 23), (0, 5, 10))
    assert rows[OPENCLAW_PIN].floor == (2026, 7, 1)


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1215_b", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # measures the dedup, not the cap
    return module


def _dry_run(w: Any, ledger: Path, state: Path) -> list[dict[str, Any]]:
    """NVD's keyword feed and its package source serve the four saved records. No issue is read
    (`owner_repo=None`): the ledger alone decides."""
    records = [_nvd(cve) for cve in RECORDS]
    found, _ = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _k: records,
        nvd_source=lambda suppressed: w.nvd_package_records(suppressed, pages=lambda _q: [{"vulnerabilities": records}]),
    )
    return sorted(found, key=lambda entry: entry["id"])


_HEADING = re.compile(r"\n## 2026-12-15 \((?:unreleased|v\d+\.\d+\.\d+)\): 4 records")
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


def test_without_this_section_the_watcher_files_all_four_as_pin_floor_stale(tmp_path: Path) -> None:
    (tmp_path / "ledger.md").write_text(_without_section(), encoding="utf-8")
    found = _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json")
    assert [entry["id"] for entry in found] == sorted(RECORDS)
    for entry in found:
        assert entry["title"].startswith("pin floor stale: "), entry["title"]
        rule = SGLANG_PIN if entry["id"] in SGLANG else OPENCLAW_PIN
        assert entry["title"].startswith(f"pin floor stale: {rule}, "), entry["title"]


# ---- the ledger -----------------------------------------------------------------------------


def _rows() -> dict[str, str]:
    return {line.split(" | ")[0][2:]: line for line in _section().splitlines() if line.startswith("| CVE-")}


def test_one_row_per_record_by_score() -> None:
    rows = _rows()
    assert list(rows) == [OPENCLAW, *SGLANG]
    for row in rows.values():
        assert "**Advisory feed, after `aak update`**" in row and "No pin" in row, row
        assert row.rstrip().endswith("| not filed |"), row
        assert "out of scope" not in row.lower(), row


def test_the_headings_and_title() -> None:
    headings = [line for line in _section().splitlines() if line.startswith("### ")]
    assert headings == [
        f"### {SGLANG[0]}, {SGLANG[1]} and {SGLANG[2]} (not filed): left to the advisory feed",
        f"### {OPENCLAW} (not filed): left to the advisory feed",
    ]
    assert _LABEL.sub("(LABEL)", _section().splitlines()[1], count=1) == (
        "## 2026-12-15 (LABEL): 4 records the watcher has not filed, 4 left to the advisory feed")


def test_the_section_names_no_record_or_older_rule_it_does_not_dispose() -> None:
    """Any id the ledger names is never filed, so the earlier record OpenClaw's calls this one an
    incomplete fix of, and SGLang's Mori record, stay unnamed here; so do the pins' rule ids."""
    assert set(_IDS.findall(_section())) == set(RECORDS)
    for rule_id in (SGLANG_PIN, OPENCLAW_PIN):
        assert rule_id not in _section(), rule_id


def test_the_section_states_what_was_measured() -> None:
    section = " ".join(_section().split())
    for text in ("measured on 0.5.9, 0.5.23 and 1.0.0",
                 "measured on 2026.9.30 and 2026.10.0, and not on 2026.10.1 or 2026.11.4",
                 "The RIFE pin's 0.5.23 floor stays",
                 "The existing OpenClaw pin's 2026.7.1 floor stays",
                 "without it it files all four"):
        assert text in section, text


def test_the_section_sits_at_the_top_of_the_ledger() -> None:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    assert all(m.group(1) >= "2026-12-15" for m in _DATED.finditer(text) if m.start() < match.start())
    assert match.start() < text.index("\n## 2026-12-15 ", match.start() + 1)


def _latency() -> Any:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1215_b", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_latency_page_reads_all_four_as_shipped_on_2026_12_15() -> None:
    shipped, out_of_scope = _latency().parse_ledger(LEDGER.read_text(encoding="utf-8"))
    page = (REPO / "docs" / "cve-latency.md").read_text(encoding="utf-8")
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    for cve in RECORDS:
        assert shipped[cve][0] == date(2026, 12, 15) and cve not in out_of_scope, cve
        assert len([line for line in page.splitlines() if line.startswith(f"| {cve} |")]) == 1, cve
        assert published[cve] == _nvd(cve)["cve"]["published"], cve


def test_the_changelog_line() -> None:
    text = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    (line,) = [line for line in text[:text.index("## [0.7.6]")].splitlines() if OPENCLAW in line]
    for cve in SGLANG:
        assert cve in line, cve
    assert line.endswith("(#1456)")
