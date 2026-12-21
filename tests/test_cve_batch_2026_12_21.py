"""2026-12-21: the advisories LiteLLM published on its own repository, 16 to 18 December.

LiteLLM published 27 security advisories on BerriAI/litellm with no CVE id: 22 on 16 December,
fixed in 1.108.32, 1.112.8, 1.113.6 and 1.114.0, and 5 on 18 December, two of them CRITICAL.
Neither OSV nor GitHub's global advisory database held them on 21 December, so AAK 0.7.13
reported nothing for a project locking litellm 1.114.0. AAK-MCP-LITELLM-PROXY-ADVISORIES-2026-12-001
pins the releases below the 18 December fixes; the repository's own advisories, saved trimmed
under tests/fixtures/repo_advisories, are what the advisory feed now reads, and the feed's
findings for them stand down on the pin's line. Nothing here touches the network.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit import advisory_feed, nvd_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.rules.fixable import PIN_TABLE_FIXABLE
from agent_audit_kit.scanners import mcp_cve_pins_2026_07

HERE = Path(__file__).parent
REPO = HERE.parent
CANNED = HERE / "fixtures" / "repo_advisories"
NVD_CNA = HERE / "fixtures" / "nvd_cna"
CVES = HERE / "fixtures" / "cves"
KNOWN = "AAK-KNOWN-VULN-001"
PIN = "AAK-MCP-LITELLM-PROXY-ADVISORIES-2026-12-001"
STDIO_PIN = "AAK-MCP-LITELLM-CVE-2026-136535-001"
GEMINI_AGENTS = "CVE-2026-156181"

#: The five of 18 December, the first four fixed in 1.108.33, 1.112.9, 1.113.7 and 1.114.1.
OF_18_DECEMBER = ("GHSA-6g5v-v6mm-qqfv", "GHSA-w3rf-r5cc-8jcg", "GHSA-9wxp-g93x-vmcv", "GHSA-p8hg-wgxh-3m7x",
                  "GHSA-pr9m-xfj5-j534")
#: The 22 of 16 December, fixed in 1.108.32, 1.112.8, 1.113.6 and 1.114.0.
OF_16_DECEMBER = (
    "GHSA-3j2q-w3f4-h3qp", "GHSA-xxg4-3v2c-w2vc", "GHSA-f67f-9557-458c", "GHSA-4gmp-6c2c-jx7g",
    "GHSA-jf5m-38r6-hv7v", "GHSA-qrcj-4j5h-p4h3", "GHSA-4433-x472-8jp4", "GHSA-4qv7-pqh5-76j2",
    "GHSA-c66c-rh2j-r8qc", "GHSA-4m97-2326-7ghj", "GHSA-cj9v-83wf-546w", "GHSA-64mg-x7c3-hgj7",
    "GHSA-32cr-5g4j-jxgv", "GHSA-jq5f-ffpw-xj7v", "GHSA-j6xq-gq5v-jr64", "GHSA-66f6-xwjj-2w44",
    "GHSA-hhhc-pw35-9c3m", "GHSA-hpwv-qgxp-c4rw", "GHSA-9g9p-q4rr-2ch5", "GHSA-88j6-m55w-9whj",
    "GHSA-3r6x-69x7-386g", "GHSA-grcm-25j3-jhgf")
LITELLM_ADVISORIES = (*OF_18_DECEMBER, *OF_16_DECEMBER)


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1221", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # measures the dedup, not the cap
    return module


def _page(repo: str) -> list[dict[str, Any]]:
    data: list[dict[str, Any]] = json.loads((CANNED / f"{repo.replace('/', '_')}.json").read_text(encoding="utf-8"))
    return data


SOURCES = advisory_feed.load_repo_sources()


# ---- the pin --------------------------------------------------------------------------------


def _fires(tmp_path: Path, text: str) -> bool:
    (tmp_path / "requirements.txt").write_text(text, encoding="utf-8")
    return any(f.rule_id == PIN for f in run_scan(project_root=tmp_path, rules=[PIN]).findings)


@pytest.mark.parametrize(("line", "fires"), [
    ("litellm==1.55.2\n", True), ("litellm==1.100.0\n", True), ("litellm==1.108.21\n", True),
    ("litellm==1.108.32\n", True), ("litellm==1.108.33\n", False),
    ("litellm==1.109.0\n", True), ("litellm==1.112.8\n", True), ("litellm==1.112.9\n", False),
    ("litellm==1.113.0rc1\n", True), ("litellm[proxy]==1.113.5\n", True), ("litellm==1.113.6\n", True),
    ("litellm==1.113.7\n", False),
    ("litellm==1.114.0.dev1\n", True), ("litellm==1.114.0\n", True), ("litellm==1.114.1\n", False),
    ("litellm==1.114.2\n", False), ("litellm>=1.114.0\n", True), ("litellm>=1.114.1\n", False),
    ("litellm\n", False),
])
def test_litellm_below_the_18_december_fixes(tmp_path: Path, line: str, fires: bool) -> None:
    assert _fires(tmp_path, line) is fires


def test_the_pin_row() -> None:
    (row,) = [p for p in mcp_cve_pins_2026_07._PINS if p.rule_id == PIN]
    assert (row.names, row.ecosystem, row.floor, row.introduced, row.also, row.requires_version, row.no_release,
            row.fix_label) == (
        ("litellm",), "py", (1, 108, 33), None,
        (((1, 109, 0), (1, 112, 9)), ((1, 113, 0), (1, 113, 7)), ((1, 114, 0), (1, 114, 1))), True, False,
        "1.108.33, 1.112.9, 1.113.7 or 1.114.1")


def test_the_fixture_pair() -> None:
    for side, fires in (("vulnerable", True), ("negative", False)):
        findings = run_scan(project_root=CVES / "ghsa-6g5v-v6mm-qqfv-litellm" / side, rules=[PIN]).findings
        assert any(f.rule_id == PIN for f in findings) is fires, side


def test_the_rule_names_the_27_advisories_and_no_cve() -> None:
    rule = RULES[PIN]
    assert rule.severity is Severity.CRITICAL and rule.cve_references == []
    assert sorted(rule.incident_references) == sorted(LITELLM_ADVISORIES) and len(set(LITELLM_ADVISORIES)) == 27
    assert PIN in PIN_TABLE_FIXABLE
    for ghsa in OF_18_DECEMBER:
        assert ghsa in rule.description, ghsa
    assert "end at 1.108.32, 1.112.8, 1.113.6 and 1.114.0" in " ".join(rule.description.split())


def test_the_canned_advisories_name_the_ranges_the_pin_reads() -> None:
    by_id = {a["ghsa_id"]: a for a in _page("BerriAI/litellm")}
    assert [(v["vulnerable_version_range"], v["patched_versions"])
            for v in by_id["GHSA-6g5v-v6mm-qqfv"]["vulnerabilities"]] == [
        ("< 1.108.33", "1.108.33"), (">= 1.109.0, < 1.112.9", "1.112.9"), (">= 1.113.0, < 1.113.7", "1.113.7"),
        (">= 1.114.0, < 1.114.1", "1.114.1")]
    assert [v["vulnerable_version_range"] for v in by_id["GHSA-pr9m-xfj5-j534"]["vulnerabilities"]] == [
        "< 1.108.21", ">= 1.109.0, < 1.111.1"]
    assert all(a["cve_id"] is None for a in by_id.values())
    assert [by_id[g]["cvss_severities"]["cvss_v3"]["score"] for g in ("GHSA-6g5v-v6mm-qqfv", "GHSA-pr9m-xfj5-j534")] == [
        9.9, 9.8]


# ---- the feed beside the pin ------------------------------------------------------------------


@pytest.fixture
def bundled(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A bundled feed holding only the canned LiteLLM repository advisories."""
    rows = [e for a in _page("BerriAI/litellm") for e in advisory_feed.repo_advisory_entries(
        a, "BerriAI/litellm", SOURCES)]
    path = tmp_path / "feed" / "advisories.json"
    path.parent.mkdir()
    path.write_text(json.dumps({"generated_at": "2026-12-21T12:00:00Z", "source": "test", "entries": [], "nvd": [],
                                "launch": [], "repo_advisories": rows}), encoding="utf-8")
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", path)
    return path


def _ids(tmp_path: Path, line: str) -> list[str]:
    root = tmp_path / "project"
    root.mkdir(exist_ok=True)
    (root / "requirements.txt").write_text(line, encoding="utf-8")
    return sorted(f.rule_id for f in run_scan(project_root=root, rules=[PIN, KNOWN, STDIO_PIN]).findings)


def test_on_the_pin_s_line_the_feed_stands_down(tmp_path: Path, bundled: Path) -> None:
    assert _ids(tmp_path, "litellm==1.114.0\n") == [PIN]


def test_without_the_pin_the_feed_reports_litellm_1_114_0_by_its_ghsa_id(tmp_path: Path, bundled: Path) -> None:
    root = tmp_path / "project"
    root.mkdir()
    (root / "requirements.txt").write_text("litellm==1.114.0\n", encoding="utf-8")
    (finding,) = run_scan(project_root=root, rules=[KNOWN]).findings
    assert finding.severity is Severity.CRITICAL
    assert "GHSA-6g5v-v6mm-qqfv (advisory on github.com/BerriAI/litellm, CVSS 3.x 9.9)" in finding.evidence


def test_a_fixed_release_stays_quiet_on_both_rules(tmp_path: Path, bundled: Path) -> None:
    assert _ids(tmp_path, "litellm==1.114.1\n") == []


# ---- the watcher ----------------------------------------------------------------------------


def test_no_litellm_advisory_runs_past_the_new_pin() -> None:
    w = _watcher()
    pins = w.pin_rows()
    entries = [e for a in _page("BerriAI/litellm") for e in advisory_feed.repo_advisory_entries(
        a, "BerriAI/litellm", SOURCES)]
    assert {e["id"] for e in entries} == {"GHSA-6g5v-v6mm-qqfv", "GHSA-pr9m-xfj5-j534", "GHSA-4gmp-6c2c-jx7g"}
    assert [w.stale_pin(e, pins) for e in entries] == [None, None, None]


def test_the_gemini_agents_record_is_no_longer_a_stale_floor() -> None:
    """CVE-2026-156181, which the watcher filed as #1561 titled against the stdio pin and
    #1566 left to the advisory feed: every release its three lines name is below the new
    pin's fixes, so `stale_pin` finds no floor it runs past."""
    w = _watcher()
    (vuln,) = json.loads((NVD_CNA / f"{GEMINI_AGENTS}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    (entry,) = nvd_feed.record_entries(vuln, nvd_feed.load_package_map(), nvd_feed.Tally())
    assert w.stale_pin(entry, w.pin_rows()) is None
    without = [p for p in w.pin_rows() if p.rule_id != PIN]
    assert w.stale_pin(entry, without)[0].rule_id == STDIO_PIN
