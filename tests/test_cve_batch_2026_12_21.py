"""2026-12-21: advisories published on projects' own repositories, and NVD's records of 19 and
20 December; the watcher has filed none of the 77.

LiteLLM published 27 security advisories on BerriAI/litellm with no CVE id: 22 on 16 December,
fixed in 1.108.32, 1.112.8, 1.113.6 and 1.114.0, and 5 on 18 December, two of them CRITICAL.
Neither OSV nor GitHub's global advisory database held them on 21 December, so AAK 0.7.13
reported nothing for a project locking litellm 1.114.0. AAK-MCP-LITELLM-PROXY-ADVISORIES-2026-12-001
pins the releases below the 18 December fixes. Four low advisories on the MCP servers, MCP
Inspector and LangGraph repositories and Open WebUI's 35 of 17 December are left to the advisory
feed, which now reads them from the repositories; so are six of NVD's eleven records, after
`aak update`. Five name no package AAK reads.

The repositories' advisories are saved trimmed under tests/fixtures/repo_advisories as GitHub's
REST API returned them on 2026-12-21, NVD's records unedited under tests/fixtures/nvd_cna. A test
feed is built from them here; no test reads the shipped feed's content. Nothing here touches the
network.
"""

from __future__ import annotations

import importlib.util
import json
import re
from collections import Counter
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit import advisory_feed, nvd_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.rules.fixable import PIN_TABLE_FIXABLE
from agent_audit_kit.scanners import mcp_cve_pins_2026_07
from agent_audit_kit.scanners.known_vulns import evidence_ids
from _feed_parts import advisories

HERE = Path(__file__).parent
REPO = HERE.parent
CANNED = HERE / "fixtures" / "repo_advisories"
NVD_CNA = HERE / "fixtures" / "nvd_cna"
CVES = HERE / "fixtures" / "cves"
LEDGER = REPO / "CHANGELOG.cves.md"
NOW = datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)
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

#: The canned page each reviewed repository answered with, trimmed to the advisories read here.
PAGES = {
    "BerriAI/litellm": "BerriAI_litellm_2026-12-16_to_18",
    "modelcontextprotocol/servers": "modelcontextprotocol_servers",
    "modelcontextprotocol/inspector": "modelcontextprotocol_inspector",
    "langchain-ai/langgraph": "langchain-ai_langgraph",
    "open-webui/open-webui": "open-webui_open-webui_2026-12-17",
}
GIT, FILESYSTEM, INSPECTOR, CHECKPOINT = (
    "GHSA-3vc8-qc33-7g2j", "GHSA-rppc-7pwm-qf4p", "GHSA-pm8r-w6jq-59hg", "GHSA-p437-qqcj-92cc")
LOW_FOUR = (GIT, FILESYSTEM, INSPECTOR, CHECKPOINT)
WEBUI, WEBUI_CVE = "GHSA-p369-m483-pcw7", "CVE-2026-154786"

JUPYTER_EXTENSIONS, JUPYTER_PROMPT, JUPYTER_PREVIEW = "CVE-2026-156099", "CVE-2026-156101", "CVE-2026-156105"
STARLETTE, NEZHA, ZEROCLAW = "CVE-2026-155940", "CVE-2026-156152", "CVE-2026-91977"
BIRKLY_PATH, BIRKLY_AUTHZ = "CVE-2026-156019", "CVE-2026-156020"
MISSION_AGENTS, MISSION_PATH, BUDIBASE = "CVE-2026-156022", "CVE-2026-156023", "CVE-2026-152009"
NVD_FEED = (JUPYTER_EXTENSIONS, JUPYTER_PROMPT, JUPYTER_PREVIEW, STARLETTE, NEZHA, ZEROCLAW)
NOT_REPORTED = (BUDIBASE, BIRKLY_AUTHZ, MISSION_AGENTS, MISSION_PATH, BIRKLY_PATH)
NVD_RECORDS = (*NVD_FEED, *NOT_REPORTED)
#: The GitHub advisories NVD's eleven records cite (Birkly's two share one).
CITED = {
    JUPYTER_EXTENSIONS: "GHSA-7mxp-rxgc-hxp8", JUPYTER_PROMPT: "GHSA-5ww6-jv8j-qg83",
    JUPYTER_PREVIEW: "GHSA-3hvx-gjq6-v8qw", STARLETTE: "GHSA-r9ph-x68w-rx5r", NEZHA: "GHSA-r3hh-m973-rcrj",
    ZEROCLAW: "GHSA-c465-588p-7gpc", BIRKLY_PATH: "GHSA-6jv4-4g2c-9m49", BIRKLY_AUTHZ: "GHSA-6jv4-4g2c-9m49",
    MISSION_AGENTS: "GHSA-5xmx-rh59-cjq7", MISSION_PATH: "GHSA-3fgx-q96r-xjp2", BUDIBASE: "GHSA-6wc7-w493-mw5m",
}


def _page(name: str) -> list[dict[str, Any]]:
    data: list[dict[str, Any]] = json.loads((CANNED / f"{name}.json").read_text(encoding="utf-8"))
    return data


def _webui() -> dict[str, str]:
    """Each Open WebUI advisory of 17 December: its CVE, by GHSA id."""
    return {a["ghsa_id"]: a["cve_id"] for a in _page(PAGES["open-webui/open-webui"])}


SOURCES = advisory_feed.load_repo_sources()
RECORDS = (*LITELLM_ADVISORIES, *LOW_FOUR, *sorted(_webui().values()), *NVD_RECORDS)
#: The other ids the section names: Open WebUI's GHSA ids, and the advisories NVD's records cite.
ADVISORIES = set(_webui()) | set(CITED.values())


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1221", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # measures the dedup, not the cap
    return module


def _repo_rows(*repos: str) -> list[dict[str, Any]]:
    return [e for repo in repos for a in _page(PAGES[repo]) for e in advisory_feed.repo_advisory_entries(
        a, repo, SOURCES)]


@pytest.fixture
def bundled(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A bundled feed holding only the canned repository advisories."""
    path = tmp_path / "feed" / "advisories.json"
    path.parent.mkdir()
    path.write_text(json.dumps({"generated_at": "2026-12-21T12:00:00Z", "source": "test", "entries": [], "nvd": [],
                                "launch": [], "repo_advisories": _repo_rows(*PAGES)}), encoding="utf-8")
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", path)
    return path


def _project(tmp_path: Path, name: str, text: str) -> Path:
    root = tmp_path / "project"
    root.mkdir(exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return root


def _package_json(name: str, version: str) -> str:
    return json.dumps({"name": "app", "private": True, "dependencies": {name: version}})


def _known(root: Path) -> dict[str, str]:
    """Each advisory AAK-KNOWN-VULN-001 names in a scan of `root`, with its level."""
    named: dict[str, str] = {}
    for f in run_scan(project_root=root, rules=[KNOWN]).findings:
        for text, level in advisories(f):
            for ident in evidence_ids(text):
                named[ident] = level.value
    return named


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
    # GHSA-92r7-2f3m-h55v (23 Dec, the same four fix releases) joined on 2026-12-24.
    assert sorted(rule.incident_references) == sorted([*LITELLM_ADVISORIES, "GHSA-92r7-2f3m-h55v"])
    assert len(set(LITELLM_ADVISORIES)) == 27
    assert PIN in PIN_TABLE_FIXABLE
    for ghsa in OF_18_DECEMBER:
        assert ghsa in rule.description, ghsa
    assert "end at 1.108.32, 1.112.8, 1.113.6 and 1.114.0" in " ".join(rule.description.split())


def test_the_canned_litellm_advisories() -> None:
    page = _page(PAGES["BerriAI/litellm"])
    assert sorted(a["ghsa_id"] for a in page) == sorted(LITELLM_ADVISORIES)
    assert all(a["cve_id"] is None and a["state"] == "published" for a in page)
    days = Counter((a["published_at"][:10], a["severity"]) for a in page)
    assert days == {("2026-12-16", "high"): 7, ("2026-12-16", "medium"): 12, ("2026-12-16", "low"): 3,
                    ("2026-12-18", "critical"): 2, ("2026-12-18", "high"): 3}
    by_id = {a["ghsa_id"]: a for a in page}
    assert [(v["vulnerable_version_range"], v["patched_versions"])
            for v in by_id["GHSA-6g5v-v6mm-qqfv"]["vulnerabilities"]] == [
        ("< 1.108.33", "1.108.33"), (">= 1.109.0, < 1.112.9", "1.112.9"), (">= 1.113.0, < 1.113.7", "1.113.7"),
        (">= 1.114.0, < 1.114.1", "1.114.1")]
    assert [v["vulnerable_version_range"] for v in by_id["GHSA-pr9m-xfj5-j534"]["vulnerabilities"]] == [
        "< 1.108.21", ">= 1.109.0, < 1.111.1"]
    assert [by_id[g]["cvss_severities"]["cvss_v3"]["score"] for g in OF_18_DECEMBER] == [9.9, 8.8, 8.2, 7.5, 9.8]
    for ghsa in OF_16_DECEMBER:
        assert [v["patched_versions"] for v in by_id[ghsa]["vulnerabilities"]] == [
            "1.108.32", "1.112.8", "1.113.6", "1.114.0"], ghsa


# ---- the feed beside the pin ------------------------------------------------------------------


def _ids(root: Path) -> list[str]:
    return sorted(f.rule_id for f in run_scan(project_root=root, rules=[PIN, KNOWN, STDIO_PIN]).findings)


def test_on_the_pin_s_line_the_feed_stands_down(tmp_path: Path, bundled: Path) -> None:
    assert _ids(_project(tmp_path, "requirements.txt", "litellm==1.114.0\n")) == [PIN]
    assert _ids(_project(tmp_path, "requirements.txt", "litellm==1.108.20\n")) == [PIN]


def test_without_the_pin_the_feed_reports_litellm_by_ghsa_id(tmp_path: Path, bundled: Path) -> None:
    root = _project(tmp_path, "requirements.txt", "litellm==1.114.0\n")
    findings = run_scan(project_root=root, rules=[KNOWN]).findings
    assert _known(root) == {"GHSA-6g5v-v6mm-qqfv": "critical", "GHSA-w3rf-r5cc-8jcg": "high",
                            "GHSA-9wxp-g93x-vmcv": "high", "GHSA-p8hg-wgxh-3m7x": "high"}
    (critical,) = [text for f in findings for text, level in advisories(f) if level is Severity.CRITICAL]
    assert "GHSA-6g5v-v6mm-qqfv (advisory on github.com/BerriAI/litellm, CVSS 3.x 9.9)" in critical
    named = _known(_project(tmp_path, "requirements.txt", "litellm==1.108.20\n"))
    assert set(named) == set(LITELLM_ADVISORIES)


def test_a_fixed_release_stays_quiet_on_both_rules(tmp_path: Path, bundled: Path) -> None:
    assert _ids(_project(tmp_path, "requirements.txt", "litellm==1.114.1\n")) == []


def test_no_litellm_advisory_runs_past_the_new_pin() -> None:
    w = _watcher()
    pins = w.pin_rows()
    entries = _repo_rows("BerriAI/litellm")
    assert sorted(e["id"] for e in entries) == sorted(LITELLM_ADVISORIES)
    assert [e for e in entries if w.stale_pin(e, pins) is not None] == []


def test_the_gemini_agents_record_is_no_longer_a_stale_floor() -> None:
    """CVE-2026-156181, which the watcher filed as #1561 titled against the stdio pin and
    #1566 left to the advisory feed: every release its three lines name is below the new
    pin's fixes, so `stale_pin` finds no floor it runs past."""
    w = _watcher()
    (entry,) = nvd_feed.record_entries(_nvd(GEMINI_AGENTS), nvd_feed.load_package_map(), nvd_feed.Tally())
    assert w.stale_pin(entry, w.pin_rows()) is None
    without = [p for p in w.pin_rows() if p.rule_id != PIN]
    assert w.stale_pin(entry, without)[0].rule_id == STDIO_PIN


# ---- the repository advisories left to the feed -------------------------------------------------


def test_the_canned_low_four_and_open_webui_advisories() -> None:
    low = {a["ghsa_id"]: a for name in ("modelcontextprotocol_servers", "modelcontextprotocol_inspector",
                                        "langchain-ai_langgraph") for a in _page(name)}
    assert sorted(low) == sorted(LOW_FOUR)
    assert {g: (a["severity"], a["cve_id"], a["published_at"][:10]) for g, a in low.items()} == {
        GIT: ("low", None, "2026-12-18"), FILESYSTEM: ("low", None, "2026-12-18"),
        INSPECTOR: ("low", None, "2026-12-18"), CHECKPOINT: ("low", None, "2026-12-17")}
    page = _page(PAGES["open-webui/open-webui"])
    assert len(page) == len(_webui()) == 35
    assert {a["published_at"][:10] for a in page} == {"2026-12-17"}
    assert Counter(a["severity"] for a in page) == {"critical": 1, "high": 2, "medium": 28, "low": 4}
    numbers = sorted(int(cve.rsplit("-", 1)[1]) for cve in _webui().values())
    assert (numbers[0], numbers[-1]) == (154672, 154795)
    assert _webui()[WEBUI] == WEBUI_CVE


@pytest.mark.parametrize(("name", "text", "named"), [
    ("requirements.txt", "mcp-server-git==2026.11.4\n", {GIT: "low"}),
    ("requirements.txt", "mcp-server-git==2026.12.18\n", {}),
    ("package.json", _package_json("@modelcontextprotocol/server-filesystem", "2.4.3"), {FILESYSTEM: "low"}),
    ("package.json", _package_json("@modelcontextprotocol/server-filesystem", "2.5.0"), {}),
    ("package.json", _package_json("@modelcontextprotocol/inspector", "2.19.0"), {INSPECTOR: "low"}),
    ("package.json", _package_json("@modelcontextprotocol/inspector", "2.20.0"), {}),
    ("requirements.txt", "langgraph-checkpoint==4.4.0\n", {CHECKPOINT: "low"}),
    ("requirements.txt", "langgraph-checkpoint==4.0.0\n", {}),
    ("requirements.txt", "langgraph-checkpoint==4.4.1\n", {}),
])
def test_the_four_low_advisories_from_the_bundled_feed(
        tmp_path: Path, bundled: Path, name: str, text: str, named: dict[str, str]) -> None:
    assert _known(_project(tmp_path, name, text)) == named


@pytest.mark.parametrize(("version", "count"), [("0.13.4", 12), ("0.14.0", 2), ("0.14.1", 0)])
def test_open_webui_from_the_bundled_feed(tmp_path: Path, bundled: Path, version: str, count: int) -> None:
    """Filed under each advisory's CVE id, which every one of the 35 carries."""
    named = _known(_project(tmp_path, "requirements.txt", f"open-webui=={version}\n"))
    assert len(named) == count and set(named) <= set(_webui().values())
    if version == "0.13.4":
        assert named[WEBUI_CVE] == "critical"
        assert sorted(named.values()).count("critical") == 1


def test_the_low_open_webui_advisories_are_held_at_the_feed_s_floor_with_their_score() -> None:
    """The feed's file holds them at MEDIUM, its lowest level, with a CVSS 3.x score below 4.0,
    which AAK-KNOWN-VULN-001 reports at LOW."""
    rows = {e["id"]: e for e in _repo_rows("open-webui/open-webui")}
    low = [a["ghsa_id"] for a in _page(PAGES["open-webui/open-webui"]) if a["severity"] == "low"]
    assert len(low) == 4 and {rows[g]["severity"] for g in low} == {"MEDIUM"}
    assert all(rows[g]["scored_by"] == "cvss3" and rows[g]["score"] < 4.0 for g in low)


# ---- NVD's records --------------------------------------------------------------------------


def test_the_saved_nvd_records() -> None:
    for cve in NVD_RECORDS:
        record = _nvd(cve)["cve"]
        day = "2026-12-19" if cve in (STARLETTE, BUDIBASE) else "2026-12-20"
        assert record["id"] == cve and record["published"][:10] == day, cve
        assert nvd_feed.cited_advisories(record) == [CITED[cve]], cve


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def test_what_nvd_maps() -> None:
    mapped = {cve: sorted((e["ecosystem"], e["name"]) for e in _entries(cve)) for cve in NVD_FEED}
    assert mapped == {
        JUPYTER_EXTENSIONS: [("PyPI", "jupyterlab"), ("PyPI", "notebook"), ("npm", "@jupyterlab/extensionmanager")],
        JUPYTER_PROMPT: [("PyPI", "jupyterlab"), ("PyPI", "notebook")],
        JUPYTER_PREVIEW: [("PyPI", "jupyterlab"), ("PyPI", "notebook"),
                          ("npm", "@jupyterlab/markdownviewer-extension")],
        STARLETTE: [("PyPI", "starlette")],
        NEZHA: [("Go", "github.com/nezhahq/nezha")],
        ZEROCLAW: [("crates.io", "zeroclaw")],
    }
    for cve in NOT_REPORTED:
        assert _entries(cve) == [], cve


def _feed_with_the_records() -> None:
    """The cached feed `aak update` writes from these records (HOME is per test)."""
    collector = advisory_feed.Collector()
    collector.add_nvd([e for cve in NVD_RECORDS for e in _entries(cve)], None)
    collector.write(now=NOW)


def _cargo_lock(version: str) -> str:
    return ('version = 3\n\n[[package]]\nname = "zeroclaw"\nversion = "' + version
            + '"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n')


@pytest.mark.parametrize(("name", "text", "named"), [
    ("requirements.txt", "jupyterlab==4.6.6\n",
     {JUPYTER_EXTENSIONS: "medium", JUPYTER_PROMPT: "high", JUPYTER_PREVIEW: "medium"}),
    ("requirements.txt", "jupyterlab==4.5.6\n", {JUPYTER_EXTENSIONS: "medium"}),
    ("requirements.txt", "jupyterlab==4.6.7\n", {}),
    ("requirements.txt", "jupyterlab==4.7.0rc0\n", {}),
    ("requirements.txt", "notebook==7.6.5\n",
     {JUPYTER_EXTENSIONS: "medium", JUPYTER_PROMPT: "high", JUPYTER_PREVIEW: "medium"}),
    ("requirements.txt", "notebook==7.6.6\n", {}),
    ("package.json", _package_json("@jupyterlab/extensionmanager", "4.6.6"), {JUPYTER_EXTENSIONS: "medium"}),
    ("package.json", _package_json("@jupyterlab/markdownviewer-extension", "4.6.6"), {JUPYTER_PREVIEW: "medium"}),
    ("requirements.txt", "starlette==1.11.0\n", {STARLETTE: "medium"}),
    ("requirements.txt", "starlette==1.11.1\n", {}),
    ("requirements.txt", "starlette==0.1.2\n", {}),
    ("go.mod", "module x\n\ngo 1.22\n\nrequire github.com/nezhahq/nezha v1.14.0\n", {NEZHA: "medium"}),
    ("Cargo.lock", _cargo_lock("0.9.0"), {ZEROCLAW: "medium"}),
    ("Cargo.lock", _cargo_lock("0.9.1"), {}),
    ("Cargo.toml", '[package]\nname = "x"\nversion = "0.1.0"\n\n[dependencies]\nzeroclaw = "=0.9.0"\n', {}),
    ("package.json", _package_json("@budibase/server", "3.38.1"), {}),
    ("package.json", _package_json("mission-control", "1.2.7"), {}),
])
def test_after_aak_update_the_feed_reports_what_the_records_name(
        tmp_path: Path, name: str, text: str, named: dict[str, str]) -> None:
    _feed_with_the_records()
    assert _known(_project(tmp_path, name, text)) == named


def test_no_rule_names_the_records() -> None:
    for ident in (*NVD_RECORDS, *LOW_FOUR, *_webui(), *_webui().values()):
        assert not [r for r in RULES.values() if ident in (*r.cve_references, *r.incident_references)], ident


# ---- the watcher ----------------------------------------------------------------------------


def _http(url: str, _token: str) -> object:
    repo = url.split("/repos/", 1)[1].split("/security-advisories", 1)[0]
    return _page(PAGES[repo])


def _dry_run(w: Any, ledger: Path, state: Path) -> list[str]:
    records = [_nvd(cve) for cve in NVD_RECORDS]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: records,
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": records}], now=NOW),
        repo_source=lambda suppressed: w.repo_advisory_records(suppressed, http=_http, token="t", now=NOW),
    )
    return sorted(entry["id"] for entry in found)


# The first section of the day: `(unreleased)` until the release cut writes `(v<version>)`.
_HEADING = re.compile(r"\n## 2026-12-21 \((?:unreleased|v\d+\.\d+\.\d+)\): 77 records")
_LABEL = re.compile(r"\((?:unreleased|v\d+\.\d+\.\d+)\)")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")
_DATED = re.compile(r"\n## (\d{4}-\d{2}-\d{2}) ")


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
    assert set(RECORDS) <= w._already_tracked()
    assert _dry_run(w, LEDGER, tmp_path / "state.json") == []


def test_without_this_section_the_watcher_files_those_it_reaches(tmp_path: Path) -> None:
    """Every repository advisory, and of NVD's records those whose text names MCP, as the
    keyword feed returns them here; none names a pinned package."""
    (tmp_path / "ledger.md").write_text(_without_section(), encoding="utf-8")
    filed = _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json")
    repository = {*LITELLM_ADVISORIES, *LOW_FOUR, *_webui().values()}
    assert set(filed) == repository | {BIRKLY_PATH, BIRKLY_AUTHZ, NEZHA}
    w = _watcher()
    for cve in set(NVD_RECORDS) - set(filed):
        assert not w.is_relevant(w._extract(_nvd(cve)).get("description") or ""), cve


# ---- the ledger -----------------------------------------------------------------------------


def _rows() -> dict[str, str]:
    return {line.split(" | ")[0][2:]: line for line in _section().splitlines()
            if line.startswith(("| CVE-", "| GHSA-"))}


def test_one_row_per_record_by_score() -> None:
    rows = _rows()
    assert sorted(rows) == sorted(RECORDS) and len(rows) == 77
    scores = [float(row.split(" | ")[1].split()[0]) for row in rows.values()]
    assert scores == sorted(scores, reverse=True)
    for ident, row in rows.items():
        assert row.rstrip().endswith("| not filed |"), row
        assert "out of scope" not in row.lower(), ident
    for ghsa in LITELLM_ADVISORIES:
        assert "`litellm` (PyPI)" in rows[ghsa] and ("**New pin**" in rows[ghsa] or "**Joins**" in rows[ghsa]), ghsa
    assert f"**New pin** `{PIN}` (CRITICAL)" in rows["GHSA-6g5v-v6mm-qqfv"]
    for ident in (*LOW_FOUR, *_webui().values(), *NVD_FEED):
        assert "**Advisory feed**" in rows[ident], ident
    for ident in NOT_REPORTED:
        assert "**Not reported**" in rows[ident], ident
    for ghsa, cve in _webui().items():
        assert f"advisory ({ghsa})" in rows[cve], cve
    assert rows[CHECKPOINT].split(" | ")[1] == "2.1 (4.0)" and rows[BUDIBASE].split(" | ")[1] == "9.4 (4.0)"


def test_the_headings_and_title() -> None:
    headings = [line for line in _section().splitlines() if line.startswith("### ")]
    assert headings == [
        "### LiteLLM's 27 proxy advisories of 16 and 18 December (not filed): pinned by a new rule",
        f"### {GIT}, {FILESYSTEM}, {INSPECTOR} and {CHECKPOINT} (not filed): left to the advisory feed",
        f"### Open WebUI's 35 advisories of 17 December, {WEBUI} among them (not filed): left to the advisory feed",
        f"### {JUPYTER_EXTENSIONS}, {JUPYTER_PROMPT}, {JUPYTER_PREVIEW}, {STARLETTE}, {NEZHA} and {ZEROCLAW} "
        "(not filed): left to the advisory feed",
        f"### {BUDIBASE}, {BIRKLY_AUTHZ}, {MISSION_AGENTS}, {MISSION_PATH} and {BIRKLY_PATH} (not filed): "
        "not reported",
    ]
    assert _LABEL.sub("(LABEL)", _section().splitlines()[1], count=1) == (
        "## 2026-12-21 (LABEL): 77 records the watcher has not filed, 27 pinned by a new rule, 45 left to the "
        "advisory feed, 5 not reported, 1 new rule")


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    """Earlier records are cited by product and date: an id here would track that record too, and
    its own batch test, which drops its section to see the watcher file it, would then find nothing."""
    assert set(_IDS.findall(_section())) == set(RECORDS) | ADVISORIES


def test_the_section_states_what_was_read() -> None:
    section = " ".join(_section().split())
    for text in ("OSV and GitHub's global advisory database answered 404 for each of the 27 on 2026-12-21",
                 "1.55.2 lets a virtual key past the same body check with a Python-literal body",
                 "is in 1.108.33, 1.112.9, 1.113.7 and 1.114.1, and not in 1.108.32, 1.112.8, 1.113.6 or 1.114.0",
                 "is in 1.108.21 and 1.111.1, and not in 1.108.20 or 1.111.0",
                 "NVD's API had no record of any of the 35 on 2026-12-21",
                 "CVE.org's API answered that no CVE record exists for any of them",
                 "`open-webui` 0.13.4 for 12 of them",
                 "A Cargo.toml requirement is not judged",
                 "the image is not reported for this record",
                 "the registry lookup `aak update` runs for GitHub's CNA finds several npm packages",
                 "Nothing reports any of the five, after `aak update` included, measured",
                 "the one page the watcher reads",
                 "with this section it files none"):
        assert text in section, text


def test_the_section_sits_at_the_top_of_the_ledger() -> None:
    text, start, _end = _bounds()
    assert all(m.group(1) >= "2026-12-21" for m in _DATED.finditer(text) if m.start() < start)


def _latency() -> Any:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1221", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_latency_page_reads_every_cve_as_shipped() -> None:
    shipped, out_of_scope = _latency().parse_ledger(LEDGER.read_text(encoding="utf-8"))
    for cve in (*NVD_RECORDS, *_webui().values()):
        assert shipped[cve][0] == date(2026, 12, 21) and cve not in out_of_scope, cve
    for ghsa in (*LITELLM_ADVISORIES, *LOW_FOUR):
        assert ghsa not in shipped and ghsa not in out_of_scope, ghsa


def test_the_published_date_comes_from_the_saved_record() -> None:
    """Open WebUI's 35 have no NVD record yet, so the page lists them as lacking a date."""
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    for cve in NVD_RECORDS:
        assert published[cve] == _nvd(cve)["cve"]["published"], cve
    for cve in _webui().values():
        assert cve not in published, cve
