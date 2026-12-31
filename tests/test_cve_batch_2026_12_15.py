"""2026-12-15: the 55 records published on 14 December that the 15 December order names.

The section of CHANGELOG.cves.md rules on each:

* MCP Toolbox's ignored `authRequired` (CVE-2026-115487) gets the pin
  `AAK-MCP-TOOLBOX-CVE-2026-115487-001` (CRITICAL) and the tools-file rule
  `AAK-MCP-TOOLBOX-AUTHREQ-001` (tests/test_mcp_toolbox_authreq.py measures that one);
* SGLang's RIFE checkpoint load (CVE-2026-126021) gets `AAK-SGLANG-CVE-2026-126021-001` (HIGH):
  PyPI from 0.5.10 below 0.5.23, read in the wheels;
* gsd-core's state-path traversal (CVE-2026-150804) gets `AAK-MCP-GSDCORE-CVE-2026-150804-001`
  (CRITICAL): npm `@opengsd/gsd-core` from 1.7.0 below 1.25.0, read in the tarballs, and never
  npm's unscoped `gsd-core`, another project;
* BaaRai ARTEX's 44 records are left to the advisory feed, which after `aak update` reads the Go
  module they name, and DB-GPT's record (CVE-2026-151244) to its images through the package map's
  reviewed launch row;
* CountBot, vLLM, vanna's three, agent-orchestrator and the FastAPI LangGraph template are reported
  by nothing.

NVD's API records are saved unedited under tests/fixtures/nvd_cna, as the API returned them on
2026-12-15. The fixtures under tests/fixtures/cves/cve-2026-126021-* and cve-2026-150804-* are the
declarations each project's registry gives. Nothing here touches the network.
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
from agent_audit_kit.models import Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners import container_image_pins, mcp_cve_pins_2026_07
from agent_audit_kit.scanners.known_vulns import evidence_cves

HERE = Path(__file__).parent
REPO = HERE.parent
NVD_CNA = HERE / "fixtures" / "nvd_cna"
CVES = HERE / "fixtures" / "cves"
LEDGER = REPO / "CHANGELOG.cves.md"
NOW = datetime(2026, 12, 15, 6, 0, tzinfo=timezone.utc)

TOOLBOX, SGLANG, GSDCORE = "CVE-2026-115487", "CVE-2026-126021", "CVE-2026-150804"
COUNTBOT, VLLM, DBGPT = "CVE-2026-151902", "CVE-2026-151245", "CVE-2026-151244"
VANNA = ("CVE-2026-151170", "CVE-2026-151171", "CVE-2026-151238")
ORCHESTRATOR, TEMPLATE = "CVE-2026-150803", "CVE-2026-150812"
# ARTEX: CVE-2026-147688 (0.7.1 only, fixed in 0.7.2) and CVE-2026-151883 to CVE-2026-151929
# but four ids that are other projects' records.
ARTEX = ("CVE-2026-147688", *(f"CVE-2026-{n}" for n in range(151883, 151930)
                               if n not in (151897, 151902, 151903, 151905)))
ARTEX_072 = ("CVE-2026-147688", *(f"CVE-2026-{n}" for n in range(151883, 151908)
                                   if n not in (151897, 151902, 151903, 151905)))
NOT_REPORTED = (COUNTBOT, VLLM, *VANNA, ORCHESTRATOR, TEMPLATE)
RECORDS = (TOOLBOX, SGLANG, GSDCORE, DBGPT, *ARTEX, *NOT_REPORTED)

TOOLBOX_RULE = "AAK-MCP-TOOLBOX-CVE-2026-115487-001"
AUTHREQ_RULE = "AAK-MCP-TOOLBOX-AUTHREQ-001"
SGLANG_RULE = "AAK-SGLANG-CVE-2026-126021-001"
GSDCORE_RULE = "AAK-MCP-GSDCORE-CVE-2026-150804-001"
NEW_PINS = (TOOLBOX_RULE, SGLANG_RULE, GSDCORE_RULE)
KNOWN, KNOWN_LAUNCH = "AAK-KNOWN-VULN-001", "AAK-KNOWN-VULN-002"
ARTEX_MODULE = "github.com/Autumn-27/artex"
CAP_ENDING = "a lockfile entry keeps its line at any depth."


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


def _lines(root: Path, rule_id: str) -> list[tuple[str, int | None]]:
    return sorted((Path(f.file_path).as_posix(), f.line_number)
                  for f in run_scan(project_root=root, rules=[rule_id]).findings if f.rule_id == rule_id)


def _fires(root: Path, rule_id: str) -> bool:
    return bool(_lines(root, rule_id))


# ---- the saved records ----------------------------------------------------------------------


def test_the_artex_ids_are_the_44_records() -> None:
    assert len(ARTEX) == 44 and len(ARTEX_072) == 22 and len(RECORDS) == 55
    for cve in ARTEX:
        assert _text(cve).startswith("BaaRai ARTEX "), cve
    for cve in ARTEX_072:
        assert "0.7.2" in _text(cve) or cve == "CVE-2026-147688", cve


@pytest.mark.parametrize(("cve", "source", "published", "score"), [
    (TOOLBOX, "cve-coordination@google.com", "2026-12-14T18:19:39.930", None),
    (SGLANG, "9119a7d8-5eab-497f-8521-727c672e3725", "2026-12-14T18:19:43.833", None),
    (GSDCORE, "cna@vuldb.com", "2026-12-14T07:19:00.320", 9.9),
    (COUNTBOT, "disclosure@vulncheck.com", "2026-12-14T23:18:05.487", 7.5),
    (TEMPLATE, "cna@vuldb.com", "2026-12-14T08:17:41.890", 7.3),
    (DBGPT, "cna@vuldb.com", "2026-12-14T20:18:46.270", 6.5),
    (VLLM, "cna@vuldb.com", "2026-12-14T20:18:46.547", 6.5),
    (ORCHESTRATOR, "cna@vuldb.com", "2026-12-14T07:19:00.003", 6.3),
    (VANNA[2], "cna@vuldb.com", "2026-12-14T18:20:10.963", 6.3),
    (VANNA[0], "cna@vuldb.com", "2026-12-14T18:20:09.433", 4.3),
    (VANNA[1], "cna@vuldb.com", "2026-12-14T18:20:09.700", 4.3),
])
def test_the_saved_record(cve: str, source: str, published: str, score: float | None) -> None:
    record = _nvd(cve)["cve"]
    assert (record["id"], record["sourceIdentifier"], record["published"]) == (cve, source, published)
    cna = [m for m in record.get("metrics", {}).get("cvssMetricV31", []) if m["source"] == source]
    assert (cna[0]["cvssData"]["baseScore"] if cna else None) == score
    if score is not None:
        assert f"| {cve} | {score} |" in _section()


def test_the_scores_the_ledger_gives_where_the_cna_gave_no_cvss_3_1() -> None:
    (v40,) = _nvd(TOOLBOX)["cve"]["metrics"]["cvssMetricV40"]
    assert (v40["source"], v40["cvssData"]["baseScore"]) == ("cve-coordination@google.com", 9.5)
    assert f"| {TOOLBOX} | 9.5 (4.0) |" in _section()
    assert _nvd(SGLANG)["cve"]["metrics"] == {}
    assert f"| {SGLANG} | n/a |" in _section()
    scores = [m["cvssData"]["baseScore"] for cve in ARTEX for m in _nvd(cve)["cve"]["metrics"]["cvssMetricV31"]
              if m["source"] == "disclosure@vulncheck.com"]
    assert (min(scores), max(scores)) == (2.7, 9.8)
    assert f"| {', '.join(ARTEX)} | 2.7 to 9.8 |" in _section()


@pytest.mark.parametrize(("cve", "words"), [
    (TOOLBOX, ("0.26.0 through 1.14.0", "Authorized() method overrides", "UseClientOAuth is disabled")),
    (SGLANG, ("RIFE interpolator", "weights_only=False", "frame_interpolation_model_path")),
    (GSDCORE, ("up to 1.24.0", "createStateIO", "gsd-mcp-server", "path traversal")),
    (COUNTBOT, ("through 1.1.0", "RemoteAuthMiddleware", "/api/mcp/test")),
    (VLLM, ("up to 0.35.0", "fused_moe_int8_impl", "awaits acceptance")),
    (DBGPT, ("up to 0.8.3", "gpts_app.py", "app_code")),
    (VANNA[0], ("up to 2.0.2", "ToolRegistry/RunSqlTool", "no longer supported")),
    (VANNA[1], ("up to 2.0.2", "search_similar_usage", "no longer supported")),
    (VANNA[2], ("up to 2.0.2", "delete_by_id", "no longer supported")),
    (ORCHESTRATOR, ("up to 0.14.5", "isLoopbackOrigin", "0.14.6")),
    (TEMPLATE, ("docker-compose.yml", "JWT authentication", "hard-coded cryptographic key")),
    ("CVE-2026-147688", ("BaaRai ARTEX 0.7.1", "runHTTPTool")),
])
def test_what_each_record_says(cve: str, words: tuple[str, ...]) -> None:
    for word in words:
        assert word in _text(cve), (cve, word)


def test_the_records_cite_the_fixes_read() -> None:
    refs = {cve: [r["url"] for r in _nvd(cve)["cve"]["references"]] for cve in RECORDS}
    assert any(url.endswith("googleapis/mcp-toolbox/pull/4254") for url in refs[TOOLBOX])
    assert any(url.endswith("/pull/35653") for url in refs[SGLANG])
    assert any(url.endswith("/pull/42760") for url in refs[SGLANG])
    assert any(url.endswith("/releases/tag/v0.5.23") for url in refs[SGLANG])
    assert any("/commit/96844df6e5c5e9adab0d9ebd9605bc73e1c52b97" in url for url in refs[GSDCORE])
    assert any("github.com/open-gsd/gsd-core" in url for url in refs[GSDCORE])
    assert any(url.endswith("/releases/tag/v0.14.6") for url in refs[ORCHESTRATOR])


# ---- what `aak update` adds -----------------------------------------------------------------


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def test_nvd_maps_artex_to_its_go_module_and_db_gpt_to_its_images() -> None:
    package_map = nvd_feed.load_package_map()
    for cve in ARTEX:
        assert nvd_feed.record_packages(_nvd(cve), package_map) == [("Go", ARTEX_MODULE, "packageURL")], cve
        (entry,) = _entries(cve)
        assert entry["fixed"] == (["0.7.2"] if cve in ARTEX_072 else ["0.7.1"]), cve
    (dbgpt,) = _entries(DBGPT)
    assert (dbgpt["ecosystem"], dbgpt["versions"]) == ("launch", ["0.8.0", "0.8.1", "0.8.2", "0.8.3"])
    assert dbgpt["match"]["images"] == ["eosphorosai/dbgpt-openai", "eosphorosai/dbgpt"]


def test_nvd_names_no_package_for_the_others() -> None:
    package_map = nvd_feed.load_package_map()
    for cve in (TOOLBOX, SGLANG, GSDCORE, *NOT_REPORTED):
        assert nvd_feed.record_packages(_nvd(cve), package_map) == [], cve
        assert _entries(cve) == [], cve


def _update() -> None:
    collector = advisory_feed.Collector()
    collector.add_nvd([e for cve in (*ARTEX, DBGPT) for e in _entries(cve)], None)
    collector.write(now=NOW)


def _reported(root: Path, rule_id: str) -> set[str]:
    findings = run_scan(project_root=root, rules=[rule_id]).findings
    return {cve for f in findings if f.rule_id == rule_id for cve in evidence_cves(f.evidence)}


@pytest.mark.parametrize(("version", "count"), [("v0.6.0", 41), ("v0.7.0", 43), ("v0.7.1", 22), ("v0.7.2", 0)])
def test_after_aak_update_a_go_mod_requiring_artex_is_reported(tmp_path: Path, version: str, count: int) -> None:
    _update()
    root = _write(tmp_path / "p", "go.mod", f"module example.com/x\n\ngo 1.22\n\nrequire {ARTEX_MODULE} {version}\n")
    reported = _reported(root, KNOWN)
    assert len(reported) == count and reported <= set(ARTEX)
    if version == "v0.7.1":
        assert reported == set(ARTEX_072)


@pytest.mark.parametrize(("image", "tag", "named"), [
    ("eosphorosai/dbgpt-openai", "v0.8.3", True),
    ("eosphorosai/dbgpt", "v0.8.0", True),
    ("eosphorosai/dbgpt-openai", "latest", True),
    ("eosphorosai/dbgpt", "v0.7.5", False),
])
def test_after_aak_update_db_gpt_s_images_are_reported(tmp_path: Path, image: str, tag: str, named: bool) -> None:
    _update()
    root = _write(tmp_path / "p", "docker-compose.yml", f"services:\n  dbgpt:\n    image: {image}:{tag}\n")
    assert (DBGPT in _reported(root, KNOWN_LAUNCH)) is named


@pytest.mark.shipped_feeds
def test_the_bundled_feed_holds_none_of_them(tmp_path: Path) -> None:
    root = _write(tmp_path, "go.mod", f"module example.com/x\n\ngo 1.22\n\nrequire {ARTEX_MODULE} v0.7.0\n")
    assert not _reported(root, KNOWN) & set(RECORDS)


# ---- the two new pins -----------------------------------------------------------------------


@pytest.mark.parametrize(("rule_id", "cve", "severity", "title_start"), [
    (SGLANG_RULE, SGLANG, Severity.HIGH, "SGLang from 0.5.10 below 0.5.23: "),
    (GSDCORE_RULE, GSDCORE, Severity.CRITICAL, "gsd-core from 1.7.0 below 1.25.0: "),
    (TOOLBOX_RULE, TOOLBOX, Severity.CRITICAL, "MCP Toolbox"),
])
def test_the_rules(rule_id: str, cve: str, severity: Severity, title_start: str) -> None:
    rule = RULES[rule_id]
    assert rule.severity is severity
    # The Toolbox pin also names CVE-2026-158188, fixed in the same 1.15.0 (joined 2026-12-24).
    joined = ["CVE-2026-158188"] if rule_id == TOOLBOX_RULE else []
    assert rule.cve_references == [cve, *joined]
    assert rule.title.startswith(title_start)
    assert rule.limitations.endswith(CAP_ENDING)
    assert cve in rule.description


def test_the_pin_rows() -> None:
    rows = {pin.rule_id: pin for pin in mcp_cve_pins_2026_07._PINS if pin.rule_id in NEW_PINS}
    sglang, gsdcore, toolbox = rows[SGLANG_RULE], rows[GSDCORE_RULE], rows[TOOLBOX_RULE]
    assert (sglang.names, sglang.floor, sglang.introduced, sglang.requires_version, sglang.ecosystem) == (
        ("sglang",), (0, 5, 23), (0, 5, 10), True, "py")
    assert (gsdcore.names, gsdcore.floor, gsdcore.introduced, gsdcore.requires_version, gsdcore.ecosystem) == (
        ("@opengsd/gsd-core",), (1, 25, 0), (1, 7, 0), True, "js")
    assert (toolbox.names, toolbox.floor, toolbox.introduced, toolbox.requires_version, toolbox.ecosystem) == (
        ("@toolbox-sdk/server",), (1, 15, 0), (0, 26, 0), True, "js")


@pytest.mark.parametrize(("line", "reported"), [
    ("sglang==0.5.9", False),
    ("sglang==0.5.10rc0", True),
    ("sglang==0.5.10", True),
    ("sglang==0.5.22", True),
    ("sglang==0.5.23", False),
    ("sglang==1.0.0", False),
    ("sglang>=0.5.20,<0.6", True),
    ("sglang", False),
])
def test_sglang_versions(tmp_path: Path, line: str, reported: bool) -> None:
    assert _fires(_write(tmp_path, "requirements.txt", line + "\n"), SGLANG_RULE) is reported


def test_npm_has_no_sglang_row(tmp_path: Path) -> None:
    root = _write(tmp_path, "package.json", json.dumps({"dependencies": {"sglang": "0.5.22"}}))
    assert not _fires(root, SGLANG_RULE)


@pytest.mark.parametrize(("version", "reported"), [
    ("1.6.0", False), ("1.7.0", True), ("1.24.0", True), ("^1.20.0", True), ("1.25.0", False), ("latest", False),
])
def test_gsd_core_npm_versions(tmp_path: Path, version: str, reported: bool) -> None:
    root = _write(tmp_path, "package.json", json.dumps({"dependencies": {"@opengsd/gsd-core": version}}))
    assert _fires(root, GSDCORE_RULE) is reported


@pytest.mark.parametrize("args", [
    ["-y", "-p", "@opengsd/gsd-core@1.24.0", "gsd-mcp-server"],
    ["-y", "@opengsd/gsd-core@1.24.0"],
])
def test_a_gsd_core_launch_is_reported(tmp_path: Path, args: list[str]) -> None:
    config = {"mcpServers": {"gsd": {"command": "npx", "args": args}}}
    assert _fires(_write(tmp_path, ".mcp.json", json.dumps(config)), GSDCORE_RULE)


def test_the_unscoped_gsd_core_is_another_project(tmp_path: Path) -> None:
    root = _write(tmp_path, "package.json", json.dumps({"dependencies": {"gsd-core": "1.24.0"}}))
    assert not _fires(root, GSDCORE_RULE)
    assert "gsd-core" not in {n for pin in mcp_cve_pins_2026_07._PINS for n in pin.names}


@pytest.mark.parametrize(("folder", "rule_id", "vulnerable"), [
    ("cve-2026-126021-sglang", SGLANG_RULE, [("requirements.txt", 3)]),
    ("cve-2026-150804-gsd-core", GSDCORE_RULE, [(".mcp.json", 5), ("package.json", 5)]),
])
def test_the_cve_fixtures(folder: str, rule_id: str, vulnerable: list[tuple[str, int]]) -> None:
    assert _lines(CVES / folder / "vulnerable", rule_id) == vulnerable
    assert _lines(CVES / folder / "negative", rule_id) == []


# ---- the records with no pin ----------------------------------------------------------------


def test_no_rule_names_the_records_with_no_pin() -> None:
    for cve in (DBGPT, *ARTEX, *NOT_REPORTED):
        assert not [r for r in RULES.values() if cve in r.cve_references], cve


def test_no_pin_or_image_row_names_their_packages() -> None:
    names = {n for pin in mcp_cve_pins_2026_07._PINS for n in pin.names}
    assert not names & {"countbot", "vanna", "agent-orchestrator", "artex", "fastapi-langgraph"}
    # ARTEX's image got a row on 31 December, for later records than these.
    assert not {cve for p in container_image_pins._PINS if "artex" in p.image for cve in p.cves} & set(ARTEX)


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1215", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # measures the dedup, not the cap
    return module


def _dry_run(w: Any, ledger: Path, state: Path) -> list[str]:
    """NVD's keyword feed and its package source serve the 55 saved records. No issue is read
    (`owner_repo=None`): the ledger alone decides."""
    records = [_nvd(cve) for cve in RECORDS]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: records,
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": records}]),
    )
    return sorted(entry["id"] for entry in found)


_HEADING = re.compile(r"\n## 2026-12-15 \((?:unreleased|v\d+\.\d+\.\d+)\): 55 records")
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


def test_without_this_section_the_watcher_files_eleven(tmp_path: Path) -> None:
    (tmp_path / "ledger.md").write_text(_without_section(), encoding="utf-8")
    filed = _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json")
    assert filed == sorted([TOOLBOX, GSDCORE, TEMPLATE, COUNTBOT, "CVE-2026-151891", "CVE-2026-151901",
                            "CVE-2026-151913", "CVE-2026-151921", "CVE-2026-151922", "CVE-2026-151926",
                            "CVE-2026-151927"])
    w = _watcher()
    for cve in sorted(set(RECORDS) - set(filed)):
        assert not w.is_relevant(_text(cve)), cve


# ---- the ledger -----------------------------------------------------------------------------


def _rows() -> dict[str, str]:
    return {line.split(" | ")[0][2:]: line for line in _section().splitlines() if line.startswith("| CVE-")}


def test_one_row_per_record_by_score_artex_s_44_sharing_one() -> None:
    rows = _rows()
    assert list(rows) == [GSDCORE, TOOLBOX, ", ".join(ARTEX), COUNTBOT, TEMPLATE, DBGPT, VLLM, ORCHESTRATOR,
                          VANNA[2], VANNA[0], VANNA[1], SGLANG]
    for row in rows.values():
        assert row.rstrip().endswith("| not filed |"), row


def test_the_rows_state_the_rulings() -> None:
    rows = _rows()
    assert f"**New pin** `{GSDCORE_RULE}` (CRITICAL)" in rows[GSDCORE]
    assert f"**New pin** `{SGLANG_RULE}` (HIGH)" in rows[SGLANG]
    assert f"**New pin** `{TOOLBOX_RULE}` (CRITICAL)" in rows[TOOLBOX]
    assert f"**new rule** `{AUTHREQ_RULE}`" in rows[TOOLBOX]
    assert "**Advisory feed, after `aak update`**" in rows[", ".join(ARTEX)]
    assert "**Advisory feed, after `aak update`**" in rows[DBGPT]
    for cve in NOT_REPORTED:
        assert "**Not reported**" in rows[cve] and "No pin" in rows[cve], cve
    for row in rows.values():
        assert "out of scope" not in row.lower(), row


def test_the_headings() -> None:
    headings = [line for line in _section().splitlines() if line.startswith("### ")]
    assert headings == [
        f"### {TOOLBOX} (not filed): pinned by a new rule, beside a new rule on the tool files",
        f"### {SGLANG} (not filed): pinned by a new rule",
        f"### {GSDCORE} (not filed): pinned by a new rule",
        "### 44 BaaRai ARTEX records (not filed): left to the advisory feed",
        f"### {DBGPT} (not filed): left to the advisory feed",
        f"### {COUNTBOT} (not filed): not reported",
        f"### {VLLM} (not filed): not reported",
        f"### {VANNA[0]}, {VANNA[1]} and {VANNA[2]} (not filed): not reported",
        f"### {ORCHESTRATOR} (not filed): not reported",
        f"### {TEMPLATE} (not filed): not reported",
    ]


def test_the_title_counts_the_outcomes() -> None:
    assert _LABEL.sub("(LABEL)", _section().splitlines()[1], count=1) == (
        "## 2026-12-15 (LABEL): 55 records the watcher has not filed, 3 pinned by new rules, 45 left to the "
        "advisory feed, 7 not reported, 4 new rules")


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    """Any id the ledger names is never filed: the 55 alone, so neither vLLM record already in
    the advisory feed nor an earlier ARTEX record is named."""
    assert set(_IDS.findall(_section())) == set(RECORDS)
    for rule_id in ("AAK-MCP-TOOLBOX-CVE-2026-102242-001", "AAK-MCP-TOOLBOX-CVE-2026-93328-001"):
        assert rule_id not in _section(), rule_id


def test_the_section_states_what_was_read() -> None:
    section = " ".join(_section().split())
    for text in ("0.5.9 has no `rife_interpolator.py`; 0.5.10rc0 adds it with `weights_only=False`",
                 "0.5.23 and 1.0.0 pass `weights_only=True`",
                 "1.6.0 has no `gsd-mcp-server`; 1.7.0 adds it",
                 "1.25.0 rejects a path resolving outside `<cwd>/.planning` (`STATE_PATH_REJECTED`)",
                 "git+https://github.com/open-gsd/gsd-core.git",
                 "npm's unscoped `gsd-core` is another project's single 0.0.1 release",
                 "43 of the records at v0.7.0, 22 at v0.7.1 and none at v0.7.2",
                 "an image row is a follow-up",
                 "held for the records they disposed, all fixed in 0.7.0",
                 "both images at v0.8.0 to v0.8.3 and at `latest`",
                 "The repository is archived",
                 "the fix, PR 68558, was not merged",
                 "without it it files eleven"):
        assert text.lower() in section.lower(), text
    for cve in (TOOLBOX, SGLANG, GSDCORE, COUNTBOT, VLLM, ORCHESTRATOR, TEMPLATE):
        start = section.index(f"### {cve} ")
        end = section.index("### ", start + 4) if "### " in section[start + 4:] else len(section)
        assert "`aak update` adds nothing for it" in section[start:end], cve


def test_the_section_sits_at_the_top_of_the_ledger() -> None:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    assert all(m.group(1) >= "2026-12-15" for m in _DATED.finditer(text) if m.start() < match.start())
    assert match.start() < text.index("\n## 2026-12-14 ")


def _latency() -> Any:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1215", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_latency_page_reads_all_55_as_shipped_on_2026_12_15() -> None:
    shipped, out_of_scope = _latency().parse_ledger(LEDGER.read_text(encoding="utf-8"))
    page = (REPO / "docs" / "cve-latency.md").read_text(encoding="utf-8")
    for cve in RECORDS:
        assert shipped[cve][0] == date(2026, 12, 15) and cve not in out_of_scope, cve
        assert len([line for line in page.splitlines() if line.startswith(f"| {cve} |")]) == 1, cve


def test_the_published_date_comes_from_the_saved_record() -> None:
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    for cve in RECORDS:
        assert published[cve] == _nvd(cve)["cve"]["published"], cve


def _changelog_lines() -> list[str]:
    """This batch's lines, under whatever release label they sit, above 0.7.6's."""
    text = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    return text[:text.index("## [0.7.6]")].splitlines()


def test_the_changelog_names_the_new_rules_and_the_rest() -> None:
    lines = _changelog_lines()
    (pins,) = [line for line in lines if SGLANG_RULE in line]
    assert GSDCORE_RULE in pins and pins.endswith("(#1454)")
    (rest,) = [line for line in lines if COUNTBOT in line]
    for cve in (DBGPT, VLLM, *VANNA, ORCHESTRATOR, TEMPLATE, "CVE-2026-147688", "CVE-2026-151883", "CVE-2026-151929"):
        assert cve in rest, cve
    assert rest.endswith("(#1454)")
    (toolbox,) = [line for line in lines if line.startswith(f"- {TOOLBOX_RULE} (CRITICAL)")]
    assert toolbox.endswith("(#1454)")
