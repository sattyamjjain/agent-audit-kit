"""2026-12-19: the 13 records the 19 Dec work order names, all published on 18 December; the
watcher has filed none of them.

Agenta's, MemPalace's and Sandcastle's get pins (Agenta's image pin and the placeholder-key rule
are measured in tests/test_placeholder_key.py). llama.cpp's, LlamaFactory's, OpenPanel's and
deepseek-harness's are reported by nothing; two JetBrains IDEs, an HCL VS Code extension, the
LobsterAI desktop app, a ComfyUI custom node and Vertex AI are out of scope.

NVD's API records are saved unedited under tests/fixtures/nvd_cna, as the API returned them on
2026-12-19. Nothing here touches the network.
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
from agent_audit_kit.rules.fixable import PIN_TABLE_FIXABLE
from agent_audit_kit.scanners import mcp_cve_pins_2026_07
from agent_audit_kit.scanners.known_vulns import evidence_cves

HERE = Path(__file__).parent
REPO = HERE.parent
NVD_CNA = HERE / "fixtures" / "nvd_cna"
CVES = HERE / "fixtures" / "cves"
LEDGER = REPO / "CHANGELOG.cves.md"
NOW = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)
KNOWN = "AAK-KNOWN-VULN-001"
AGENTA_RULE = "AAK-AGENTA-CVE-2026-155908-001"
PLACEHOLDER_RULE = "AAK-AUTH-PLACEHOLDER-KEY-001"
MEMPALACE_RULE = "AAK-MCP-MEMPALACE-CVE-2026-155676-001"
SANDCASTLE_RULE = "AAK-SANDCASTLE-CVE-2026-155656-001"

AGENTA, MEMPALACE, SANDCASTLE = "CVE-2026-155908", "CVE-2026-155676", "CVE-2026-155656"
LLAMACPP, LLAMAFACTORY, OPENPANEL, DEEPSEEK = (
    "CVE-2026-155920", "CVE-2026-155266", "CVE-2026-155637", "CVE-2026-155214")
INTELLIJ, COMFY, DATAGRIP, HCL, LOBSTER, VERTEX = (
    "CVE-2026-152692", "CVE-2026-155917", "CVE-2026-154229", "CVE-2026-103143", "CVE-2026-155663",
    "CVE-2026-137925")
PINNED = (AGENTA, MEMPALACE, SANDCASTLE)
NOT_REPORTED = (LLAMACPP, LLAMAFACTORY, OPENPANEL, DEEPSEEK)
OUT_OF_SCOPE = (INTELLIJ, COMFY, DATAGRIP, HCL, LOBSTER, VERTEX)
RECORDS = (*PINNED, *NOT_REPORTED, *OUT_OF_SCOPE)
# The advisories the records cite; naming them in the section keeps the watcher from filing them.
ADVISORIES = {"GHSA-8vcf-qp96-h3cw", "GHSA-q7rp-3gf7-6524", "GHSA-qcmh-wf7m-xj7x"}


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _text(cve: str) -> str:
    (text,) = [d["value"] for d in _nvd(cve)["cve"]["descriptions"] if d["lang"] == "en"]
    return " ".join(text.split())


# ---- the saved records ----------------------------------------------------------------------


def test_every_record_is_saved_and_published_on_18_december() -> None:
    assert len(RECORDS) == len(set(RECORDS)) == 13
    for cve in RECORDS:
        record = _nvd(cve)["cve"]
        assert record["id"] == cve and record["published"][:10] == "2026-12-18", cve


@pytest.mark.parametrize(("cve", "words"), [
    (AGENTA, ("Agenta before 0.133.2", "AGENTA_AUTH_KEY is unset or left as 'replace-me'",
              "/api/admin/ routes")),
    (MEMPALACE, ("MemPalace 3.5.0 through 3.12.0", "loopback HTTP MCP server", "without a bearer token",
                 "mempalace_mine")),
    (SANDCASTLE, ("Sandcastle before 0.20.0", "session capture", "../ sequences")),
    (LLAMACPP, ("llama.cpp b12658 through b13467", "deserialize_tensor()", "ggml-rpc-server")),
    (LLAMAFACTORY, ("hiyouga/llamafactory deserializes pickle objects insecurely",)),
    (OPENPANEL, ("OpenPanel 2.3.0 before 3.0.0", "__titler agent")),
    (DEEPSEEK, ("deepseek-harness up to 0.3.0-rc.3", "packages/sandbox/sandbox-local/src/profiles.ts",
                "link following")),
    (INTELLIJ, ("IntelliJ Platform before 2026.1.5.3, 2026.2.7, 2026.3.2", "MCP server debugger tools")),
    (DATAGRIP, ("DataGrip before 2026.3.2", "MCP connection editing tool")),
    (HCL, ("HCL AppScan MCP VSCode Extension",)),
    (LOBSTER, ("LobsterAI 2026.3.30 before 2026.10.13", "loopback OpenClaw token proxy")),
    (COMFY, ("ComfyUI-Easy-Use 1.3.6 through 1.4.2", "evaluate_formula()")),
    (VERTEX, ("Google Cloud Vertex AI prior to 2026-11-09", "no customer action is needed")),
])
def test_what_each_record_says(cve: str, words: tuple[str, ...]) -> None:
    for word in words:
        assert word in _text(cve), (cve, word)


def test_the_vertex_record_is_tagged_hosted_and_the_ide_records_name_products_not_packages() -> None:
    tags = [t for entry in _nvd(VERTEX)["cve"].get("cveTags", []) for t in entry["tags"]]
    assert tags == ["exclusively-hosted-service"]
    named = {}
    for cve in (INTELLIJ, DATAGRIP, HCL):
        record = _nvd(cve)["cve"]
        assert "configurations" not in record and "pkg:" not in json.dumps(record), cve
        assert "collectionURL" not in json.dumps(record["affected"]), cve
        ((product,),) = [[d["product"] for d in a["affectedData"]] for a in record["affected"]]
        named[cve] = (product, [v.get("lessThan", v["version"]) for a in record["affected"]
                                for d in a["affectedData"] for v in d["versions"]])
    assert named == {
        INTELLIJ: ("IntelliJ Platform", ["2026.1.5.3", "2026.2.7", "2026.3.2"]),
        DATAGRIP: ("DataGrip", ["2026.3.2"]),
        HCL: ("HCL AppScan VS Code MCP Extension", ["Version 1.0.0"]),
    }


def _cell(cve: str) -> str:
    metrics = _nvd(cve)["cve"].get("metrics", {})
    v31 = metrics.get("cvssMetricV31") or []
    return f"{v31[0]['cvssData']['baseScore']:.1f}" if v31 else "n/a"


def test_each_row_gives_the_record_s_score() -> None:
    rows = _rows()
    for cve in RECORDS:
        assert f"| {cve} | {_cell(cve)} |" in rows[cve], cve
    assert _cell(VERTEX) == "n/a" and "cvssMetricV40" in _nvd(VERTEX)["cve"]["metrics"]


# ---- the pins -------------------------------------------------------------------------------


def _fires(tmp_path: Path, rule: str, name: str, text: str) -> bool:
    (tmp_path / name).write_text(text, encoding="utf-8")
    return any(f.rule_id == rule for f in run_scan(project_root=tmp_path, rules=[rule]).findings)


def _package_json(name: str, version: str) -> str:
    return json.dumps({"name": "x", "private": True, "dependencies": {name: version}}, indent=2)


@pytest.mark.parametrize(("line", "fires"), [
    ("mempalace==3.4.1\n", False), ("mempalace==3.5.0\n", True), ("mempalace==3.7.0\n", True),
    ("mempalace==3.12.0\n", True), ("mempalace\n", True), ("mempalace>=3.0\n", True),
    ("mempalace<3.5\n", False),
])
def test_mempalace_from_3_5_0_with_no_fixed_release(tmp_path: Path, line: str, fires: bool) -> None:
    assert _fires(tmp_path, MEMPALACE_RULE, "requirements.txt", line) is fires


def test_mempalace_through_a_uvx_launch_and_never_on_npm(tmp_path: Path) -> None:
    launch = {"mcpServers": {"memory": {"command": "uvx", "args": ["mempalace@3.6.0", "serve"]}}}
    assert _fires(tmp_path, MEMPALACE_RULE, ".mcp.json", json.dumps(launch, indent=2))
    (tmp_path / ".mcp.json").unlink()
    assert not _fires(tmp_path, MEMPALACE_RULE, "package.json", _package_json("mempalace", "3.12.0"))


@pytest.mark.parametrize(("version", "fires"), [
    ("0.6.0", False), ("0.7.0", True), ("0.19.0", True), ("^0.19.0", True), ("0.20.0", False),
    ("1.0.0-v1-next.20261104133330", False), ("latest", False),
])
def test_sandcastle_from_0_7_0_below_0_20_0(tmp_path: Path, version: str, fires: bool) -> None:
    assert _fires(tmp_path, SANDCASTLE_RULE, "package.json", _package_json("@ai-hero/sandcastle", version)) is fires


def test_sandcastle_is_read_on_npm_under_its_scope_only(tmp_path: Path) -> None:
    assert not _fires(tmp_path, SANDCASTLE_RULE, "package.json", _package_json("sandcastle", "0.19.0"))
    (tmp_path / "package.json").unlink()
    assert not _fires(tmp_path, SANDCASTLE_RULE, "requirements.txt", "sandcastle==0.19.0\n")


def test_the_pin_rows() -> None:
    rows: dict[str, list[Any]] = {}
    for pin in mcp_cve_pins_2026_07._PINS:
        rows.setdefault(pin.rule_id, []).append(pin)
    assert [(p.names, p.ecosystem, p.floor, p.introduced, p.no_release) for p in rows[MEMPALACE_RULE]] == [
        (("mempalace",), "py", (3, 12, 1), (3, 5, 0), True)]
    assert [(p.names, p.ecosystem, p.floor, p.introduced, p.requires_version, p.no_release)
            for p in rows[SANDCASTLE_RULE]] == [
        (("@ai-hero/sandcastle",), "js", (0, 20, 0), (0, 7, 0), True, False)]


@pytest.mark.parametrize(("folder", "rule"), [
    ("cve-2026-155676-mempalace", MEMPALACE_RULE), ("cve-2026-155656-sandcastle", SANDCASTLE_RULE),
    ("cve-2026-155908-agenta", AGENTA_RULE),
])
def test_the_fixtures(folder: str, rule: str) -> None:
    for side, fires in (("vulnerable", True), ("negative", False)):
        findings = run_scan(project_root=CVES / folder / side, rules=[rule]).findings
        assert any(f.rule_id == rule for f in findings) is fires, (folder, side)


def test_the_rules_name_their_records_and_aak_fix_raises_only_the_one_with_a_fix() -> None:
    assert RULES[AGENTA_RULE].cve_references == [AGENTA]
    # mcp-memory-service's compose record joined the placeholder rule on 2026-12-22
    # (tests/test_cve_batch_2026_12_22_memservice.py).
    assert RULES[PLACEHOLDER_RULE].cve_references == [AGENTA, "CVE-2026-157278"]
    assert RULES[MEMPALACE_RULE].cve_references == [MEMPALACE]
    assert RULES[SANDCASTLE_RULE].cve_references == [SANDCASTLE]
    assert [RULES[r].severity for r in (AGENTA_RULE, PLACEHOLDER_RULE, MEMPALACE_RULE, SANDCASTLE_RULE)] == [
        Severity.CRITICAL, Severity.CRITICAL, Severity.MEDIUM, Severity.LOW]
    assert SANDCASTLE_RULE in PIN_TABLE_FIXABLE and MEMPALACE_RULE not in PIN_TABLE_FIXABLE


# ---- what `aak update` adds -----------------------------------------------------------------


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def test_what_nvd_maps() -> None:
    package_map = nvd_feed.load_package_map()
    assert nvd_feed.record_packages(_nvd(MEMPALACE), package_map) == [("PyPI", "mempalace", "packageURL")]
    assert nvd_feed.record_packages(_nvd(SANDCASTLE), package_map) == [
        ("npm", "@ai-hero/sandcastle", "packageURL")]
    assert [e["ranges"] for e in _entries(MEMPALACE)] == [[{"introduced": "3.5.0", "last_affected": "3.12.0"}]]
    assert [e["ranges"] for e in _entries(SANDCASTLE)] == [[{"introduced": "0", "fixed": "0.20.0"}]]
    for cve in (AGENTA, *NOT_REPORTED, *OUT_OF_SCOPE):
        assert nvd_feed.record_packages(_nvd(cve), package_map) == [] and _entries(cve) == [], cve


def _feed_with_the_records() -> None:
    """The cached feed `aak update` writes from these records (HOME is per test)."""
    collector = advisory_feed.Collector()
    collector.add_nvd([e for cve in RECORDS for e in _entries(cve)], None)
    collector.write(now=NOW)


def _known(root: Path) -> dict[str, set[str]]:
    """Each CVE AAK-KNOWN-VULN-001 names in a scan of `root`, with the severities it names it at."""
    named: dict[str, set[str]] = {}
    for f in run_scan(project_root=root).findings:
        if f.rule_id == KNOWN:
            for cve in evidence_cves(f.evidence):
                named.setdefault(cve, set()).add(f.severity.value)
    return named


@pytest.mark.parametrize(("name", "text", "cves"), [
    ("package.json", _package_json("@ai-hero/sandcastle", "0.6.0"), {SANDCASTLE: {"low"}}),  # NVD: 3.8
    ("package.json", _package_json("@ai-hero/sandcastle", "0.19.0"), {}),
    ("package.json", _package_json("@ai-hero/sandcastle", "0.20.0"), {}),
    ("requirements.txt", "mempalace==3.4.1\n", {}),
    ("requirements.txt", "mempalace==3.12.0\n", {}),
])
def test_after_aak_update_the_feed_reports_what_no_rule_does(
        tmp_path: Path, name: str, text: str, cves: dict[str, set[str]]) -> None:
    """The feed stands down where a pin reports the record on the same line, at or above its level."""
    _feed_with_the_records()
    (tmp_path / name).write_text(text, encoding="utf-8")
    assert {k: v for k, v in _known(tmp_path).items() if k in RECORDS} == cves


def test_after_aak_update_the_pins_still_report(tmp_path: Path) -> None:
    _feed_with_the_records()
    (tmp_path / "requirements.txt").write_text("mempalace==3.12.0\n", encoding="utf-8")
    (tmp_path / "package.json").write_text(_package_json("@ai-hero/sandcastle", "0.19.0"), encoding="utf-8")
    ids = {f.rule_id for f in run_scan(project_root=tmp_path).findings}
    assert {MEMPALACE_RULE, SANDCASTLE_RULE} <= ids


def test_no_rule_names_the_records_not_reported_or_out_of_scope() -> None:
    for cve in (*NOT_REPORTED, *OUT_OF_SCOPE):
        assert not [r for r in RULES.values() if cve in r.cve_references], cve


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1219", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # measures the dedup, not the cap
    return module


def _dry_run(w: Any, ledger: Path, state: Path) -> list[str]:
    records = [_nvd(cve) for cve in RECORDS]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: records,
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": records}]),
    )
    return sorted(entry["id"] for entry in found)


# The first section of the day: `(unreleased)` until the release cut writes `(v<version>)`.
_HEADING = re.compile(r"\n## 2026-12-19 \((?:unreleased|v\d+\.\d+\.\d+)\): 13 records")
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
    (tmp_path / "ledger.md").write_text(_without_section(), encoding="utf-8")
    filed = _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json")
    assert filed and set(filed) <= set(RECORDS)
    assert {MEMPALACE, SANDCASTLE} <= set(filed)
    w = _watcher()
    for cve in sorted(set(RECORDS) - set(filed)):
        assert not w.is_relevant(_text(cve)), cve


# ---- the ledger -----------------------------------------------------------------------------


def _rows() -> dict[str, str]:
    return {line.split(" | ")[0][2:]: line for line in _section().splitlines() if line.startswith("| CVE-")}


def test_one_row_per_record_by_score_with_no_score_last() -> None:
    rows = _rows()
    assert sorted(rows) == sorted(RECORDS)
    cells = [row.split(" | ")[1] for row in rows.values()]
    scores = [float(c) for c in cells if c != "n/a"]
    assert scores == sorted(scores, reverse=True) and cells[-1] == "n/a"
    for cve, row in rows.items():
        assert row.rstrip().endswith("| not filed |"), row
        assert ("out of scope" in row.lower()) is (cve in OUT_OF_SCOPE), cve
    for cve in NOT_REPORTED:
        assert "**Not reported**" in rows[cve], cve
    assert f"**New image pin** `{AGENTA_RULE}` (CRITICAL)" in rows[AGENTA]
    assert f"**New rule** `{PLACEHOLDER_RULE}` (CRITICAL)" in rows[AGENTA]
    assert f"**New pin** `{MEMPALACE_RULE}` (MEDIUM)" in rows[MEMPALACE]
    assert f"**New pin** `{SANDCASTLE_RULE}` (LOW)" in rows[SANDCASTLE]


def test_the_headings_and_title() -> None:
    headings = [line for line in _section().splitlines() if line.startswith("### ")]
    assert headings == [
        f"### {AGENTA}, {MEMPALACE} and {SANDCASTLE} (not filed): pinned by new rules",
        f"### {LLAMACPP}, {LLAMAFACTORY}, {OPENPANEL} and {DEEPSEEK} (not filed): not reported",
        f"### {INTELLIJ}, {COMFY}, {DATAGRIP}, {HCL}, {LOBSTER} and {VERTEX} (not filed): out of scope",
    ]
    assert _LABEL.sub("(LABEL)", _section().splitlines()[1], count=1) == (
        "## 2026-12-19 (LABEL): 13 records the watcher has not filed, 3 pinned by new rules, 4 not "
        "reported, 6 out of scope, 4 new rules")


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    """Precedents are cited by product and date: an id here would track that record too, and its own
    batch test, which drops its section to see the watcher file it, would then find nothing."""
    assert set(_IDS.findall(_section())) == set(RECORDS) | ADVISORIES


def test_the_section_states_what_was_read() -> None:
    section = " ".join(_section().split())
    for text in ("its CNA data names 1.0.0 as a product version with no package",
                 "v0.49.0's example env files ship `AGENTA_AUTH_KEY=replace-me`",
                 "v0.78.0 adds the `or \"replace-me\"` fallback",
                 "3.4.1 has no HTTP server, 3.5.0 adds it",
                 "0.6.0 captures no session, 0.7.0 adds `captureToHost`",
                 "`1.0.0-v1-next.*` pre-releases fold into 1.0.0",
                 "for Sandcastle it also reports the releases below 0.7.0",
                 "GitHub's global advisory API answered 404 for both repository advisories",
                 "a pin must not claim a package its record does not name",
                 "Nothing reports any of them, after `aak update` included, measured",
                 "AAK reads no `.idea/` run configuration or data source file",
                 "Projects installed only by `git clone` are out of scope",
                 "Hosted services are out of scope",
                 "filed CVE-2026-155656 and CVE-2026-155676 and no older record",
                 "with this section it files none"):
        assert text in section, text


def test_the_section_sits_at_the_top_of_the_ledger() -> None:
    text, start, _end = _bounds()
    assert all(m.group(1) >= "2026-12-19" for m in _DATED.finditer(text) if m.start() < start)


def _latency() -> Any:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1219", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_latency_page_reads_six_out_of_scope_and_the_rest_as_shipped() -> None:
    shipped, out_of_scope = _latency().parse_ledger(LEDGER.read_text(encoding="utf-8"))
    for cve in OUT_OF_SCOPE:
        assert cve in out_of_scope and cve not in shipped, cve
    for cve in (*PINNED, *NOT_REPORTED):
        assert shipped[cve][0] == date(2026, 12, 19) and cve not in out_of_scope, cve


def test_the_published_date_comes_from_the_saved_record() -> None:
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    for cve in RECORDS:
        assert published[cve] == _nvd(cve)["cve"]["published"], cve
