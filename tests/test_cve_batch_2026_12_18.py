"""2026-12-18: the 15 records the 18 Dec work order names, published on 17 and 18 December; the
watcher has filed none of them.

Agentica's, Apache IoTDB MCP Server's, Strands Shell's two and @agent-infra/mcp-server-filesystem's
get pins. Tapflow's is left to the advisory feed; Photofield's, LiteLLM's, n8n's and Prowler's are
reported by nothing; Prism Coder's bridge and Loom for AWS ship only from their repositories and
three Microsoft 365 Copilot records are for a hosted service, all out of scope.

NVD's API records are saved unedited under tests/fixtures/nvd_cna, as the API returned them on
2026-12-18. Nothing here touches the network.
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
NOW = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
KNOWN = "AAK-KNOWN-VULN-001"
AGENTICA_RULE = "AAK-AGENTICA-CVE-2026-154724-001"
IOTDB_RULE = "AAK-MCP-IOTDB-CVE-2026-154815-001"
STRANDS_RULE = "AAK-MCP-STRANDS-SHELL-CVE-2026-150292-001"
FS_RULE = "AAK-MCP-AGENTINFRA-FS-CVE-2026-150238-001"
OLD_IOTDB_RULE = "AAK-MCP-IOTDB-CVE-2026-135747-001"

AGENTICA, PRISM, IOTDB, STRANDS_CRED, STRANDS_ALLOW, FS = (
    "CVE-2026-154724", "CVE-2026-97392", "CVE-2026-154815", "CVE-2026-150292", "CVE-2026-150370",
    "CVE-2026-150238")
PHOTOFIELD, TAPFLOW, LITELLM, N8N, LOOM, PROWLER = (
    "CVE-2026-155162", "CVE-2026-150240", "CVE-2026-154864", "CVE-2026-154425", "CVE-2026-152994",
    "CVE-2026-155368")
M365 = ("CVE-2026-124115", "CVE-2026-124132", "CVE-2026-125457")
RECORDS = (AGENTICA, PRISM, IOTDB, STRANDS_CRED, STRANDS_ALLOW, FS, PHOTOFIELD, TAPFLOW, LITELLM, N8N, LOOM,
           PROWLER, *M365)
PINNED = (AGENTICA, IOTDB, STRANDS_CRED, STRANDS_ALLOW, FS)
FEED = (TAPFLOW,)
NOT_REPORTED = (PHOTOFIELD, LITELLM, N8N, PROWLER)
OUT_OF_SCOPE = (PRISM, LOOM, *M365)
# The advisories the records cite; naming them in the section keeps the watcher from filing them.
ADVISORIES = {"GHSA-g3wf-5xg2-c4vh", "GHSA-gwhr-hppq-927q", "GHSA-7fg9-q5rq-h8hj", "GHSA-fg26-6ccc-xpr9",
              "GHSA-4ffg-rjg4-5gp8"}


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _text(cve: str) -> str:
    (text,) = [d["value"] for d in _nvd(cve)["cve"]["descriptions"] if d["lang"] == "en"]
    return " ".join(text.split())


# ---- the saved records ----------------------------------------------------------------------


def test_every_record_is_saved_and_published_on_17_or_18_december() -> None:
    assert len(RECORDS) == len(set(RECORDS)) == 15
    assert sorted((*PINNED, *FEED, *NOT_REPORTED, *OUT_OF_SCOPE)) == sorted(RECORDS)
    for cve in RECORDS:
        record = _nvd(cve)["cve"]
        assert record["id"] == cve and record["published"][:10] in ("2026-12-17", "2026-12-18"), cve


@pytest.mark.parametrize(("cve", "words"), [
    (AGENTICA, ("Agentica before 1.6.6", "nested git repository with core.fsmonitor set", "host git status")),
    (PRISM, ("Prior to version 19.2.5", "HTTP bridge", "internal MCP gateway without authentication")),
    (IOTDB, ("Apache IoTDB MCP Server", "from 0.3.0 before 0.4.0")),
    (STRANDS_CRED, ("Strands Shell before 0.7.2", "credential scope check", "path-scoped credential")),
    (STRANDS_ALLOW, ("Strands Shell before 0.7.2", "URL allowlist check", "path-scoped allowlist entry")),
    (FS, ("through 1.2.29", "validatePath()", "String.prototype.startsWith()", "read_file")),
    (PHOTOFIELD, ("0.25.0 before 0.25.2", "internal/mcp/mcp.go", "Host headers")),
    (TAPFLOW, ("prior to 0.35.0", "AdbWrapper.ts", "MCP client holding a device session")),
    (LITELLM, ("up to 1.114.0", "Assistants API endpoint", "did not respond")),
    (N8N, ("up to 3.6.5", "workflow-reviews.ee", "awaits acceptance")),
    (LOOM, ("Loom for AWS before version 1.10.6",)),
    (PROWLER, ("5.8.0 through 5.55.0", "Lighthouse AI viewsets", "decrypted LLM API keys")),
])
def test_what_each_record_says(cve: str, words: tuple[str, ...]) -> None:
    for word in words:
        assert word in _text(cve), (cve, word)


def test_the_m365_records_are_tagged_hosted() -> None:
    for cve in M365:
        tags = [t for entry in _nvd(cve)["cve"].get("cveTags", []) for t in entry["tags"]]
        assert tags == ["exclusively-hosted-service"], cve


def _cell(cve: str) -> str:
    metrics = _nvd(cve)["cve"].get("metrics", {})
    v31 = metrics.get("cvssMetricV31") or []
    return f"{v31[0]['cvssData']['baseScore']:.1f}" if v31 else "n/a"


def test_each_row_gives_the_record_s_score() -> None:
    rows = _rows()
    for cve in RECORDS:
        assert f"| {cve} | {_cell(cve)} |" in rows[cve], cve
    assert _cell(IOTDB) == "n/a" and "cvssMetricV40" not in _nvd(IOTDB)["cve"].get("metrics", {})


# ---- the pins -------------------------------------------------------------------------------


def _fires(tmp_path: Path, rule: str, name: str, text: str) -> bool:
    (tmp_path / name).write_text(text, encoding="utf-8")
    return any(f.rule_id == rule for f in run_scan(project_root=tmp_path, rules=[rule]).findings)


def _package_json(name: str, version: str) -> str:
    return json.dumps({"name": "x", "private": True, "dependencies": {name: version}}, indent=2)


@pytest.mark.parametrize(("version", "fires"), [
    ("0.2.0", False), ("0.3.0", True), ("0.4.0", False),
])
def test_iotdb_from_0_3_0_below_0_4_0(tmp_path: Path, version: str, fires: bool) -> None:
    assert _fires(tmp_path, IOTDB_RULE, "requirements.txt", f"iotdb-mcp-server=={version}\n") is fires


def test_the_two_iotdb_rules_do_not_meet(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("iotdb-mcp-server==0.2.0\n", encoding="utf-8")
    assert {f.rule_id for f in run_scan(project_root=tmp_path, rules=[IOTDB_RULE, OLD_IOTDB_RULE]).findings} == {
        OLD_IOTDB_RULE}


@pytest.mark.parametrize(("version", "fires"), [
    ("0.1.0", True), ("0.7.1", True), ("0.7.2", False), ("0.7.3", False),
])
def test_strands_shell_below_0_7_2_on_both_registries(tmp_path: Path, version: str, fires: bool) -> None:
    assert _fires(tmp_path, STRANDS_RULE, "requirements.txt", f"strands-shell=={version}\n") is fires
    assert _fires(tmp_path, STRANDS_RULE, "package.json", _package_json("@strands-agents/shell", version)) is fires


def test_each_strands_name_is_read_on_its_own_registry_only(tmp_path: Path) -> None:
    assert not _fires(tmp_path, STRANDS_RULE, "package.json", _package_json("strands-shell", "0.7.1"))
    assert not _fires(tmp_path, STRANDS_RULE, "requirements.txt", "strands-agents-shell==0.7.1\n")


@pytest.mark.parametrize("arg", [
    "@agent-infra/mcp-server-filesystem@0.0.1", "@agent-infra/mcp-server-filesystem@1.2.29",
    "@agent-infra/mcp-server-filesystem@1.2.30", "@agent-infra/mcp-server-filesystem",
])
def test_the_filesystem_server_is_reported_at_any_version(tmp_path: Path, arg: str) -> None:
    text = json.dumps({"mcpServers": {"files": {"command": "npx", "args": ["-y", arg, "/srv/shared"]}}}, indent=2)
    assert _fires(tmp_path, FS_RULE, ".mcp.json", text)


def test_the_upstream_filesystem_server_is_another_package(tmp_path: Path) -> None:
    assert not _fires(tmp_path, FS_RULE, "package.json",
                      _package_json("@modelcontextprotocol/server-filesystem", "2025.7.1"))


def test_a_sub_directory_manifest_is_not_read(tmp_path: Path) -> None:
    (tmp_path / "packages" / "app").mkdir(parents=True)
    assert not _fires(tmp_path, FS_RULE, "packages/app/package.json",
                      _package_json("@agent-infra/mcp-server-filesystem", "1.2.29"))


def test_a_reference_with_no_version_is_not_reported_where_a_fix_exists(tmp_path: Path) -> None:
    assert not _fires(tmp_path, IOTDB_RULE, "requirements.txt", "iotdb-mcp-server\n")
    assert not _fires(tmp_path, STRANDS_RULE, "requirements.txt", "strands-shell\n")
    assert not _fires(tmp_path, AGENTICA_RULE, "requirements.txt", "agentica\n")


def test_the_pin_rows() -> None:
    rows: dict[str, list[Any]] = {}
    for pin in mcp_cve_pins_2026_07._PINS:
        rows.setdefault(pin.rule_id, []).append(pin)
    assert [(p.names, p.ecosystem, p.floor, p.introduced) for p in rows[AGENTICA_RULE]] == [
        (("agentica",), "py", (1, 6, 6), (1, 4, 17))]
    assert [(p.names, p.ecosystem, p.floor, p.introduced) for p in rows[IOTDB_RULE]] == [
        (("iotdb-mcp-server",), "py", (0, 4, 0), (0, 3, 0))]
    assert [(p.names, p.ecosystem, p.floor, p.introduced) for p in rows[STRANDS_RULE]] == [
        (("strands-shell",), "py", (0, 7, 2), None), (("@strands-agents/shell",), "js", (0, 7, 2), None)]
    assert [(p.names, p.ecosystem, p.floor, p.introduced) for p in rows[FS_RULE]] == [
        (("@agent-infra/mcp-server-filesystem",), "js", None, None)]
    assert all(p.requires_version for rule in (AGENTICA_RULE, IOTDB_RULE, STRANDS_RULE) for p in rows[rule])


@pytest.mark.parametrize(("folder", "rule"), [
    ("cve-2026-154724-agentica", AGENTICA_RULE), ("cve-2026-154815-iotdb-mcp-server", IOTDB_RULE),
    ("cve-2026-150292-strands-shell", STRANDS_RULE), ("cve-2026-150238-agentinfra-filesystem", FS_RULE),
])
def test_the_fixtures(folder: str, rule: str) -> None:
    for side, fires in (("vulnerable", True), ("negative", False)):
        findings = run_scan(project_root=CVES / folder / side, rules=[rule]).findings
        assert any(f.rule_id == rule for f in findings) is fires, (folder, side)


def test_the_strands_fixture_reports_both_registries() -> None:
    findings = run_scan(project_root=CVES / "cve-2026-150292-strands-shell" / "vulnerable", rules=[STRANDS_RULE]).findings
    assert sorted(f.file_path for f in findings) == ["package.json", "requirements.txt"]


def test_the_rules_name_their_records_and_aak_fix_raises_the_ones_with_a_fix() -> None:
    assert RULES[AGENTICA_RULE].cve_references == [AGENTICA]
    assert RULES[IOTDB_RULE].cve_references == [IOTDB]
    assert RULES[STRANDS_RULE].cve_references == [STRANDS_CRED, STRANDS_ALLOW]
    assert RULES[FS_RULE].cve_references == [FS]
    assert [RULES[r].severity for r in (AGENTICA_RULE, IOTDB_RULE, STRANDS_RULE, FS_RULE)] == [
        Severity.CRITICAL, Severity.MEDIUM, Severity.HIGH, Severity.MEDIUM]
    assert {AGENTICA_RULE, IOTDB_RULE, STRANDS_RULE} <= PIN_TABLE_FIXABLE
    assert FS_RULE not in PIN_TABLE_FIXABLE


# ---- what `aak update` adds -----------------------------------------------------------------


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def test_what_nvd_maps() -> None:
    package_map = nvd_feed.load_package_map()
    assert nvd_feed.record_packages(_nvd(AGENTICA), package_map) == [("PyPI", "agentica", "packageURL")]
    assert nvd_feed.record_packages(_nvd(IOTDB), package_map) == [("PyPI", "iotdb-mcp-server", "packageURL")]
    assert nvd_feed.record_packages(_nvd(FS), package_map) == [
        ("npm", "@agent-infra/mcp-server-filesystem", "collectionURL")]
    assert nvd_feed.record_packages(_nvd(TAPFLOW), package_map) == [
        ("npm", "@tapflowio/android-agent", "collectionURL")]
    for cve in (STRANDS_CRED, STRANDS_ALLOW, *NOT_REPORTED, *OUT_OF_SCOPE):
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
    ("package.json", _package_json("@tapflowio/android-agent", "0.34.0"), {TAPFLOW: {"medium"}}),
    ("package.json", _package_json("@tapflowio/android-agent", "0.35.0"), {}),
    ("requirements.txt", "agentica==1.4.16\n", {AGENTICA: {"high"}}),
    ("requirements.txt", "agentica==1.6.5\n", {}),
    ("requirements.txt", "agentica==1.6.6\n", {}),
    ("requirements.txt", "iotdb-mcp-server==0.3.0\n", {}),
    ("package.json", _package_json("@agent-infra/mcp-server-filesystem", "1.2.29"), {}),
])
def test_after_aak_update_the_feed_reports_what_no_rule_does(
        tmp_path: Path, name: str, text: str, cves: dict[str, set[str]]) -> None:
    """The feed stands down where a pin reports the record on the same line, at or above its level."""
    _feed_with_the_records()
    (tmp_path / name).write_text(text, encoding="utf-8")
    assert {k: v for k, v in _known(tmp_path).items() if k in RECORDS} == cves


def test_after_aak_update_the_pins_still_report(tmp_path: Path) -> None:
    _feed_with_the_records()
    (tmp_path / "requirements.txt").write_text("agentica==1.6.5\niotdb-mcp-server==0.3.0\n", encoding="utf-8")
    ids = {f.rule_id for f in run_scan(project_root=tmp_path).findings}
    assert {AGENTICA_RULE, IOTDB_RULE} <= ids


def test_no_rule_names_the_records_left_to_the_feed_not_reported_or_out_of_scope() -> None:
    for cve in (*FEED, *NOT_REPORTED, *OUT_OF_SCOPE):
        assert not [r for r in RULES.values() if cve in r.cve_references], cve


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1218", REPO / "scripts" / "cve_watcher.py")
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


# The second section of the day: `(b, unreleased)` until the release cut writes `(v<version>, b)`.
_HEADING = re.compile(r"\n## 2026-12-18 \((?:b, unreleased|v\d+\.\d+\.\d+, b)\): 15 records")
_LABEL = re.compile(r"\((?:b, unreleased|v\d+\.\d+\.\d+, b)\)")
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


def test_without_this_section_the_watcher_files_those_it_reaches(tmp_path: Path) -> None:
    (tmp_path / "ledger.md").write_text(_without_section(), encoding="utf-8")
    filed = _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json")
    assert filed and set(filed) <= set(RECORDS)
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
    assert "**Advisory feed, after `aak update`**" in rows[TAPFLOW] and "measured" in rows[TAPFLOW]
    assert f"**New pin** `{AGENTICA_RULE}` (CRITICAL)" in rows[AGENTICA]
    assert f"**New pin** `{IOTDB_RULE}` (MEDIUM, the ASF's rating)" in rows[IOTDB]
    assert f"**New pin** `{STRANDS_RULE}` (HIGH)" in rows[STRANDS_CRED]
    assert f"**New pin** `{STRANDS_RULE}` (HIGH), beside {STRANDS_CRED}" in rows[STRANDS_ALLOW]
    assert f"**New pin** `{FS_RULE}` (MEDIUM)" in rows[FS]


def test_the_headings_and_title() -> None:
    headings = [line for line in _section().splitlines() if line.startswith("### ")]
    assert headings == [
        f"### {AGENTICA}, {IOTDB}, {STRANDS_CRED}, {STRANDS_ALLOW} and {FS} (not filed): pinned by new rules",
        f"### {TAPFLOW} (not filed): left to the advisory feed",
        f"### {PHOTOFIELD}, {LITELLM}, {N8N} and {PROWLER} (not filed): not reported",
        f"### {PRISM}, {LOOM}, {M365[0]}, {M365[1]} and {M365[2]} (not filed): out of scope",
    ]
    assert _LABEL.sub("(LABEL)", _section().splitlines()[1], count=1) == (
        "## 2026-12-18 (LABEL): 15 records the watcher has not filed, 5 pinned by new rules, 1 left to the "
        "advisory feed, 4 not reported, 5 out of scope, 4 new rules")


def test_the_section_names_no_record_it_does_not_dispose() -> None:
    assert set(_IDS.findall(_section())) == set(RECORDS) | ADVISORIES


def test_the_section_states_what_was_read() -> None:
    section = " ".join(_section().split())
    for text in ("1.2.8 to 1.4.16 have no OS sandbox to escape, 1.4.17 adds the sandbox",
                 "0.2.0 has no read-only mode and 0.4.0 refuses `SELECT ... INTO`",
                 "0.7.1 decodes once, in the credential check only, and 0.7.2 decodes in the matcher",
                 "every release from 0.0.1 to 1.2.29, the newest, has the check",
                 "npm's 0.7.2 is taken as fixed from its build provenance, its native binary unread",
                 "it also reports Agentica's releases below 1.4.17, which the record names, at HIGH",
                 "PyPI's `tapflow` is another project",
                 "Nothing reports any of the four, after `aak update` included, measured",
                 "starts at 20.11.0 as a wrapper with no bridge, so a pin would report nothing",
                 "Projects installed only by `git clone` are out of scope",
                 "Hosted services are out of scope",
                 "with this section it files none"):
        assert text in section, text


def test_the_section_sits_at_the_top_of_the_ledger() -> None:
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    assert all(m.group(1) >= "2026-12-18" for m in _DATED.finditer(text) if m.start() < match.start())


def _latency() -> Any:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1218", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_latency_page_reads_five_out_of_scope_and_the_rest_as_shipped() -> None:
    shipped, out_of_scope = _latency().parse_ledger(LEDGER.read_text(encoding="utf-8"))
    for cve in OUT_OF_SCOPE:
        assert cve in out_of_scope and cve not in shipped, cve
    for cve in (*PINNED, *FEED, *NOT_REPORTED):
        assert shipped[cve][0] == date(2026, 12, 18) and cve not in out_of_scope, cve


def test_the_published_date_comes_from_the_saved_record() -> None:
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    for cve in RECORDS:
        assert published[cve] == _nvd(cve)["cve"]["published"], cve
