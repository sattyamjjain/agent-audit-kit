"""The 29 Dec 2026 ledger section, in CHANGELOG.cves.md: the MCP TypeScript SDK's CVE-2026-160880, LiteLLM's
seven advisories of 28 December, FastMCP's one and `ccglass`'s CVE-2026-160871. `ccglass` gets a pin, two
join a rule and eight are left to the advisory feed, Jupyter MCP Server's of 29 December among them. The watcher filed five of them as #1720 to #1724.

The advisories are saved, trimmed, under tests/fixtures/repo_advisories and NVD's records unedited under
tests/fixtures/nvd_cna. Nothing here touches the network or the shipped feed.
"""

from __future__ import annotations

import importlib.util
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from _feed_parts import advisories
from agent_audit_kit import advisory_feed, nvd_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.rules.fixable import PIN_TABLE_FIXABLE
from agent_audit_kit.scanners.known_vulns import evidence_ids

HERE = Path(__file__).parent
REPO = HERE.parent
FIXTURES = HERE / "fixtures"
LEDGER = REPO / "CHANGELOG.cves.md"
NOW = datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc)
KNOWN = "AAK-KNOWN-VULN-001"
SDK_RULE = "AAK-MCP-TSSDK-CVE-2026-111768-001"
STDIO_RULE = "AAK-MCP-LITELLM-CVE-2026-136535-001"
CCGLASS_RULE = "AAK-MCP-CCGLASS-CVE-2026-160871-001"
SDK, CCGLASS = "CVE-2026-160880", "CVE-2026-160871"
SDK_GHSA = "GHSA-f897-62hf-6gxq"
STDIO, SSO, HEALTH, A2A, GUARDRAIL, BATCH_FILE, BATCH_ID = (
    "GHSA-c582-j33c-cgm3", "GHSA-63cq-ff98-f9f4", "GHSA-9phw-h4rp-238j", "GHSA-cg6f-jmwh-j4qj",
    "GHSA-42mp-q53c-99w9", "GHSA-9g8j-2vg9-6qwv", "GHSA-prcw-c8v3-8g7h")
FASTMCP, JUPYTER = "GHSA-fv6q-rxqh-729h", "GHSA-f926-mhxh-jmqq"
LITELLM = {STDIO, SSO, HEALTH, A2A, GUARDRAIL, BATCH_FILE, BATCH_ID}
ISSUES = {SDK: 1720, STDIO: 1721, SSO: 1722, HEALTH: 1723, A2A: 1724}
JOINED = {SDK, STDIO}
ROWS = {SDK, CCGLASS, FASTMCP, JUPYTER, *LITELLM}
CCGLASS_GHSA = "GHSA-hrh4-95q4-r3w2"    # ccglass's own advisory, for the same flaw as its CVE
REPOS = {"BerriAI/litellm": "2026-12-28", "PrefectHQ/fastmcp": "2026-12-28", "datalayer/jupyter-mcp-server": "2026-12-29"}


def _page(repo: str) -> list[dict[str, Any]]:
    path = FIXTURES / "repo_advisories" / f"{repo.replace('/', '_')}_{REPOS[repo]}.json"
    data: list[dict[str, Any]] = json.loads(path.read_text(encoding="utf-8"))
    return data


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((FIXTURES / "nvd_cna" / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _nvd_entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


@pytest.fixture
def feed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A bundled feed holding these records and the SDK advisory's four OSV entries."""
    rows = advisory_feed.load_repo_sources()
    own = [e for repo in REPOS for a in _page(repo) for e in advisory_feed.repo_advisory_entries(a, repo, rows)]
    osv = json.loads((FIXTURES / "osv" / f"{SDK_GHSA}.json").read_text(encoding="utf-8"))
    path = tmp_path / "feed" / "advisories.json"
    path.parent.mkdir()
    path.write_text(json.dumps({"generated_at": "2026-12-29T04:00:00Z", "source": "test",
                                "entries": advisory_feed.advisory_entries(osv, "npm"),
                                "nvd": [e for cve in (SDK, CCGLASS) for e in _nvd_entries(cve)],
                                "launch": [], "repo_advisories": own}), encoding="utf-8")
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", path)


def _python(root: Path, version: str, name: str = "litellm") -> Path:
    root.mkdir(parents=True)
    (root / "requirements.txt").write_text(f"{name}=={version}\n", encoding="utf-8")
    return root


def _npm(root: Path, name: str, version: str) -> Path:
    root.mkdir(parents=True)
    (root / "package.json").write_text(
        json.dumps({"name": "demo", "version": "1.0.0", "dependencies": {name: version}}), encoding="utf-8")
    return root


def _named(root: Path, rules: list[str]) -> set[str]:
    findings = run_scan(project_root=root, rules=rules).findings
    return {i for f in findings if f.rule_id == KNOWN for i in evidence_ids(f.evidence)}


def _fires(root: Path, rule: str) -> bool:
    return any(f.rule_id == rule for f in run_scan(project_root=root, rules=[rule]).findings)


# ---- the two that join ---------------------------------------------------------------------------


@pytest.mark.parametrize(("name", "version", "in_record", "rule_fires"), [
    ("@modelcontextprotocol/sdk", "1.9.0", False, True),      # the rule starts at 1.3.0
    ("@modelcontextprotocol/sdk", "1.10.0", True, True),
    ("@modelcontextprotocol/sdk", "1.30.0", True, True),
    ("@modelcontextprotocol/sdk", "1.30.1", False, True),
    ("@modelcontextprotocol/sdk", "1.32.0", False, False),
    ("@modelcontextprotocol/server", "2.0.0", True, True),
    ("@modelcontextprotocol/server", "2.1.0", False, True),
    ("@modelcontextprotocol/server", "2.3.0", False, False),
])
def test_the_sdk_record_sits_inside_the_rule_and_stands_down(
        tmp_path: Path, feed: None, name: str, version: str, in_record: bool, rule_fires: bool) -> None:
    root = _npm(tmp_path / "p", name, version)
    assert _fires(root, SDK_RULE) is rule_fires
    assert bool(_named(root, [KNOWN]) & {SDK, SDK_GHSA}) is in_record
    assert _named(root, [KNOWN, SDK_RULE]) == set()


@pytest.mark.parametrize(("name", "version", "reported"), [
    ("@modelcontextprotocol/node", "2.0.0", True), ("@modelcontextprotocol/node", "2.1.0", False),
    ("@modelcontextprotocol/hono", "2.0.0", True), ("@modelcontextprotocol/hono", "2.0.1", False),
])
def test_the_two_adapters_are_the_feed_s(
        tmp_path: Path, feed: None, name: str, version: str, reported: bool) -> None:
    findings = run_scan(project_root=_npm(tmp_path / "p", name, version), rules=[KNOWN, SDK_RULE]).findings
    assert [(f.rule_id, f.severity) for f in findings] == ([(KNOWN, Severity.HIGH)] if reported else [])


def test_the_sdk_rule_cites_the_cve() -> None:
    rule = RULES[SDK_RULE]
    assert SDK in rule.cve_references and SDK in rule.description and rule.severity is Severity.HIGH
    assert not [r.rule_id for r in RULES.values() if SDK in r.cve_references and r.rule_id != SDK_RULE]


def test_the_stdio_rule_cites_litellm_s_advisory_and_its_fix() -> None:
    rule = RULES[STDIO_RULE]
    assert rule.incident_references == [STDIO] and rule.severity is Severity.HIGH
    assert "no fix" not in rule.title and "No release is fixed" not in rule.remediation


@pytest.mark.parametrize(("version", "fires"), [("1.74.3", True), ("1.103.11", True), ("1.104.0", False)])
def test_the_stdio_advisory_stands_down_on_the_rule(
        tmp_path: Path, feed: None, version: str, fires: bool) -> None:
    root = _python(tmp_path / "p", version)
    assert _fires(root, STDIO_RULE) is fires
    assert (STDIO in _named(root, [KNOWN])) is fires and STDIO not in _named(root, [KNOWN, STDIO_RULE])


def test_below_the_stdio_transport_only_the_feed_names_the_advisory(tmp_path: Path, feed: None) -> None:
    root = _python(tmp_path / "p", "1.74.2")
    assert not _fires(root, STDIO_RULE) and STDIO in _named(root, [KNOWN, STDIO_RULE])


# ---- ccglass: the new pin ------------------------------------------------------------------------


@pytest.mark.parametrize(("version", "reported"), [
    ("0.1.0", False),    # the same unchecked join, below the record's range
    ("0.2.0", True), ("0.3.0", True), ("1.1.2", True), ("^1.1.0", True),
    ("1.1.3", False), (">=1.1.3", False), ("latest", False), ("*", False),
])
def test_ccglass_versions(tmp_path: Path, feed: None, version: str, reported: bool) -> None:
    root = _npm(tmp_path / "p", "ccglass", version)
    findings = run_scan(project_root=root, rules=[KNOWN, CCGLASS_RULE]).findings
    assert [(f.rule_id, f.severity) for f in findings] == ([(CCGLASS_RULE, Severity.MEDIUM)] if reported else [])


@pytest.mark.parametrize("version", ["0.2.0", "1.1.2"])
def test_the_feed_names_ccglass_when_the_rule_is_off(tmp_path: Path, feed: None, version: str) -> None:
    assert _named(_npm(tmp_path / "p", "ccglass", version), [KNOWN]) == {CCGLASS}


@pytest.mark.parametrize(("package", "reported"), [("ccglass@1.1.2", True), ("ccglass@1.1.3", False), ("ccglass", False)])
def test_ccglass_launched_from_an_mcp_config(tmp_path: Path, package: str, reported: bool) -> None:
    (tmp_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"logs": {"command": "npx", "args": ["-y", package, "mcp"]}}}), encoding="utf-8")
    assert _fires(tmp_path, CCGLASS_RULE) is reported


def test_ccglass_is_the_npm_package_s_name_only(tmp_path: Path) -> None:
    assert not _fires(_python(tmp_path / "p", "1.1.2", "ccglass"), CCGLASS_RULE)


@pytest.mark.parametrize(("side", "rules"), [("vulnerable", {CCGLASS_RULE}), ("negative", set())])
def test_the_ccglass_fixtures(feed: None, side: str, rules: set[str]) -> None:
    found = run_scan(project_root=FIXTURES / "cves" / "cve-2026-160871-ccglass" / side).findings
    assert {f.rule_id for f in found if "CVE" in f.rule_id or f.rule_id == KNOWN} == rules


def test_the_ccglass_rule() -> None:
    rule = RULES[CCGLASS_RULE]
    assert rule.severity is Severity.MEDIUM and rule.cve_references == [CCGLASS]
    assert [r.rule_id for r in RULES.values() if CCGLASS in r.cve_references] == [CCGLASS_RULE]
    assert CCGLASS_RULE in PIN_TABLE_FIXABLE


# ---- the eight left to the feed --------------------------------------------------------------------


@pytest.mark.parametrize(("version", "named"), [
    ("1.83.8", {SSO, HEALTH, GUARDRAIL, BATCH_FILE, BATCH_ID}),
    ("1.83.9", {SSO, GUARDRAIL, BATCH_FILE, BATCH_ID}),
    ("1.86.0", {SSO, A2A, GUARDRAIL, BATCH_FILE, BATCH_ID}),
    ("1.100.0", {SSO, A2A, GUARDRAIL, BATCH_FILE, BATCH_ID}),
    ("1.101.0", {SSO, A2A, GUARDRAIL, BATCH_FILE}),
    ("1.102.0", {SSO, GUARDRAIL, BATCH_FILE}),
    ("1.104.0", {SSO, BATCH_FILE}),
    ("1.107.0", {SSO, BATCH_FILE}),
    ("1.108.0", set()),
])
def test_litellm_s_six_at_each_end_of_their_ranges(
        tmp_path: Path, feed: None, version: str, named: set[str]) -> None:
    findings = run_scan(project_root=_python(tmp_path / "p", version), rules=[KNOWN, STDIO_RULE]).findings
    known = [f for f in findings if f.rule_id == KNOWN]
    assert {i for f in known for i in evidence_ids(f.evidence)} == named
    assert {level for f in known for _text, level in advisories(f)} <= {Severity.MEDIUM}
    assert [f.severity for f in known] == ([Severity.MEDIUM] if named else [])


@pytest.mark.parametrize("name", ["fastmcp", "fastmcp-slim"])
@pytest.mark.parametrize(("version", "reported"), [
    ("3.4.16", False), ("3.4.17", True), ("3.4.18", False), ("4.2.10", False), ("4.2.11", True), ("4.2.12", False)])
def test_fastmcp_s_two_releases(tmp_path: Path, feed: None, name: str, version: str, reported: bool) -> None:
    findings = run_scan(project_root=_python(tmp_path / "p", version, name), rules=[KNOWN]).findings
    assert [f.severity for f in findings] == ([Severity.MEDIUM] if reported else [])
    assert all(FASTMCP in evidence_ids(f.evidence) for f in findings)


@pytest.mark.parametrize(("version", "reported"), [("2.1.3", False), ("2.2.0", True), ("2.3.7", True), ("2.3.8", False)])
def test_jupyter_s_range(tmp_path: Path, feed: None, version: str, reported: bool) -> None:
    root = _python(tmp_path / "p", version, "jupyter-mcp-server")
    findings = run_scan(project_root=root, rules=[KNOWN]).findings
    assert [f.severity for f in findings] == ([Severity.MEDIUM] if reported else [])
    assert _named(root, [KNOWN]) == ({JUPYTER} if reported else set())


def test_no_rule_names_the_eight() -> None:
    for ident in ROWS - JOINED - {CCGLASS}:
        assert not [r.rule_id for r in RULES.values() if ident in (*r.cve_references, *r.incident_references)], ident


# ---- the ledger and the watcher -------------------------------------------------------------------


_HEADING = re.compile(r"\n## 2026-12-29 \((?:unreleased|v\d+\.\d+\.\d+)\): 11 records")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")


def _split() -> tuple[str, str]:
    """This section, and the ledger without it."""
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    end = text.index("\n## ", match.start() + 1)
    return text[match.start():end], text[:match.start()] + text[end:]


def _dry_run(ledger: Path, state: Path) -> dict[str, str]:
    """What the watcher would file with its cap lifted, by id."""
    spec = importlib.util.spec_from_file_location("cve_watcher_1229", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    w: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(w)
    w.MAX_NEW_PER_RUN = 100
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: [{"cve": _nvd(cve)["cve"]} for cve in (SDK, CCGLASS)],
        osv_source=lambda _suppressed: [],
        nvd_source=lambda _suppressed: [],
        repo_source=lambda suppressed: w.repo_advisory_records(
            suppressed, sources=[s for s in w.advisory_feed.load_repo_sources() if s.repo in REPOS],
            http=lambda url, _token: next(_page(r) for r in REPOS if r.lower() in url.lower()), token="t", window_hours=24 * 7, now=NOW),
    )
    return {str(entry["id"]): str(entry.get("title", "")) for entry in found}


def test_the_watcher_files_these_only_without_the_section(tmp_path: Path) -> None:
    assert _dry_run(LEDGER, tmp_path / "with.json") == {}
    (tmp_path / "ledger.md").write_text(_split()[1], encoding="utf-8")
    assert set(_dry_run(tmp_path / "ledger.md", tmp_path / "without.json")) == ROWS


def test_the_rows() -> None:
    section, rest = _split()
    rows = {line.split(" | ")[0][2:]: line for line in section.splitlines() if line.startswith(("| CVE-", "| GHSA-"))}
    assert set(rows) == ROWS == set(_IDS.findall(section)) - {CCGLASS_GHSA} and not ROWS & set(_IDS.findall(rest))
    for ident, row in rows.items():
        issue = f"#{ISSUES[ident]}" if ident in ISSUES else "not filed"
        assert row.endswith(f"| {issue} |"), ident
        how = "**Joins**" if ident in JOINED else f"**New pin** `{CCGLASS_RULE}`" if ident == CCGLASS else "**Advisory feed**"
        assert how in row, ident
