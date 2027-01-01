"""The 26 Dec 2026 order's ledger section, in CHANGELOG.cves.md, and its six new rules.

The four open `cve-response` issues: mcporter's `serveHttp()` (CVE-2026-159434, #1615), the
Quarkus MCP extension's transient connection ids (CVE-2026-157950, #1616), MCP-for-Stata's
Windows batch file (CVE-2026-159269, #1617) and a WordPress plugin (CVE-2026-159313, #1652).
Also mcp-server-git's advisory of 25 Dec (GHSA-wmqp-mjqx-wrvr), which the watcher had not filed,
n8n's ten advisories of 13 November and 10 December, five of them with CVE ids no section named,
and four pins the 24 Dec section kept out: mcp-workspace, code-review-graph, one-mcp's image and
Agent Mesh's images, whose records that section disposed and this one re-answers in prose.

NVD's API records are saved unedited under tests/fixtures/nvd_cna, as the API returned them on
2026-12-26; the repository advisories, trimmed, under tests/fixtures/repo_advisories. Nothing
here touches the network.
"""

from __future__ import annotations

import importlib.util
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from agent_audit_kit import advisory_feed, nvd_feed
from agent_audit_kit.cli import cli
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.rules.fixable import PIN_TABLE_FIXABLE
from agent_audit_kit.scanners import container_image_pins, mcp_cve_pins_2026_07
from agent_audit_kit.scanners.known_vulns import evidence_ids

HERE = Path(__file__).parent
REPO = HERE.parent
NVD_CNA = HERE / "fixtures" / "nvd_cna"
CANNED = HERE / "fixtures" / "repo_advisories"
CVES = HERE / "fixtures" / "cves"
LEDGER = REPO / "CHANGELOG.cves.md"
NOW = datetime(2026, 12, 26, 6, 0, tzinfo=timezone.utc)
KNOWN = "AAK-KNOWN-VULN-001"


def _cve(n: int) -> str:
    return f"CVE-2026-{n}"


MCPORTER, QUARKUS, STATA, WORDPRESS = _cve(159434), _cve(157950), _cve(159269), _cve(159313)
WORKSPACE, REVIEW_GRAPH, ONE_MCP = _cve(158812), _cve(158880), _cve(159135)
AGENT_MESH = tuple(_cve(n) for n in (158226, 158227, 158228, 158229, 158230))
GIT_ADVISORY = "GHSA-wmqp-mjqx-wrvr"
#: n8n's advisories with a CVE id, by CVE. NVD and CVE.org hold no record of the last three.
N8N_CVES = {_cve(130166): "GHSA-m7qq-gm3x-v79g", _cve(130167): "GHSA-q8rc-7m84-mfvj",
            _cve(154447): "GHSA-crff-57pm-j5ph", _cve(154448): "GHSA-3jgj-pgcx-f7g2",
            _cve(154449): "GHSA-hgrm-32rp-xj83"}
N8N_UNPUBLISHED = (_cve(154447), _cve(154448), _cve(154449))
#: n8n's advisories of 10 Dec with no CVE id.
N8N_GHSA = ("GHSA-wmc2-39vm-5q69", "GHSA-892g-7hjg-m9qv", "GHSA-fjj8-gr6h-jqvj", "GHSA-3gj2-h35g-8228",
            "GHSA-2hp6-wg77-qcr7")
NVD_RECORDS = (MCPORTER, QUARKUS, STATA, WORDPRESS, _cve(130166), _cve(130167))
ISSUES = {MCPORTER: 1615, QUARKUS: 1616, STATA: 1617, WORDPRESS: 1652}
ROWS = (*NVD_RECORDS, *N8N_UNPUBLISHED, GIT_ADVISORY, *N8N_GHSA)

MCPORTER_PIN = "AAK-MCP-MCPORTER-CVE-2026-159434-001"
STATA_PIN = "AAK-MCP-STATA-CVE-2026-159269-001"
WORKSPACE_PIN = "AAK-MCP-WORKSPACE-CVE-2026-158812-001"
GRAPH_PIN = "AAK-MCP-CODEREVIEWGRAPH-CVE-2026-158880-001"
ONEMCP_PIN = "AAK-MCP-ONEMCP-CVE-2026-159135-001"
MESH_PIN = "AAK-MCP-AGENTMESH-CVE-2026-158226-001"
NEW_RULES = (MCPORTER_PIN, STATA_PIN, WORKSPACE_PIN, GRAPH_PIN, ONEMCP_PIN, MESH_PIN)
PACKAGE_PINS = (MCPORTER_PIN, STATA_PIN, WORKSPACE_PIN, GRAPH_PIN)
# The older stata-mcp rule, by its id only here, in code: the id embeds its own record.
OLD_STATA_PIN = "AAK-MCP-STATA-CVE-2026-47708-001"
# mcp-server-git's version pin, whose floor, 2026.10.28, is another flaw's.
GIT_PIN = "AAK-MCP-SERVERGIT-CVE-2026-134465-001"
# n8n's MCP pin below 2.41.4, whose floor is its own records' fix.
N8N_PIN = "AAK-MCP-N8N-CVE-2026-72768-001"
MESH = "ghcr.io/google/agentmesh"


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((NVD_CNA / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    record: dict[str, Any] = vuln["cve"]
    return record


def _text(cve: str) -> str:
    (text,) = [d["value"] for d in _nvd(cve)["descriptions"] if d["lang"] == "en"]
    return " ".join(text.split())


def _score(cve: str, metric: str) -> float:
    (row,) = [m for m in _nvd(cve)["metrics"].get(metric, []) if m["type"] == "Primary"] or \
        _nvd(cve)["metrics"][metric][:1]
    return float(row["cvssData"]["baseScore"])


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def _page(name: str) -> list[dict[str, Any]]:
    data: list[dict[str, Any]] = json.loads((CANNED / f"{name}.json").read_text(encoding="utf-8"))
    return data


N8N_PAGE = "n8n-io_n8n_2026-11-13_and_12-10"
GIT_PAGE = "modelcontextprotocol_servers_2026-12-25"


def _write(root: Path, name: str, text: str) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return root


def _npm(name: str, version: str) -> tuple[str, str]:
    return "package.json", json.dumps({"name": "demo", "version": "1.0.0", "dependencies": {name: version}})


def _compose(image: str) -> tuple[str, str]:
    return "compose.yaml", f"services:\n  s:\n    image: {image}\n"


def _pins(root: Path) -> set[str]:
    return {f.rule_id for f in mcp_cve_pins_2026_07.scan(root)[0]}


def _images(root: Path) -> dict[str, str]:
    """Each image rule's finding in `root`, with the records its evidence names."""
    return {f.rule_id: f.evidence for f in container_image_pins.scan(root)[0]}


def _known(root: Path, rules: list[str] | None = None) -> dict[str, str]:
    """Each id AAK-KNOWN-VULN-001 names in a scan of `root`, with its level."""
    named: dict[str, str] = {}
    for f in run_scan(project_root=root, rules=rules or [KNOWN]).findings:
        if f.rule_id == KNOWN:
            for ident in evidence_ids(f.evidence):
                named[ident] = f.severity.value
    return named


_RATED = re.compile(r"(GHSA(?:-[0-9a-z]{4}){3}) \(advisory on github\.com/[^,()]+(?:, (CVE-\d{4}-\d+))?, "
                    r"GitHub rates it ([A-Z]+)\)")


def _rated(root: Path) -> dict[str, str]:
    """Each repository advisory AAK-KNOWN-VULN-001 names in a scan of `root`, by its CVE id where
    it has one, with the rating its evidence gives. One finding names every advisory that lists a
    release, at the highest level among them, so the finding's own level is not each one's."""
    named: dict[str, str] = {}
    for f in run_scan(project_root=root, rules=[KNOWN]).findings:
        for ghsa, cve, rating in _RATED.findall(f.evidence):
            named[cve or ghsa] = rating.lower()
    return named


def _update(*cves: str) -> None:
    """The cached feed `aak update` writes from these NVD records (HOME is per test)."""
    collector = advisory_feed.Collector()
    collector.add_nvd([e for cve in cves for e in _entries(cve)], None)
    collector.write(now=NOW)


# ---- NVD's records --------------------------------------------------------------------------


def test_the_saved_nvd_records() -> None:
    expect = {
        MCPORTER: ("2026-12-24T14:19:39.390", "disclosure@vulncheck.com", "CWE-346"),
        QUARKUS: ("2026-12-24T15:18:06.620", "secalert@redhat.com", "CWE-340"),
        STATA: ("2026-12-24T17:18:05.483", "cna@vuldb.com", "CWE-78"),
        WORDPRESS: ("2026-12-25T09:18:00.523", "audit@patchstack.com", "CWE-79"),
        _cve(130166): ("2026-11-23T23:17:03.893", "security-advisories@github.com", "CWE-287"),
        _cve(130167): ("2026-11-23T23:17:04.073", "security-advisories@github.com", "CWE-863"),
    }
    for cve, (published, source, cwe) in expect.items():
        record = _nvd(cve)
        assert (record["id"], record["published"], record["sourceIdentifier"]) == (cve, published, source)
        assert cwe in {d["value"] for w in record.get("weaknesses", []) for d in w["description"]}, cve
        assert not record.get("configurations"), cve


def test_the_scores() -> None:
    assert (_score(MCPORTER, "cvssMetricV31"), _score(MCPORTER, "cvssMetricV40")) == (6.8, 7.6)
    assert _score(QUARKUS, "cvssMetricV31") == 8.8
    assert _score(STATA, "cvssMetricV31") == 7.3
    assert _score(WORDPRESS, "cvssMetricV31") == 6.5
    assert list(_nvd(_cve(130166))["metrics"]) == ["cvssMetricV40", "ssvcV203"]
    assert (_score(_cve(130166), "cvssMetricV40"), _score(_cve(130167), "cvssMetricV40")) == (7.7, 7.5)


def test_what_the_records_say() -> None:
    for cve, words in (
        (MCPORTER, ("OpenClaw mcporter 0.11.0 before 0.20.1", "serveHttp()",
                    "without checking Host or Origin headers or requiring authentication", "DNS rebinding")),
        (QUARKUS, ("Quarkus MCP extension", "transient notification connections use predictable sequential "
                   "identifiers")),
        (STATA, ("SepineTam mcp-for-stata up to 1.22.0", "_execute_windows/_execute_windows_with_monitors",
                 "src/stata_mcp/stata/stata_do/do.py", "dofile_path", "os command injection")),
        (WORDPRESS, ("AtlasAiDev MCP Server for WordPress", "ai-workflow-automation-ai-agent-hub", "before 2.0.10")),
        (_cve(130166), ("Prior to 1.123.90 and 2.14.0", "invitation acceptance endpoint")),
        (_cve(130167), ("Prior to 2.47.6, 2.48.3, and 3.2.2", "custom instance role")),
    ):
        for word in words:
            assert word in _text(cve), (cve, word)


def test_what_nvd_maps() -> None:
    """mcporter's record carries a packageURL; the others name a product, a repository or a
    wordpress.org plugin, and nothing maps them."""
    assert [(e["ecosystem"], e["name"], e["ranges"], e["severity"]) for e in _entries(MCPORTER)] == [
        ("npm", "mcporter", [{"introduced": "0.11.0", "fixed": "0.20.1"}], "MEDIUM")]
    for cve in (QUARKUS, STATA, WORDPRESS, _cve(130166), _cve(130167)):
        assert _entries(cve) == [], cve


def test_the_two_feed_records_of_24_december_map_as_they_did() -> None:
    assert [(e["name"], e["ranges"], e["severity"]) for e in _entries(WORKSPACE)] == [
        ("mcp-workspace", [{"introduced": "0", "fixed": "0.1.13"}], "HIGH")]
    assert [(e["name"], e["ranges"], e["severity"]) for e in _entries(REVIEW_GRAPH)] == [
        ("code-review-graph", [{"introduced": "0", "fixed": "2.4.0"}], "MEDIUM")]


# ---- the rules ------------------------------------------------------------------------------


def test_the_six_rules() -> None:
    expect = {
        MCPORTER_PIN: (Severity.MEDIUM, [MCPORTER]),
        STATA_PIN: (Severity.HIGH, [STATA]),
        WORKSPACE_PIN: (Severity.HIGH, [WORKSPACE]),
        GRAPH_PIN: (Severity.MEDIUM, [REVIEW_GRAPH]),
        ONEMCP_PIN: (Severity.MEDIUM, [ONE_MCP]),
        MESH_PIN: (Severity.HIGH, list(AGENT_MESH)),
    }
    for rule_id, (severity, cves) in expect.items():
        rule = RULES[rule_id]
        assert (rule.severity, rule.cve_references) == (severity, cves), rule_id
        for cve in cves:
            assert cve in rule.description, (rule_id, cve)
            assert [r for r, d in RULES.items() if cve in d.cve_references] == [rule_id], cve
    assert set(PACKAGE_PINS) - {GRAPH_PIN} <= PIN_TABLE_FIXABLE
    assert not {GRAPH_PIN, ONEMCP_PIN, MESH_PIN} & PIN_TABLE_FIXABLE
    for ident in (QUARKUS, WORDPRESS, GIT_ADVISORY, *N8N_CVES, *N8N_CVES.values(), *N8N_GHSA):
        assert not [r for r, d in RULES.items() if ident in (*d.cve_references, *d.incident_references)], ident


def test_the_pin_rows() -> None:
    rows = {p.rule_id: (p.names, p.floor, p.introduced, p.also, p.requires_version, p.ecosystem, p.no_release)
            for p in mcp_cve_pins_2026_07._PINS}
    assert rows[MCPORTER_PIN] == (("mcporter",), (0, 20, 1), (0, 11, 0), (), True, "js", False)
    assert rows[STATA_PIN] == (("stata-mcp",), (1, 23, 0), (1, 13, 41), (), True, "py", False)
    assert rows[WORKSPACE_PIN] == (("mcp-workspace",), (0, 1, 13), None, (), True, "py", False)
    assert rows[GRAPH_PIN] == (("code-review-graph",), (2, 4, 0), None, (), True, "py", True)
    # The 1.19.0 rule for the other two stata-mcp records keeps its floor.
    assert rows[OLD_STATA_PIN][1] == (1, 19, 0)


def test_the_image_rows() -> None:
    rows = sorted((p.image, p.floor, p.introduced, p.cves, p.floating_affected)
                  for p in container_image_pins._PINS if p.rule_id in (ONEMCP_PIN, MESH_PIN))
    assert rows == [
        ("buru2020/one-mcp", (1, 0, 14), None, (ONE_MCP,), True),
        (f"{MESH}-control-plane", (0, 3, 0), None, (_cve(158229), _cve(158230)), False),
        (f"{MESH}-node", (0, 3, 0), None, (_cve(158226), _cve(158227), _cve(158228)), False),
        (f"{MESH}-router", (0, 3, 0), (0, 2, 0), (_cve(158227),), False),
    ]


@pytest.mark.parametrize(("fixture", "rule_id", "severity"), [
    ("cve-2026-159434-mcporter", MCPORTER_PIN, Severity.MEDIUM),
    ("cve-2026-159269-stata-mcp", STATA_PIN, Severity.HIGH),
    ("cve-2026-158812-mcp-workspace", WORKSPACE_PIN, Severity.HIGH),
    ("cve-2026-158880-code-review-graph", GRAPH_PIN, Severity.MEDIUM),
    ("cve-2026-159135-one-mcp", ONEMCP_PIN, Severity.MEDIUM),
    ("cve-2026-158226-agentmesh", MESH_PIN, Severity.HIGH),
])
def test_fixtures_positive_and_negative(fixture: str, rule_id: str, severity: Severity) -> None:
    """The vulnerable fixture states the last affected release and is reported by the new rule
    alone among the pin and feed rules; the negative one is reported by none of them. A
    package.json also draws the licence and lockfile rules, which say nothing of the release."""
    ours = {*NEW_RULES, OLD_STATA_PIN, KNOWN}
    found = [(f.rule_id, f.severity) for f in run_scan(CVES / fixture / "vulnerable").findings
             if f.rule_id in ours or "CVE" in f.rule_id]
    assert found == [(rule_id, severity)]
    assert not [f for f in run_scan(CVES / fixture / "negative").findings if f.rule_id in ours or "CVE" in f.rule_id]


# ---- mcporter -------------------------------------------------------------------------------


@pytest.mark.parametrize(("version", "fires"), [
    ("0.10.2", False),     # no `serve` command
    ("0.11.0", True),      # dist/serve.js and serveHttp() arrive
    ("0.20.0", True),      # the last affected release
    ("0.20.1", False),     # bridgeRequestUrl() answers 403 to another Host or Origin
    ("^0.20.0", True),     # admits 0.20.0
    ("^0.11.0", True),
    (">=0.20.1", False),
    ("latest", False),     # 0.20.1 on 2026-12-26
    ("*", False),
])
def test_mcporter_versions(tmp_path: Path, version: str, fires: bool) -> None:
    assert (MCPORTER_PIN in _pins(_write(tmp_path, *_npm("mcporter", version)))) is fires


def test_mcporter_npx_launch_and_registries(tmp_path: Path) -> None:
    launch = {"mcpServers": {"m": {"command": "npx", "args": ["-y", "mcporter@0.20.0", "serve", "--http"]}}}
    assert MCPORTER_PIN in _pins(_write(tmp_path / "a", ".mcp.json", json.dumps(launch)))
    unversioned = {"mcpServers": {"m": {"command": "npx", "args": ["-y", "mcporter", "serve"]}}}
    assert MCPORTER_PIN not in _pins(_write(tmp_path / "b", ".mcp.json", json.dumps(unversioned)))
    # PyPI has no mcporter: the npm rule does not read requirements files.
    assert MCPORTER_PIN not in _pins(_write(tmp_path / "c", "requirements.txt", "mcporter==0.20.0\n"))


@pytest.mark.parametrize(("version", "pinned", "feed"), [
    ("0.10.2", False, False), ("0.11.0", True, False), ("0.20.0", True, False), ("0.20.1", False, False),
])
def test_mcporter_after_aak_update_is_reported_once(tmp_path: Path, version: str, pinned: bool,
                                                    feed: bool) -> None:
    """NVD's entry is MEDIUM over the pin's own range, so on every line the pin reports the
    feed's finding stands down, and elsewhere neither reports it."""
    _update(MCPORTER)
    root = _write(tmp_path, *_npm("mcporter", version))
    findings = run_scan(project_root=root).findings
    assert (MCPORTER_PIN in {f.rule_id for f in findings}) is pinned
    assert (MCPORTER in {i for f in findings if f.rule_id == KNOWN for i in evidence_ids(f.evidence)}) is feed
    assert (MCPORTER in _known(root)) is (pinned or feed)


# ---- stata-mcp ------------------------------------------------------------------------------


@pytest.mark.parametrize(("line", "fires", "old"), [
    ("stata-mcp==1.13.40", False, True),    # one quoted command string: `&` stays inside the quotes
    ("stata-mcp==1.13.41", True, True),     # a list with shell=True: list2cmdline leaves `&` bare
    ("stata-mcp==1.18.0", True, True),      # both flaws
    ("stata-mcp==1.19.0", True, False),     # the older rule's fix
    ("stata-mcp==1.22.0", True, False),     # the last affected release
    ("stata-mcp==1.23.0", False, False),    # the batch file is named with a uuid4
    ("stata-mcp==1.25.3", False, False),
    ("stata_mcp==1.22.0", True, False),     # PEP 503 spelling
    ("stata-mcp[all]==1.22.0", True, False),
    ("stata-mcp>=1.20", True, False),       # admits 1.22.0
    ("stata-mcp>=1.23", False, False),
    ("stata-mcp", False, True),             # `latest` (1.25.3) is fixed; the older rule reports no version
])
def test_stata_requirements(tmp_path: Path, line: str, fires: bool, old: bool) -> None:
    pins = _pins(_write(tmp_path, "requirements.txt", line + "\n"))
    assert ((STATA_PIN in pins), (OLD_STATA_PIN in pins)) == (fires, old)


def test_stata_uvx_launch_and_npm(tmp_path: Path) -> None:
    launch = {"mcpServers": {"s": {"command": "uvx", "args": ["stata-mcp==1.22.0"]}}}
    assert STATA_PIN in _pins(_write(tmp_path / "a", ".mcp.json", json.dumps(launch)))
    assert STATA_PIN not in _pins(_write(tmp_path / "b", *_npm("stata-mcp", "1.22.0")))


def test_stata_aak_update_adds_nothing(tmp_path: Path) -> None:
    _update(STATA)
    assert _known(_write(tmp_path, "requirements.txt", "stata-mcp==1.22.0\n")) == {}


# ---- mcp-workspace and code-review-graph ----------------------------------------------------


@pytest.mark.parametrize(("line", "rule_id", "fires"), [
    ("mcp-workspace==0.1.2", WORKSPACE_PIN, True),        # the first release
    ("mcp-workspace==0.1.12", WORKSPACE_PIN, True),       # the last affected release
    ("mcp-workspace==0.1.13", WORKSPACE_PIN, False),      # rejects `..`, checks the resolved path
    ("mcp_workspace==0.1.6", WORKSPACE_PIN, True),
    ("mcp-workspace>=0.1.10", WORKSPACE_PIN, True),
    ("mcp-workspace", WORKSPACE_PIN, False),              # `latest` (0.1.13) is fixed
    ("code-review-graph==1.2.0", GRAPH_PIN, True),        # the first release
    ("code-review-graph==2.3.9", GRAPH_PIN, True),        # the last affected release
    ("code-review-graph==2.4.0", GRAPH_PIN, False),       # path_within_repo
    ("code-review-graph==2.4.0.1", GRAPH_PIN, False),
    ("code_review_graph==2.0.0", GRAPH_PIN, True),
    ("code-review-graph>=2.3", GRAPH_PIN, True),
    ("code-review-graph", GRAPH_PIN, False),              # `latest` (2.4.0.1) is fixed
])
def test_workspace_and_graph_requirements(tmp_path: Path, line: str, rule_id: str, fires: bool) -> None:
    assert (rule_id in _pins(_write(tmp_path, "requirements.txt", line + "\n"))) is fires


def test_code_review_graph_names_2_4_0_1_and_aak_fix_leaves_it(tmp_path: Path) -> None:
    """2.4.0 ends the pin's flaw and has three later HIGH advisories, fixed in 2.4.0.1. `aak fix`
    writes a pin's floor, which three numbers cannot move past 2.4.0, so it leaves the line alone;
    mcp-workspace beside it shows the raise ran."""
    root = _write(tmp_path, "requirements.txt", "code-review-graph==2.3.9\nmcp-workspace==0.1.12\n")
    (finding,) = [f for f in mcp_cve_pins_2026_07.scan(root)[0] if f.rule_id == GRAPH_PIN]
    assert "take 2.4.0.1" in finding.evidence and "2.4.0.1 or later" in RULES[GRAPH_PIN].remediation
    result = CliRunner().invoke(cli, ["fix", "--unsafe-fixes", str(root)])
    assert result.exit_code == 0, result.output
    text = (root / "requirements.txt").read_text(encoding="utf-8")
    assert text.splitlines()[0] == "code-review-graph==2.3.9" and "mcp-workspace==0.1.12" not in text


def test_the_projects_own_advisory_stands_down_beside_the_pin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """GHSA-7fw4-2xhw-8m89 is the project's advisory for the pin's record and has no CVE on it."""
    ghsa = "GHSA-7fw4-2xhw-8m89"
    entry = {"id": ghsa, "aliases": [], "ecosystem": "PyPI", "name": "code-review-graph",
             "ranges": [{"introduced": "0", "fixed": "2.4.0"}], "versions": [], "fixed": ["2.4.0"],
             "severity": "MEDIUM", "score": 5.5, "scored_by": "GitHub", "modified": "2026-12-29T23:46:23Z",
             "source": "repo", "repo": "tirth8205/code-review-graph",
             "url": f"https://github.com/tirth8205/code-review-graph/security/advisories/{ghsa}"}
    path = _write(tmp_path / "feed", "advisories.json", json.dumps({
        "generated_at": "2026-12-31T00:00:00Z", "source": "test", "entries": [], "nvd": [], "launch": [],
        "repo_advisories": [entry]})) / "advisories.json"
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", path)
    root = _write(tmp_path / "p", "requirements.txt", "code-review-graph==2.3.9\n")
    assert _known(root) == {ghsa: "medium"}
    assert {f.rule_id for f in run_scan(project_root=root, rules=[KNOWN, GRAPH_PIN]).findings} == {GRAPH_PIN}


@pytest.mark.parametrize(("line", "cve", "rule_id", "level"), [
    ("mcp-workspace==0.1.12", WORKSPACE, WORKSPACE_PIN, "high"),
    ("code-review-graph==2.3.9", REVIEW_GRAPH, GRAPH_PIN, "medium"),
])
def test_the_feed_finding_stands_down_beside_the_pin(tmp_path: Path, line: str, cve: str, rule_id: str,
                                                      level: str) -> None:
    """The feed reports each record at the pin's own severity over the pin's own range, so a
    full scan reports the flaw once, by the pin."""
    _update(WORKSPACE, REVIEW_GRAPH)
    root = _write(tmp_path, "requirements.txt", line + "\n")
    assert _known(root) == {cve: level}
    findings = run_scan(project_root=root).findings
    assert {f.rule_id: f.severity.value for f in findings if f.rule_id in (rule_id, KNOWN)} == {rule_id: level}


# ---- the images -----------------------------------------------------------------------------


@pytest.mark.parametrize(("image", "fires"), [
    ("buru2020/one-mcp:v0.1.25", True),          # the oldest tag
    ("buru2020/one-mcp:v1.0.13", True),          # the newest release, unfixed
    ("buru2020/one-mcp:1.0.13", True),
    ("buru2020/one-mcp:latest", True),           # the v1.0.13 digest on 2026-12-26
    ("buru2020/one-mcp", True),
    ("buru2020/one-mcp:v1.0.14", False),         # a release past the pin
    ("buru2020/one-mcp:${ONE_MCP_TAG}", False),  # states no version
    ("docker.io/buru2020/one-mcp:v1.0.13", False),
])
def test_one_mcp_tags(tmp_path: Path, image: str, fires: bool) -> None:
    assert (ONEMCP_PIN in _images(_write(tmp_path, *_compose(image)))) is fires


@pytest.mark.parametrize(("image", "named"), [
    (f"{MESH}-node:v0.1.0-rc.10", (158226, 158227, 158228)),   # the first tag, read as 0.1.0
    (f"{MESH}-node:v0.1.1", (158226, 158227, 158228)),
    (f"{MESH}-node:v0.2.0", (158226, 158227, 158228)),
    (f"{MESH}-node:v0.3.0", ()),
    (f"{MESH}-node:v0.4.0", ()),
    (f"{MESH}-node:latest", ()),       # a build of main after v0.4.0
    (f"{MESH}-node:main", ()),
    (f"{MESH}-node:stable", ()),       # v0.4.0
    (f"{MESH}-node:3f2a9c1", ()),      # a commit-hash tag states no version
    (f"{MESH}-node", ()),
    (f"{MESH}-router:v0.1.1", ()),     # reads no MCP body before v0.2.0
    (f"{MESH}-router:v0.2.0", (158227,)),
    (f"{MESH}-router:v0.3.0", ()),
    (f"{MESH}-control-plane:v0.1.0", (158229, 158230)),
    (f"{MESH}-control-plane:v0.2.0", (158229, 158230)),
    (f"{MESH}-control-plane:v0.3.0", ()),
    (f"{MESH}-console:v0.2.0", ()),    # calls none of the affected code
])
def test_agent_mesh_tags(tmp_path: Path, image: str, named: tuple[int, ...]) -> None:
    found = _images(_write(tmp_path, *_compose(image)))
    if not named:
        assert MESH_PIN not in found
        return
    assert set(re.findall(r"CVE-\d{4}-\d+", found[MESH_PIN])) == {_cve(n) for n in named}


def test_nothing_else_reports_the_two_images(tmp_path: Path) -> None:
    for n, image in enumerate(("buru2020/one-mcp:v1.0.13", f"{MESH}-node:v0.2.0", f"{MESH}-control-plane:v0.2.0")):
        findings = run_scan(project_root=_write(tmp_path / str(n), *_compose(image))).findings
        assert {f.rule_id for f in findings if "CVE" in f.rule_id or f.rule_id.startswith("AAK-KNOWN")} == (
            {ONEMCP_PIN} if n == 0 else {MESH_PIN}), image


# ---- the records left to the feed or not reported -------------------------------------------


@pytest.fixture
def repo_bundled(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A bundled feed holding only what the n8n and servers rows read from the saved pages, with
    the saved CVE record of each advisory whose start the feed would otherwise guess, as the
    refresh reads them (`advisory_feed.release_line_record`)."""
    rows = advisory_feed.load_repo_sources()

    def record(advisory: dict[str, Any], repo: str) -> dict[str, list[Any]] | None:
        cve = advisory_feed.release_line_record(advisory, repo, rows)
        return nvd_feed.repo_record_ranges(_nvd(cve), repo, advisory_feed.ADVISORY_ECOSYSTEMS) if cve else None

    entries = [e for repo, name in (("n8n-io/n8n", N8N_PAGE), ("modelcontextprotocol/servers", GIT_PAGE))
               for a in _page(name) for e in advisory_feed.repo_advisory_entries(a, repo, rows, record(a, repo))]
    path = tmp_path / "feed" / "advisories.json"
    path.parent.mkdir()
    path.write_text(json.dumps({"generated_at": "2026-12-26T06:00:00Z", "source": "test", "entries": [], "nvd": [],
                                "launch": [], "repo_advisories": entries}), encoding="utf-8")
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", path)
    return path


def test_the_canned_pages() -> None:
    n8n = {a["ghsa_id"]: a for a in _page(N8N_PAGE)}
    assert set(n8n) == {*N8N_CVES.values(), *N8N_GHSA}
    for cve, ghsa in N8N_CVES.items():
        assert n8n[ghsa]["cve_id"] == cve
    for ghsa in N8N_GHSA:
        assert n8n[ghsa]["cve_id"] is None
    assert {a["published_at"][:10] for a in n8n.values()} == {"2026-11-13", "2026-12-10"}
    (git,) = _page(GIT_PAGE)
    assert (git["ghsa_id"], git["cve_id"], git["severity"], git["published_at"]) == (
        GIT_ADVISORY, None, "high", "2026-12-25T23:50:44Z")
    assert [(v["package"]["ecosystem"], v["package"]["name"], v["vulnerable_version_range"])
            for v in git["vulnerabilities"]] == [("pip", "mcp-server-git", "<= 2026.12.18")]


@pytest.mark.parametrize(("version", "named"), [
    ("1.123.82", {"GHSA-2hp6-wg77-qcr7": "medium", _cve(130166): "high", "GHSA-wmc2-39vm-5q69": "high",
                  "GHSA-fjj8-gr6h-jqvj": "medium", _cve(130167): "high", _cve(154447): "high",
                  _cve(154448): "medium", _cve(154449): "medium", "GHSA-892g-7hjg-m9qv": "medium",
                  "GHSA-3gj2-h35g-8228": "medium"}),
    ("1.123.106", {_cve(130167): "high", _cve(154447): "high", _cve(154448): "medium", _cve(154449): "medium",
                   "GHSA-892g-7hjg-m9qv": "medium", "GHSA-3gj2-h35g-8228": "medium"}),
    ("2.13.0", {_cve(130166): "high", "GHSA-2hp6-wg77-qcr7": "medium", "GHSA-wmc2-39vm-5q69": "high",
                "GHSA-fjj8-gr6h-jqvj": "medium", _cve(130167): "high", _cve(154447): "high",
                _cve(154448): "medium", _cve(154449): "medium", "GHSA-892g-7hjg-m9qv": "medium",
                "GHSA-3gj2-h35g-8228": "medium"}),
    ("2.42.0", {"GHSA-2hp6-wg77-qcr7": "medium", "GHSA-wmc2-39vm-5q69": "high", "GHSA-fjj8-gr6h-jqvj": "medium",
                _cve(130167): "high", _cve(154447): "high", _cve(154448): "medium",
                "GHSA-892g-7hjg-m9qv": "medium", "GHSA-3gj2-h35g-8228": "medium"}),
    ("2.48.3", {"GHSA-wmc2-39vm-5q69": "high", "GHSA-fjj8-gr6h-jqvj": "medium", _cve(154447): "high",
                _cve(154448): "medium", "GHSA-892g-7hjg-m9qv": "medium", "GHSA-3gj2-h35g-8228": "medium"}),
    # The record of CVE-2026-130167 starts the advisory's `< 3.2.2` at 2.49.0, which the
    # release-line reading alone would start at 3.0.0 (tests/test_repo_advisory_record_floor.py).
    ("2.49.0", {"GHSA-wmc2-39vm-5q69": "high", "GHSA-fjj8-gr6h-jqvj": "medium", _cve(130167): "high",
                _cve(154447): "high", _cve(154448): "medium", "GHSA-892g-7hjg-m9qv": "medium",
                "GHSA-3gj2-h35g-8228": "medium"}),
    ("2.50.1", {"GHSA-wmc2-39vm-5q69": "high", "GHSA-fjj8-gr6h-jqvj": "medium", _cve(130167): "high",
                _cve(154447): "high", _cve(154448): "medium", "GHSA-892g-7hjg-m9qv": "medium",
                "GHSA-3gj2-h35g-8228": "medium"}),
    ("2.50.8", {"GHSA-wmc2-39vm-5q69": "high", "GHSA-fjj8-gr6h-jqvj": "medium", _cve(130167): "high",
                _cve(154447): "high", _cve(154448): "medium", "GHSA-892g-7hjg-m9qv": "medium"}),
    ("2.50.9", {_cve(130167): "high"}),
    ("2.50.20", {_cve(130167): "high"}),
])
def test_n8n_s_ten_advisories(tmp_path: Path, repo_bundled: Path, version: str, named: dict[str, str]) -> None:
    root = _write(tmp_path, *_npm("n8n", version))
    assert _rated(root) == named
    if named:
        (finding,) = [f for f in run_scan(project_root=root, rules=[KNOWN]).findings]
        assert finding.severity.value == max(named.values(), key=["medium", "high"].index)


@pytest.mark.parametrize(("version", "named"), [
    ("2026.11.18", {GIT_ADVISORY: "high"}),
    ("2026.12.18", {GIT_ADVISORY: "high"}),
    ("2026.12.25", {}),
])
def test_mcp_server_git_s_advisory(tmp_path: Path, repo_bundled: Path, version: str, named: dict[str, str]) -> None:
    root = _write(tmp_path, "requirements.txt", f"mcp-server-git=={version}\n")
    assert _rated(root) == named
    # The pin's floor is another flaw's, so it reports none of these releases.
    assert GIT_PIN not in _pins(root)


def test_quarkus_and_wordpress_are_reported_by_nothing(tmp_path: Path) -> None:
    _update(QUARKUS, WORDPRESS)
    gradle = 'dependencies {\n    implementation("io.quarkiverse.mcp:quarkus-mcp-server-http:1.8.0")\n}\n'
    findings = run_scan(project_root=_write(tmp_path, "build.gradle.kts", gradle)).findings
    assert not {i for f in findings for i in evidence_ids(f.evidence)} & {QUARKUS, WORDPRESS}


# ---- the watcher ----------------------------------------------------------------------------


def _watcher() -> Any:
    spec = importlib.util.spec_from_file_location("cve_watcher_batch_1226", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MAX_NEW_PER_RUN = 100   # measures the dedup, not the cap
    return module


_PAGES = {"modelcontextprotocol/servers": GIT_PAGE, "n8n-io/n8n": N8N_PAGE}
#: Wide enough to reach n8n's advisories of 13 November: this measures the dedup, not the window.
_WINDOW = 24 * 50


def _repo_http(url: str, _token: str) -> object:
    for repo, name in _PAGES.items():
        if f"/repos/{repo}/security-advisories" in url:
            return _page(name)
    return []


def _dry_run(w: Any, ledger: Path, state: Path) -> list[dict[str, Any]]:
    records = [{"cve": _nvd(cve)} for cve in NVD_RECORDS]
    # NVD's keyword search finds the four records whose text names MCP, not n8n's two: a keyword hit
    # the text filter drops is taken as found, and would hide n8n's advisories of the same CVE.
    keyword = [r for r in records if r["cve"]["id"] in (MCPORTER, QUARKUS, STATA, WORDPRESS)]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: keyword,
        osv_source=lambda _suppressed: [],
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": records}], window_hours=_WINDOW, now=NOW),
        repo_source=lambda suppressed: w.repo_advisory_records(
            suppressed, sources=[s for s in w.advisory_feed.load_repo_sources() if s.repo in _PAGES],
            http=_repo_http, token="t", window_hours=_WINDOW, now=NOW),
    )
    return sorted(found, key=lambda entry: str(entry["id"]))


_HEADING = re.compile(r"\n## 2026-12-26 \((?:unreleased|v\d+\.\d+\.\d+)\): 15 records, 4 filed as #1615 to #1617 and #1652")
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
    assert set(ROWS) <= w._already_tracked()
    assert _dry_run(w, LEDGER, tmp_path / "state.json") == []


def test_without_this_section_the_watcher_files_these(tmp_path: Path) -> None:
    """Every NVD record and repository advisory here. mcp-server-git's advisory and seven of n8n's
    come titled as a stale floor, against pins whose floors are their own records' fixes. The four
    issues were filed from the tracker, which this offline run does not read."""
    (tmp_path / "ledger.md").write_text(_without_section(), encoding="utf-8")
    found = _dry_run(_watcher(), tmp_path / "ledger.md", tmp_path / "state.json")
    assert [entry["id"] for entry in found] == sorted(ROWS)
    stale = {entry["id"]: entry["title"].split(": ", 1)[1].split(", ")[0]
             for entry in found if entry.get("title", "").startswith("pin floor stale: ")}
    assert stale == {GIT_ADVISORY: GIT_PIN, **{i: N8N_PIN for i in (
        _cve(130167), _cve(154447), _cve(154448), "GHSA-3gj2-h35g-8228", "GHSA-892g-7hjg-m9qv",
        "GHSA-fjj8-gr6h-jqvj", "GHSA-wmc2-39vm-5q69")}}


# ---- the ledger -----------------------------------------------------------------------------


def _rows() -> dict[str, str]:
    return {line.split(" | ")[0][2:]: line for line in _section().splitlines()
            if line.startswith(("| CVE-", "| GHSA-"))}


def _cvss(row: str) -> float:
    cell = row.split(" | ")[1].split(" ")[0]
    return -1.0 if cell == "n/a" else float(cell)


def test_one_row_per_record_by_score() -> None:
    rows = _rows()
    assert set(rows) == set(ROWS) and len(rows) == 15
    scores = [_cvss(row) for row in rows.values()]
    assert scores == sorted(scores, reverse=True)
    for ident, row in rows.items():
        issue = f"#{ISSUES[ident]}" if ident in ISSUES else "not filed"
        assert row.rstrip().endswith(f"| {issue} |"), row
        assert ("out of scope" in row.lower()) is (ident == WORDPRESS), ident
        assert ("**Not reported**" in row) is (ident == QUARKUS), ident
        assert ("**New pin**" in row) is (ident in (MCPORTER, STATA)), ident
    assert f"**New pin** `{MCPORTER_PIN}` (MEDIUM): " in rows[MCPORTER]
    assert f"**New pin** `{STATA_PIN}` (HIGH): " in rows[STATA]
    for cve, ghsa in N8N_CVES.items():
        assert f"repository's advisory ({ghsa})" in rows[cve], cve


def test_the_heading_counts_match_the_rows() -> None:
    rows = _rows()
    filed = [i for i in rows if i in ISSUES]
    feed = [i for i, r in rows.items() if "**Advisory feed**" in r]
    pinned = [i for i, r in rows.items() if "**New pin**" in r]
    quiet = [i for i, r in rows.items() if "**Not reported**" in r]
    out = [i for i, r in rows.items() if "**Out of scope**" in r]
    assert len(feed) + len(pinned) + len(quiet) + len(out) == len(rows)
    heading = _section().splitlines()[1]
    assert _LABEL.sub("(LABEL)", heading, count=1) == (
        f"## 2026-12-26 (LABEL): {len(rows)} records, {len(filed)} filed as #1615 to #1617 and #1652, "
        f"{len(rows) - len(filed)} the watcher has not filed, {len(pinned)} pinned by new rules, "
        f"{len(feed)} left to the advisory feed, {len(quiet)} not reported, {len(out)} out of scope, "
        f"{len(NEW_RULES)} new rules")


def test_the_section_names_no_record_another_section_names() -> None:
    """The records it re-answers keep the 24 Dec section's rows, and the rules that pin them are
    named in words: their ids embed those records, and an id written here would stop that section's
    test from seeing the watcher file them without it."""
    named = set(_IDS.findall(_section()))
    assert named == {*ROWS, *N8N_CVES.values()}
    assert not named & set(_IDS.findall(_without_section()))
    for rule_id in (WORKSPACE_PIN, GRAPH_PIN, ONEMCP_PIN, MESH_PIN, OLD_STATA_PIN, GIT_PIN, N8N_PIN):
        assert rule_id not in _section(), rule_id


def test_the_section_states_what_was_read() -> None:
    section = " ".join(_section().split())
    for words in ("Dry runs of the watcher on `main` (a85621230) between 03:09 and 03:59 UTC on 2026-12-26",
                  "Over 21 days they printed 49, over 60 days 117 and over 119 days 602",
                  "0.10.2 has no `serve` command; 0.11.0, published 2026-05-14, adds dist/serve.js",
                  "1.13.26 to 1.13.40 run it as one command string",
                  "1.13.41 passes a list with `shell=True`",
                  "1.23.0 (ac3b6f6a, PR 101) names the batch file with a uuid4",
                  "Its main branch (097e462d, of 2026-12-21)",
                  "a WordPress site's plugin headers would reopen it",
                  "published on PyPI at 23:46 UTC that day",
                  "The release-line reading starts that range at 3.0.0",
                  "0.1.13 rejects any `..` segment and checks the resolved path",
                  "the fix, 905de3f8 of 2026-12-23, is in no release",
                  "the router reads MCP bodies through `api.InspectMCPHTTPRequestBody` only from v0.2.0",
                  "with this section it files none"):
        assert words in section, words
    assert not re.search(r"\{[a-z_]+\}", _section())


def test_the_section_sits_at_the_top_of_the_ledger() -> None:
    text, start, _end = _bounds()
    assert all(m.group(1) >= "2026-12-26" for m in _DATED.finditer(text) if m.start() < start)


def _latency() -> Any:
    spec = importlib.util.spec_from_file_location("cve_latency_batch_1226", REPO / "scripts" / "cve_latency.py")
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_latency_page_reads_the_rows() -> None:
    shipped, out_of_scope = _latency().parse_ledger(LEDGER.read_text(encoding="utf-8"))
    for cve in (*NVD_RECORDS, *N8N_UNPUBLISHED):
        if cve == WORDPRESS:
            assert cve in out_of_scope and cve not in shipped
            continue
        assert cve in shipped and cve not in out_of_scope, cve
        assert shipped[cve][0].isoformat() == "2026-12-26", cve


def test_the_published_dates_come_from_the_saved_records() -> None:
    published = json.loads((REPO / "docs" / "data" / "cve-published.json").read_text(encoding="utf-8"))
    for cve in NVD_RECORDS:
        assert published[cve] == _nvd(cve)["published"], cve
    for cve in N8N_UNPUBLISHED:
        assert cve not in published, cve


def test_the_changelog_lines_sit_above_0_7_16() -> None:
    """Unreleased when written, and in a later release than 0.7.16 since."""
    text = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    unreleased, released = text.index("## [Unreleased]"), text.index("\n## [0.7.16]")
    for rule_id in NEW_RULES:
        assert unreleased < text.index(rule_id) < released, rule_id


def test_the_quiet_cases_name_each_rule(tmp_path: Path) -> None:
    """Each new rule stays quiet on its fixed release, its first unaffected one or another image."""
    quiet = (
        (MCPORTER_PIN, _npm("mcporter", "0.20.1")),
        (STATA_PIN, ("requirements.txt", "stata-mcp==1.23.0\n")),
        (WORKSPACE_PIN, ("requirements.txt", "mcp-workspace==0.1.13\n")),
        (GRAPH_PIN, ("requirements.txt", "code-review-graph==2.4.0\n")),
        (ONEMCP_PIN, _compose("docker.io/buru2020/one-mcp:v1.0.13")),
        (MESH_PIN, _compose(f"{MESH}-console:v0.2.0")),
    )
    for n, (rule_id, (name, text)) in enumerate(quiet):
        findings = run_scan(project_root=_write(tmp_path / str(n), name, text)).findings
        assert rule_id not in {f.rule_id for f in findings}, rule_id
