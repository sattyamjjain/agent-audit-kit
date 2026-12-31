"""The 30 Dec 2026 ledger section, in CHANGELOG.cves.md: Pulumi's MCP server gets a pin for its two records,
agent-infra's commands and filesystem servers get one for a launch with `--port`, and four container images
get one each. The MCP Registry's record is left to the advisory feed; Skyphone and three Linux kernel records
are out of scope.

NVD's records are saved, unedited, under tests/fixtures/nvd_cna. Nothing here touches the network or the
shipped feed.
"""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit import advisory_feed, nvd_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.rules.fixable import PIN_TABLE_FIXABLE
from agent_audit_kit.scanners import container_image_pins, mcp_cve_pins_2026_07
from agent_audit_kit.scanners.known_vulns import evidence_ids

HERE = Path(__file__).parent
REPO = HERE.parent
CVES = HERE / "fixtures" / "cves"
LEDGER = REPO / "CHANGELOG.cves.md"
KNOWN = "AAK-KNOWN-VULN-001"
PULUMI, PULUMI_FLAG = "CVE-2026-82515", "CVE-2026-82516"
OPEN_PORT = "CVE-2026-81735"
PULUMI_PIN, OPEN_PORT_PIN = "AAK-MCP-PULUMI-CVE-2026-82515-001", "AAK-MCP-AGENTINFRA-CVE-2026-81735-001"
FS_PIN = "AAK-MCP-AGENTINFRA-FS-CVE-2026-150238-001"
MAGPIE, CODER, REGISTRY = "CVE-2026-162057", "CVE-2026-162053", "CVE-2026-162304"
SQLBOT, CLOUDPODS, SKYPHONE = "CVE-2026-161588", "CVE-2026-162302", "CVE-2026-161875"
KERNEL = ("CVE-2026-157776", "CVE-2026-157844", "CVE-2026-161710")
IMAGE_PINS = {MAGPIE: "AAK-MCP-MAGPIE-CVE-2026-162057-001", CODER: "AAK-MCP-CODER-CVE-2026-162053-001",
              SQLBOT: "AAK-MCP-SQLBOT-CVE-2026-161588-001", CLOUDPODS: "AAK-MCP-CLOUDPODS-CVE-2026-162302-001"}
PINNED = {PULUMI: PULUMI_PIN, PULUMI_FLAG: PULUMI_PIN, OPEN_PORT: OPEN_PORT_PIN, **IMAGE_PINS}
ROWS = {*PINNED, REGISTRY, SKYPHONE, *KERNEL}
ISSUES = {OPEN_PORT: 661, PULUMI: 1737, SKYPHONE: 1738, MAGPIE: 1739, PULUMI_FLAG: 1740, CODER: 1741,
          CLOUDPODS: 1743, SQLBOT: 1744, REGISTRY: 1745, KERNEL[0]: 1746, KERNEL[1]: 1747}
SCORES = {PULUMI: "9.8", PULUMI_FLAG: "6.5", OPEN_PORT: "10.0", MAGPIE: "7.1", CODER: "5.8", REGISTRY: "4.3",
          SQLBOT: "5.3", CLOUDPODS: "5.3", SKYPHONE: "7.5"}
COMMANDS, FILESYSTEM = "@agent-infra/mcp-server-commands", "@agent-infra/mcp-server-filesystem"
PULUMI_NAME = "@pulumi/mcp-server"


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((HERE / "fixtures" / "nvd_cna" / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


@pytest.fixture
def feed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A bundled feed holding what NVD's records map to."""
    path = tmp_path / "feed" / "advisories.json"
    path.parent.mkdir()
    path.write_text(json.dumps({"generated_at": "2026-12-30T04:00:00Z", "source": "test", "entries": [],
                                "nvd": [e for cve in sorted(ROWS) for e in _entries(cve)],
                                "launch": [], "repo_advisories": []}), encoding="utf-8")
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", path)


def _npm(root: Path, version: str) -> Path:
    root.mkdir(parents=True)
    (root / "package.json").write_text(
        json.dumps({"name": "demo", "version": "1.0.0", "dependencies": {PULUMI_NAME: version}}), encoding="utf-8")
    return root


def _images(tmp_path: Path, image: str) -> dict[str, Severity]:
    (tmp_path / "compose.yaml").write_text(f"services:\n  s:\n    image: {image}\n", encoding="utf-8")
    return {f.rule_id: f.severity for f in container_image_pins.scan(tmp_path)[0]}


def test_the_scores_are_the_records_own() -> None:
    for cve in ROWS:
        metrics = _nvd(cve)["cve"].get("metrics", {}).get("cvssMetricV31", [])
        assert {str(m["cvssData"]["baseScore"]) for m in metrics} == ({SCORES[cve]} if cve in SCORES else set()), cve


# ---- Pulumi --------------------------------------------------------------------------------------


@pytest.mark.parametrize(("version", "by_rule", "by_feed"), [
    ("0.1.5", False, {PULUMI_FLAG}),    # below the CRITICAL record's range: the feed alone
    ("0.1.6", True, set()), ("0.2.0", True, set()), ("^0.2.0", True, set()),
    ("0.3.0", False, set()), (">=0.3.0", False, set()), ("latest", False, set()),
])
def test_pulumi_versions(tmp_path: Path, feed: None, version: str, by_rule: bool, by_feed: set[str]) -> None:
    findings = run_scan(project_root=_npm(tmp_path / "p", version), rules=[KNOWN, PULUMI_PIN]).findings
    assert [f.severity for f in findings if f.rule_id == PULUMI_PIN] == ([Severity.CRITICAL] if by_rule else [])
    assert {i for f in findings if f.rule_id == KNOWN for i in evidence_ids(f.evidence)} == by_feed


def test_the_feed_names_both_records_when_the_rule_is_off(tmp_path: Path, feed: None) -> None:
    findings = run_scan(project_root=_npm(tmp_path / "p", "0.2.0"), rules=[KNOWN]).findings
    assert {i for f in findings for i in evidence_ids(f.evidence)} == {PULUMI, PULUMI_FLAG}


@pytest.mark.parametrize(("args", "reported"), [
    ([f"{PULUMI_NAME}@0.2.0", "http"], True), ([f"{PULUMI_NAME}@0.2.0", "stdio"], True),
    ([f"{PULUMI_NAME}@0.3.0", "http"], False), ([f"{PULUMI_NAME}@latest", "stdio"], False),
])
def test_pulumi_launched_from_an_mcp_config(tmp_path: Path, args: list[str], reported: bool) -> None:
    (tmp_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"pulumi": {"command": "npx", "args": ["-y", *args]}}}), encoding="utf-8")
    found = run_scan(project_root=tmp_path, rules=[PULUMI_PIN]).findings
    assert [f.rule_id for f in found] == ([PULUMI_PIN] if reported else [])


# ---- agent-infra ---------------------------------------------------------------------------------


def _launch(root: Path, *args: str) -> list[str]:
    (root / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"s": {"command": "npx", "args": ["-y", *args]}}}), encoding="utf-8")
    return [f.rule_id for f in run_scan(project_root=root, rules=[OPEN_PORT_PIN, FS_PIN]).findings]


@pytest.mark.parametrize(("args", "reported"), [
    (["@1.1.10", "--port", "8089"], False),                       # its HTTP package listens on loopback
    (["@1.2.0", "--port", "8089"], True), (["@1.2.29", "--port", "8089"], True),
    (["@^1.2.0", "--port", "8089"], True), (["@1.2.29", "--port=8089"], True),
    (["@1.2.30", "--port", "8089"], False),                       # on npm since 30 December, on loopback again
    (["@1.2.30", "--host", "0.0.0.0", "--port", "8089"], False),  # a stated limitation
    (["@latest", "--port", "8089"], False), (["", "--port", "8089"], False),
    (["@1.2.29", "--host", "127.0.0.1", "--port", "8089"], True),  # a stated limitation
    (["@1.2.29", "--host", "0.0.0.0"], False),                     # a stated limitation
    (["@1.2.29"], False), ([""], False),                           # stdio
])
def test_agent_infra_launches(tmp_path: Path, args: list[str], reported: bool) -> None:
    pin = [OPEN_PORT_PIN] if reported else []
    assert _launch(tmp_path, COMMANDS + args[0], *args[1:]) == pin
    assert sorted(_launch(tmp_path, FILESYSTEM + args[0], *args[1:])) == sorted([*pin, FS_PIN])


def test_agent_infra_needs_a_launch_of_a_named_package(tmp_path: Path) -> None:
    assert _launch(tmp_path, "@agent-infra/mcp-server-browser@1.2.29", "--port", "8089") == []
    (tmp_path / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"s": {"command": "mcp-server-commands", "args": ["--port", "8089"]}}}), encoding="utf-8")
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {COMMANDS: "1.2.29"}}), encoding="utf-8")
    assert run_scan(project_root=tmp_path, rules=[OPEN_PORT_PIN]).findings == []


# ---- the images ----------------------------------------------------------------------------------


@pytest.mark.parametrize(("cve", "image", "reported"), [
    (MAGPIE, "ghcr.io/yetone/magpie:0.1.4628", False), (MAGPIE, "ghcr.io/yetone/magpie:0.1.4629", True),
    (MAGPIE, "ghcr.io/yetone/magpie:0.1.7843", True), (MAGPIE, "ghcr.io/yetone/magpie:0.1.7844", False),
    (MAGPIE, "ghcr.io/yetone/magpie:0.1", False), (MAGPIE, "ghcr.io/yetone/magpie:latest", False),
    (MAGPIE, "ghcr.io/yetone/magpie", False), (MAGPIE, "ghcr.io/yetone/magpie-releases:0.1.7000", False),
    (CODER, "ghcr.io/coder/coder:v2.36.12", False), (CODER, "ghcr.io/coder/coder:v2.37.0", True),
    (CODER, "ghcr.io/coder/coder:v2.37.15-amd64", True), (CODER, "ghcr.io/coder/coder:v2.37", True),
    (CODER, "ghcr.io/coder/coder:v2.38.0", False), (CODER, "ghcr.io/coder/coder:latest", False),
    (CODER, "ghcr.io/coder/coder-preview:v2.37.0", False),
    (SQLBOT, "dataease/sqlbot:v1.10.0", False), (SQLBOT, "dataease/sqlbot:v1.10.1", True),
    (SQLBOT, "dataease/sqlbot:v1.10.4", True), (SQLBOT, "dataease/sqlbot:v1.10.5", False),
    (SQLBOT, "dataease/sqlbot:v1", False),
    (CLOUDPODS, "yunion/llm:v4.0.3", False), (CLOUDPODS, "yunion/llm:v4.0.4", True),
    (CLOUDPODS, "yunion/llm:v4.0.4-arm64", True), (CLOUDPODS, "yunion/llm:v4.0.5-rc.8", False),
    (CLOUDPODS, "yunion/llm:v4.1.0-rc.4", False),
    (CLOUDPODS, "registry.cn-beijing.aliyuncs.com/yunionio/llm:v4.0.4", True),
])
def test_image_tags(tmp_path: Path, cve: str, image: str, reported: bool) -> None:
    severity = Severity.HIGH if cve == MAGPIE else Severity.MEDIUM
    assert _images(tmp_path, image) == ({IMAGE_PINS[cve]: severity} if reported else {})


def test_the_feed_reports_the_mcp_registry_module(tmp_path: Path, feed: None) -> None:
    for version, ids in (("v1.8.56", {REGISTRY}), ("v1.8.57", set())):
        root = tmp_path / version
        root.mkdir()
        (root / "go.mod").write_text(
            f"module example.invalid/x\n\ngo 1.24\n\nrequire github.com/modelcontextprotocol/registry {version}\n",
            encoding="utf-8")
        found = run_scan(project_root=root, rules=[KNOWN]).findings
        assert {i for f in found for i in evidence_ids(f.evidence)} == ids, version
        assert {f.severity for f in found} <= {Severity.MEDIUM}


# ---- fixtures and rules --------------------------------------------------------------------------


@pytest.mark.parametrize(("fixture", "rule_id"), [
    ("cve-2026-82515-pulumi-mcp-server", PULUMI_PIN), ("cve-2026-81735-agent-infra", OPEN_PORT_PIN),
    ("cve-2026-162057-magpie", IMAGE_PINS[MAGPIE]), ("cve-2026-162053-coder", IMAGE_PINS[CODER]),
    ("cve-2026-161588-sqlbot", IMAGE_PINS[SQLBOT]), ("cve-2026-162302-cloudpods-llm", IMAGE_PINS[CLOUDPODS]),
])
def test_fixtures_positive_and_negative(feed: None, fixture: str, rule_id: str) -> None:
    for side, expected in (("vulnerable", [rule_id]), ("negative", [])):
        found = run_scan(project_root=CVES / fixture / side).findings
        assert [f.rule_id for f in found if "CVE" in f.rule_id or f.rule_id == KNOWN] == expected, side


def test_each_record_is_cited_by_its_rule_alone() -> None:
    for cve in ROWS:
        assert [r.rule_id for r in RULES.values() if cve in r.cve_references] == ([PINNED[cve]] if cve in PINNED else []), cve
    assert PULUMI_PIN in PIN_TABLE_FIXABLE and not {OPEN_PORT_PIN, *IMAGE_PINS.values()} & PIN_TABLE_FIXABLE


def test_the_rows_of_the_pin_tables() -> None:
    (npm,) = [p for p in mcp_cve_pins_2026_07._PINS if p.rule_id == PULUMI_PIN]
    assert (npm.names, npm.introduced, npm.floor, npm.ecosystem) == ((PULUMI_NAME,), (0, 1, 6), (0, 3, 0), "js")
    servers = [p for p in mcp_cve_pins_2026_07._PINS if p.rule_id == OPEN_PORT_PIN]
    assert [p.names for p in servers] == [(COMMANDS,), (FILESYSTEM,)]
    assert {(p.introduced, p.floor, p.requires_version, p.requires_arg) for p in servers} == {
        ((1, 2, 0), (1, 2, 30), True, "--port")}
    images = [p for p in container_image_pins._PINS if p.rule_id in IMAGE_PINS.values()]
    assert len(images) == 5 and not any(p.floating_affected for p in images)


# ---- the ledger and the watcher ------------------------------------------------------------------


_HEADING = re.compile(r"\n## 2026-12-30 \((?:unreleased|v\d+\.\d+\.\d+)\): 12 records, 11 filed as #661, #1737 to #1741 and #1743 to #1747")
_IDS = re.compile(r"\bCVE-\d{4}-\d{4,}\b")


def _split() -> tuple[str, str]:
    """This section, and the ledger without it."""
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    end = text.index("\n## ", match.start() + 1)
    return text[match.start():end], text[:match.start()] + text[end:]


def _dry_run(ledger: Path, state: Path) -> set[str]:
    """The ids the watcher would file with its cap lifted."""
    spec = importlib.util.spec_from_file_location("cve_watcher_1230", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    w: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(w)
    w.MAX_NEW_PER_RUN = 100
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: [{"cve": _nvd(cve)["cve"]} for cve in sorted(ROWS)],
        osv_source=lambda _suppressed: [], nvd_source=lambda _suppressed: [], repo_source=lambda _suppressed: [])
    return {str(entry["id"]) for entry in found}


def test_the_watcher_files_these_only_without_the_section(tmp_path: Path) -> None:
    assert _dry_run(LEDGER, tmp_path / "with.json") == set()
    (tmp_path / "ledger.md").write_text(_split()[1], encoding="utf-8")
    assert _dry_run(tmp_path / "ledger.md", tmp_path / "without.json") == ROWS


def test_the_rows() -> None:
    section, rest = _split()
    rows = {line.split(" | ")[0][2:]: line for line in section.splitlines() if line.startswith("| CVE-")}
    assert set(rows) == ROWS == set(_IDS.findall(section)) and not ROWS & set(_IDS.findall(rest))
    for cve, row in rows.items():
        assert row.split(" | ")[1] == SCORES.get(cve, "n/a"), cve
        assert row.endswith(f"| {f'#{ISSUES[cve]}' if cve in ISSUES else 'not filed'} |"), cve
        assert (f"**New pin** `{PINNED[cve]}`" if cve in PINNED else "Left to the advisory feed" if cve == REGISTRY
                else "**Out of scope**") in row, cve
