"""The 28 Dec 2026 ledger section, in CHANGELOG.cves.md: six new pins and two records out of scope.

OpenCOOP, ECC, Vibe Kanban, Jupyter MCP Server, drawio-mcp-server (#1701 to #1703, #1706, #1707) and
VoiceMode, which the watcher had not filed, are pinned; the Magic Cloud MCP module (#1704) and an Obsidian
plugin (#1705) are not. NVD's records are saved unedited under tests/fixtures/nvd_cna. Nothing here touches
the network or the shipped feed.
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
from agent_audit_kit.models import Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.rules.fixable import PIN_TABLE_FIXABLE
from agent_audit_kit.scanners.known_vulns import evidence_ids

HERE = Path(__file__).parent
REPO = HERE.parent
LEDGER = REPO / "CHANGELOG.cves.md"
NOW = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)
KNOWN = "AAK-KNOWN-VULN-001"
OPENCOOP, ECC, VIBE = "CVE-2026-160567", "CVE-2026-160584", "CVE-2026-160695"
JUPYTER, DRAWIO, VOICE = "CVE-2026-160650", "CVE-2026-160652", "CVE-2026-160699"
MAGIC, OBSIDIAN = "CVE-2026-160676", "CVE-2026-160654"
PINS = {
    OPENCOOP: ("AAK-MCP-OPENCOOP-CVE-2026-160567-001", Severity.CRITICAL, "cve-2026-160567-opencoop"),
    ECC: ("AAK-ECC-CVE-2026-160584-001", Severity.HIGH, "cve-2026-160584-ecc-universal"),
    VIBE: ("AAK-VIBEKANBAN-CVE-2026-160695-001", Severity.HIGH, "cve-2026-160695-vibe-kanban"),
    JUPYTER: ("AAK-MCP-JUPYTER-CVE-2026-160650-001", Severity.HIGH, "cve-2026-160650-jupyter-connect"),
    DRAWIO: ("AAK-MCP-DRAWIO-CVE-2026-160652-001", Severity.MEDIUM, "cve-2026-160652-drawio-mcp-server"),
    VOICE: ("AAK-MCP-VOICEMODE-CVE-2026-160699-001", Severity.MEDIUM, "cve-2026-160699-voice-mode"),
}
ISSUES = {OPENCOOP: "#1701", ECC: "#1702", VIBE: "#1703", MAGIC: "#1704", OBSIDIAN: "#1705", JUPYTER: "#1706",
          DRAWIO: "#1707", VOICE: "not filed"}
SCOPED = "@opencoop/opencode-plugin"
OLD_JUPYTER = "AAK-MCP-JUPYTER-CVE-2026-137189-001"


def _nvd(cve: str) -> dict[str, Any]:
    text = (HERE / "fixtures" / "nvd_cna" / f"{cve}.json").read_text(encoding="utf-8")
    (vuln,) = json.loads(text)["vulnerabilities"]
    return vuln


def _entries(cve: str) -> list[dict[str, Any]]:
    return nvd_feed.merged(nvd_feed.record_entries(_nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(),
                                                   nvd_feed.load_launch_map()))


def _write(root: Path, name: str, text: str) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return root


def _npm(root: Path, name: str, version: str) -> Path:
    return _write(root, "package.json", json.dumps({"name": "demo", "version": "1.0.0", "dependencies": {name: version}}))


def _fires(root: Path, cve: str) -> bool:
    pin = PINS[cve][0]
    return any(f.rule_id == pin for f in run_scan(project_root=root, rules=[pin]).findings)


# ---- the pins -------------------------------------------------------------------------------


@pytest.mark.parametrize("cve", PINS)
def test_the_rule_and_its_fixtures(cve: str) -> None:
    pin, severity, folder = PINS[cve]
    assert RULES[pin].severity is severity and RULES[pin].cve_references == [cve]
    assert cve in RULES[pin].description and pin in PIN_TABLE_FIXABLE
    assert _fires(HERE / "fixtures" / "cves" / folder / "vulnerable", cve)
    assert not _fires(HERE / "fixtures" / "cves" / folder / "negative", cve)


@pytest.mark.parametrize(("cve", "name", "version", "fires"), [
    (OPENCOOP, SCOPED, "1.0.0", True), (OPENCOOP, SCOPED, "1.14.2", True), (OPENCOOP, SCOPED, "^1.14.0", True),
    (OPENCOOP, SCOPED, "1.15.0", False), (OPENCOOP, SCOPED, "1.16.0", False), (OPENCOOP, SCOPED, "latest", False),
    (OPENCOOP, "opencode-plugin", "1.14.2", False), (OPENCOOP, "opencoop", "1.14.2", False),
    (ECC, "ecc-universal", "1.9.0", False), (ECC, "ecc-universal", "1.10.0", True), (ECC, "ecc-universal", "2.2.1", True),
    (ECC, "ecc-universal", "2.2.2", False), (ECC, "ecc-universal", "2.2.3", False),
    (VIBE, "vibe-kanban", "0.0.1", True), (VIBE, "vibe-kanban", "0.1.46", True), (VIBE, "vibe-kanban", "0.1.47", False),
    (VIBE, "vibe-kanban", "0.1.48", False), (VIBE, "vibe-kanban", "latest", False),
    (DRAWIO, "drawio-mcp-server", "1.0.0", True), (DRAWIO, "drawio-mcp-server", "2.5.0", True),
    (DRAWIO, "drawio-mcp-server", "2.6.0", False), (DRAWIO, "drawio-mcp-server", "2.6.1", False),
    (DRAWIO, "drawio-mcp", "2.5.0", False),
    (JUPYTER, "jupyter-mcp-server", "2.2.5", False), (VOICE, "voice-mode", "9.1.0", False),
])
def test_npm_versions(tmp_path: Path, cve: str, name: str, version: str, fires: bool) -> None:
    """The last two are the npm names of PyPI packages: another registry, so quiet."""
    assert _fires(_npm(tmp_path / "p", name, version), cve) is fires


@pytest.mark.parametrize(("cve", "line", "fires"), [
    (JUPYTER, "jupyter-mcp-server==0.22.0", False), (JUPYTER, "jupyter-mcp-server==0.22.1", True),
    (JUPYTER, "jupyter-mcp-server==2.2.5", True), (JUPYTER, "jupyter_mcp_server==2.2.5", True),
    (JUPYTER, "jupyter-mcp-server==2.2.6", False), (JUPYTER, "jupyter-mcp-server==2.3.2", False),
    (JUPYTER, "jupyter-mcp-server", False),
    (VOICE, "voice-mode==2.15.0", False), (VOICE, "voice-mode==2.16.0", True), (VOICE, "voice-mode==9.1.0", True),
    (VOICE, "voice-mode==9.2.0", False), (VOICE, "voice-mode==9.3.0", False), (VOICE, "voice-mode", False),
    (DRAWIO, "drawio-mcp-server==2.5.0", False), (VIBE, "vibe-kanban==0.1.46", False),
])
def test_pypi_versions(tmp_path: Path, cve: str, line: str, fires: bool) -> None:
    """The last two are the PyPI names of npm packages: another registry, so quiet."""
    assert _fires(_write(tmp_path / "p", "requirements.txt", line + "\n"), cve) is fires


@pytest.mark.parametrize(("cve", "command", "arg", "fires"), [
    (VIBE, "npx", "vibe-kanban@0.1.46", True), (VIBE, "npx", "vibe-kanban@0.1.47", False),
    (VIBE, "npx", "vibe-kanban", False), (DRAWIO, "npx", "drawio-mcp-server@2.5.0", True),
    (DRAWIO, "npx", "drawio-mcp-server@latest", False), (JUPYTER, "uvx", "jupyter-mcp-server@2.2.5", True),
    (JUPYTER, "uvx", "jupyter-mcp-server@latest", False), (VOICE, "uvx", "voice-mode@9.1.0", True),
    (VOICE, "uvx", "voice-mode", False),
])
def test_mcp_config_launches(tmp_path: Path, cve: str, command: str, arg: str, fires: bool) -> None:
    config = json.dumps({"mcpServers": {"s": {"command": command, "args": [arg]}}})
    assert _fires(_write(tmp_path / "p", ".mcp.json", config), cve) is fires


@pytest.mark.parametrize(("tag", "fires"), [
    ("0.22.0", False), ("0.22.1", True), ("2.2.5", True), ("2.2.6", False), ("2.3.2", False), ("latest", False),
])
def test_the_jupyter_image(tmp_path: Path, tag: str, fires: bool) -> None:
    text = f"services:\n  j:\n    image: datalayer/jupyter-mcp-server:{tag}\n"
    assert _fires(_write(tmp_path / "p", "docker-compose.yml", text), JUPYTER) is fires


def test_the_older_jupyter_pin_keeps_its_floor(tmp_path: Path) -> None:
    """2.1.3 fixes the management routes' Host check, another flaw, so a 2.1.2 project has both findings."""
    for version, rules in (("2.1.2", {OLD_JUPYTER, PINS[JUPYTER][0]}), ("2.1.3", {PINS[JUPYTER][0]})):
        root = _write(tmp_path / version, "requirements.txt", f"jupyter-mcp-server=={version}\n")
        found = run_scan(project_root=root, rules=[OLD_JUPYTER, PINS[JUPYTER][0]]).findings
        assert {f.rule_id for f in found} == rules, version


# ---- what `aak update` reads from the records -----------------------------------------------


def test_what_nvd_maps() -> None:
    assert {cve: [(e["ecosystem"], e["name"], e["ranges"]) for e in _entries(cve)] for cve in ISSUES} == {
        OPENCOOP: [("npm", SCOPED, [{"introduced": "0", "fixed": "1.15.0"}])],
        ECC: [("npm", "ecc-universal", [{"introduced": "1.10.0", "fixed": "2.2.2"}])],
        VIBE: [("npm", "vibe-kanban", [{"introduced": "0", "fixed": "0.1.47"}])],
        JUPYTER: [("PyPI", "jupyter-mcp-server", [{"introduced": "0.22.1", "fixed": "2.2.6"}])],
        DRAWIO: [("npm", "drawio-mcp-server", [{"introduced": "0", "fixed": "2.6.0"}])],
        VOICE: [], MAGIC: [], OBSIDIAN: [],
    }


@pytest.mark.parametrize(("cve", "name", "version"), [
    (OPENCOOP, SCOPED, "1.14.2"), (ECC, "ecc-universal", "2.2.1"), (VIBE, "vibe-kanban", "0.1.46"),
    (DRAWIO, "drawio-mcp-server", "2.5.0"),
])
def test_the_feed_finding_stands_down_for_the_pin(tmp_path: Path, cve: str, name: str, version: str) -> None:
    collector = advisory_feed.Collector()
    collector.add_nvd([e for c in ISSUES for e in _entries(c)], None)
    collector.write(now=NOW)
    root = _npm(tmp_path / "p", name, version)
    alone = run_scan(project_root=root, rules=[KNOWN]).findings
    assert {i for f in alone for i in evidence_ids(f.evidence)} == {cve}
    both = run_scan(project_root=root, rules=[KNOWN, PINS[cve][0]]).findings
    assert [f.rule_id for f in both] == [PINS[cve][0]]


# ---- the ledger and the watcher -------------------------------------------------------------


_HEADING = re.compile(r"\n## 2026-12-28 \((?:unreleased|v\d+\.\d+\.\d+)\): 8 records")
_IDS = re.compile(r"\bCVE-\d{4}-\d{4,}\b")


def _split() -> tuple[str, str]:
    """This section, and the ledger without it."""
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    end = text.index("\n## ", match.start() + 1)
    return text[match.start():end], text[:match.start()] + text[end:]


def _dry_run(ledger: Path, state: Path) -> dict[str, str]:
    spec = importlib.util.spec_from_file_location("cve_watcher_1228", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    w: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(w)
    w.MAX_NEW_PER_RUN = 100
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None,
        fetcher=lambda _keyword: [{"cve": _nvd(cve)["cve"]} for cve in ISSUES],
        osv_source=lambda _suppressed: [], nvd_source=lambda _suppressed: [], repo_source=lambda _suppressed: [],
    )
    return {str(entry["id"]): str(entry.get("title", "")) for entry in found}


def test_the_watcher_files_these_only_without_the_section(tmp_path: Path) -> None:
    assert _dry_run(LEDGER, tmp_path / "with.json") == {}
    (tmp_path / "ledger.md").write_text(_split()[1], encoding="utf-8")
    found = _dry_run(tmp_path / "ledger.md", tmp_path / "without.json")
    assert set(found) == set(ISSUES)
    assert not [title for title in found.values() if "pin floor stale" in title]


def test_the_rows() -> None:
    section, rest = _split()
    rows = {line.split(" | ")[0][2:]: line for line in section.splitlines() if line.startswith("| CVE-")}
    assert set(rows) == set(ISSUES) == set(_IDS.findall(section)) and not set(ISSUES) & set(_IDS.findall(rest))
    for cve, issue in ISSUES.items():
        assert rows[cve].endswith(f"| {issue} |"), cve
        assert (f"`{PINS[cve][0]}`" if cve in PINS else "**Out of scope**") in rows[cve], cve
