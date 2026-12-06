"""AAK's own scan of its agent plugin, `integrations/plugin/` (docs/agent-plugin.md).

AAK reads plugin manifests, MCP configs, hook files and skills, so it reads its own
plugin. The plugin ships only what AAK reports at MEDIUM or below, and each finding it
does report is listed, with the reason it stays, in
`tests/fixtures/plugin_dogfood_expected.json` and the plugin's README. The plugin is
scanned three ways, each compared with that file exactly:

- in place, as a marketplace clone of the plugin repository sits on disk;
- copied under each host's install directory in a home directory, read through
  `--include-user-config` and `--machine`;
- each host's hook file placed where that host reads project hooks (where AAK's hook
  rules read it), since no rule reads a plugin's hook file at a path its manifest names.

A finding is compared as (rule, severity, file) with its count, not its line, so a
reworded manifest moves nothing here. A handler added to the Claude Code hooks would
cross AAK-HOOK-007's threshold and fail the hook comparison (MASTER-PLAN R46).

Each comparison is made in two parts, as `aak scan` splits a result: the findings it
lists, and those of advisory-tier rules (`rules/tiers.py`), which it counts and lists
only with `--include-advisory`. The expected file marks the second kind
`"advisory": true`.
"""

from __future__ import annotations

import json
import shutil
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit import __version__
from agent_audit_kit.engine import run_scan
from agent_audit_kit.integrate.hosts import HOSTS
from agent_audit_kit.models import Finding, ScanResult, Severity
from agent_audit_kit.rules.tiers import ADVISORY, hide_advisory

REPO = Path(__file__).resolve().parent.parent
PLUGIN = REPO / "integrations" / "plugin"
EXPECTED_FILE = REPO / "tests" / "fixtures" / "plugin_dogfood_expected.json"
HOOK_FILES = {
    "claude": "hosts/claude/hooks.json",
    "codex": "hosts/codex/hooks.json",
    "copilot": "com.github.copilot/hooks/hooks.json",
    "cursor": "hosts/cursor/hooks.json",
}

Key = tuple[str, str, str]


def _expected() -> dict[str, Any]:
    data = json.loads(EXPECTED_FILE.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _want(entries: list[dict[str, Any]], file: str | None = None) -> Counter[Key]:
    return Counter({(e["ruleId"], e["severity"], file or e["file"]): e["count"] for e in entries})


def _got(findings: list[Finding], base: Path | None = None) -> Counter[Key]:
    out: Counter[Key] = Counter()
    for f in findings:
        path = f.file_path
        if base is not None:
            path = Path(path).resolve().relative_to(base.resolve()).as_posix()
        out[(f.rule_id, f.severity.name, path)] += 1
    return out


def _split(result: ScanResult) -> tuple[list[Finding], list[Finding]]:
    """What `aak scan` lists by default, and the advisory-tier findings it hides."""
    advisory = [f for f in result.findings if f.rule_id in ADVISORY]
    assert hide_advisory(result) == len(advisory)
    return result.findings, advisory


def _check(result: ScanResult, entries: list[dict[str, Any]], *, base: Path | None = None,
           file: str | None = None) -> None:
    """The listed findings match the entries not marked advisory, the hidden ones the rest."""
    assert not result.incomplete
    _no_high(result.findings)
    listed, advisory = _split(result)
    assert _got(listed, base) == _want([e for e in entries if not e.get("advisory")], file)
    assert _got(advisory, base) == _want([e for e in entries if e.get("advisory")], file)


def _no_high(findings: list[Finding]) -> None:
    high = [(f.rule_id, f.file_path) for f in findings if f.severity >= Severity.HIGH]
    assert high == [], high


def test_the_plugin_in_place_reports_exactly_the_expected_set() -> None:
    _check(run_scan(PLUGIN, strict_loading=True), _expected()["in_place"])


@pytest.mark.parametrize("host", sorted(_expected()["installed"]))
@pytest.mark.parametrize("mode", ["include-user-config", "machine"])
def test_the_plugin_installed_reports_exactly_the_expected_set(host: str, mode: str, tmp_path: Path) -> None:
    entry = _expected()["installed"][host]
    installed = Path.home() / entry["path"].format(version=__version__)
    shutil.copytree(PLUGIN, installed)
    project = tmp_path / "project"
    project.mkdir()
    if mode == "machine":
        result = run_scan(project, strict_loading=True, scope="machine")
    else:
        result = run_scan(project, strict_loading=True, include_user_config=True)
    _check(result, entry["findings"], base=installed)


@pytest.mark.parametrize("host", sorted(HOOK_FILES))
def test_each_hook_file_where_its_host_reads_it_reports_exactly_the_expected_set(host: str, tmp_path: Path) -> None:
    target = tmp_path / HOSTS[host].hooks_path
    target.parent.mkdir(parents=True)
    shutil.copyfile(PLUGIN / HOOK_FILES[host], target)
    _check(run_scan(tmp_path, strict_loading=True), _expected()["hooks"][host], file=HOSTS[host].hooks_path)


def test_the_expected_set_covers_every_hook_file_the_plugin_ships() -> None:
    shipped = {p.relative_to(PLUGIN).as_posix() for p in PLUGIN.rglob("hooks.json")}
    assert shipped == set(HOOK_FILES.values())
    assert set(_expected()["hooks"]) == set(HOOK_FILES)


def _entries() -> list[dict[str, Any]]:
    data = _expected()
    out = list(data["in_place"])
    for entry in data["installed"].values():
        out += entry["findings"]
    for entries in data["hooks"].values():
        out += entries
    return out


def test_every_expected_finding_has_a_reason_the_readme_shows() -> None:
    """A listed finding's row is in the README's first table, an advisory one's in the
    table after the line naming `--include-advisory`."""
    lines = (PLUGIN / "README.md").read_text(encoding="utf-8").splitlines()
    split = next(i for i, line in enumerate(lines) if "--include-advisory" in line)
    for entry in _entries():
        assert entry["reason"].strip(), entry
        assert entry.get("advisory", False) is (entry["ruleId"] in ADVISORY), entry["ruleId"]
        table = lines[split:] if entry.get("advisory") else lines[:split]
        row = next((line for line in table if line.startswith(f"| {entry['ruleId']} |")), None)
        assert row is not None and f"| {entry['severity']} |" in row and entry["reason"] in row, entry["ruleId"]
    assert all(e["severity"] in {"MEDIUM", "LOW", "INFO"} for e in _entries())
