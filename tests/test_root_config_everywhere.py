"""Every report path scans what `aak scan` scans under the root config's lists.

`aak score` (and its badge), `aak notify` and `aak report` used to run the scan
with no rule or path list, so a root `.agent-audit-kit.yml` that excluded a rule
or ignored a path changed `aak scan`'s answer and not theirs, while they did
honour a nested config's (`config_tree`). Each path now takes the root config's
`rules`, `exclude-rules` and `ignore-paths` through `_policy_scan.config_lists`,
`aak scan`'s own merge held to the org policy's floor. Each test here runs one
path on the same fixture and holds its findings to `aak scan`'s.
"""

from __future__ import annotations

import json
import time
import zipfile
from pathlib import Path
from typing import Any

import pytest
import yaml
from click.testing import CliRunner

from agent_audit_kit import cli as cli_module
from agent_audit_kit.cli import cli
from agent_audit_kit.commands import evidence as evidence_module
from agent_audit_kit.engine import run_scan as real_run_scan

#: npx with the whole filesystem: AAK-MCP-005 and AAK-MCP-010 on each copy.
SERVER = {"mcpServers": {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"]}}}
EXCLUDED_RULE = "AAK-MCP-005"
NESTED_RULE = "AAK-MCP-010"


def _write(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) if path.suffix == ".json" else yaml.safe_dump(data), encoding="utf-8")


@pytest.fixture
def project(tmp_path: Path) -> Path:
    """A root config that excludes a rule and ignores `vendor`, and a nested one that
    excludes another rule below `packages/a`."""
    root = tmp_path / "project"
    (root / ".git").mkdir(parents=True)
    _write(root / ".agent-audit-kit.yml", {"exclude-rules": [EXCLUDED_RULE], "ignore-paths": ["vendor"]})
    _write(root / "packages/a/.agent-audit-kit.yml", {"exclude-rules": [NESTED_RULE]})
    for where in (".mcp.json", "vendor/.mcp.json", "packages/a/.mcp.json"):
        _write(root / where, SERVER)
    return root


def _keys(findings: Any) -> set[tuple[str, str]]:
    return {(f.rule_id, f.file_path) for f in findings}


@pytest.fixture
def scanned(project: Path) -> set[tuple[str, str]]:
    """What `aak scan` lists at every severity."""
    result = CliRunner().invoke(cli, ["scan", str(project), "--format", "json", "--severity", "info",
                                      "--fail-on", "none"], catch_exceptions=False)
    keys = {(f["ruleId"], f["filePath"]) for f in json.loads(result.stdout)["findings"]}
    # The fixture's premise: both configs moved the answer.
    assert (NESTED_RULE, ".mcp.json") in keys
    assert not any(rule == EXCLUDED_RULE for rule, _path in keys)
    assert not any(path.startswith("vendor/") for _rule, path in keys)
    assert (NESTED_RULE, "packages/a/.mcp.json") not in keys
    return keys


def _capture(monkeypatch: pytest.MonkeyPatch, module: Any) -> list[Any]:
    """The results `module.run_scan` returns, settled in place by the command."""
    seen: list[Any] = []

    def wrapper(*args: Any, **kwargs: Any) -> Any:
        result = real_run_scan(*args, **kwargs)
        seen.append(result)
        return result

    monkeypatch.setattr(module, "run_scan", wrapper)
    return seen


def test_score_agrees_with_scan(
    project: Path, scanned: set[tuple[str, str]], monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    seen = _capture(monkeypatch, cli_module)
    badge = tmp_path / "badge.json"
    result = CliRunner().invoke(cli, ["score", str(project), "--badge-json", "-o", str(badge)])
    assert result.exit_code == 0, result.output
    assert len(seen) == 1 and _keys(seen[0].findings) == scanned


def test_notify_agrees_with_scan(
    project: Path, scanned: set[tuple[str, str]], monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    config = tmp_path / "notify.yaml"
    config.write_text("sinks:\n  - kind: pagerduty\n    routing_key_env: AAK_TEST_PD_KEY\n", encoding="utf-8")
    seen = _capture(monkeypatch, cli_module)
    result = CliRunner().invoke(cli, ["notify", str(project), "--config", str(config), "--dry-run"])
    assert result.exit_code == 0, result.output
    assert len(seen) == 1 and _keys(seen[0].findings) == scanned


def test_report_agrees_with_scan(
    project: Path, scanned: set[tuple[str, str]], monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    seen = _capture(monkeypatch, cli_module)
    result = CliRunner().invoke(cli, ["report", str(project), "--framework", "soc2", "--format", "text",
                                      "-o", str(tmp_path / "report.txt")])
    assert result.exit_code == 0, result.output
    assert len(seen) == 1 and _keys(seen[0].findings) == scanned


def test_evidence_agrees_with_scan(
    project: Path, scanned: set[tuple[str, str]], monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    seen = _capture(monkeypatch, evidence_module)
    bundle = tmp_path / "evidence.zip"
    result = CliRunner().invoke(cli, ["evidence", "create", str(project), "-o", str(bundle)])
    assert result.exit_code in (0, 1), result.output
    assert len(seen) == 1 and _keys(seen[0].findings) == scanned
    with zipfile.ZipFile(bundle) as archive:
        report = json.loads(archive.read("scan.json"))
    assert not any(f["ruleId"] == EXCLUDED_RULE or f["filePath"].startswith("vendor/") for f in report["findings"])


def test_the_mcp_project_scan_agrees_with_scan(project: Path, scanned: set[tuple[str, str]]) -> None:
    from agent_audit_kit.mcp_server import tools

    result = tools._project_scan(tools.ToolContext(root=project.resolve()), project.resolve())
    assert _keys(result.findings) == scanned


def test_the_language_servers_folder_diagnostics_agree_with_scan(
    project: Path, scanned: set[tuple[str, str]],
) -> None:
    from agent_audit_kit.ide.lsp_diag import diagnostics_for, uri_to_path

    keys = set()
    for diagnostic in diagnostics_for(project):
        path = Path(uri_to_path(diagnostic["uri"])).resolve().relative_to(project.resolve()).as_posix()
        keys.add((diagnostic["code"], path))
    assert keys == scanned


def test_the_session_summary_agrees_with_scan(project: Path, scanned: set[tuple[str, str]]) -> None:
    from agent_audit_kit.gate import session
    from agent_audit_kit.rules.tiers import ADVISORY

    run = session._Run(time.monotonic, 60.0)
    session._walk(project, run)
    session._check(project, run)
    # The summary counts advisory-tier findings rather than listing them.
    assert _keys(run.findings) == {key for key in scanned if key[0] not in ADVISORY}


def test_check_file_agrees_with_scan(project: Path, scanned: set[tuple[str, str]]) -> None:
    from agent_audit_kit.commands.check_file import configured_check

    for where in (".mcp.json", "vendor/.mcp.json", "packages/a/.mcp.json"):
        check, _floor, _fail_on = configured_check(project / where, min_severity="info")
        assert _keys(check.result.findings) == {key for key in scanned if key[1] == where}, where
    ignored, _floor, _fail_on = configured_check(project / "vendor/.mcp.json")
    assert ignored.reason == "ignored by ignore-paths"


def test_a_root_rule_list_reaches_every_path(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """`rules` narrows them all, as it narrows `aak scan`."""
    _write(project / ".agent-audit-kit.yml", {"rules": [NESTED_RULE], "fail-on": "none"})
    seen = _capture(monkeypatch, cli_module)
    assert CliRunner().invoke(cli, ["score", str(project)]).exit_code == 0
    assert {rule for rule, _path in _keys(seen[0].findings)} <= {NESTED_RULE, "AAK-INTERNAL-SCANNER-FAIL"}
