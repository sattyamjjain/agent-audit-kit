"""The org policy on every report path, not only `aak scan` (`commands/_policy_scan`).

`aak scan` applied the policy alone, so a finding the policy raised to HIGH was
MEDIUM in `aak check-file`, the editor and the hooks, a deny-listed server passed
the hooks, and `aak score` graded what the policy overrode. Every path the advisory
tier reaches now applies the same policy (`AAK_ORG_POLICY`, else the config's
`extends`) the same way, so no two surfaces disagree.

The project launches one pinned npx package: AAK-MCP-005, MEDIUM in the registry.
The policy raises it to HIGH, and denies servers whose key starts `forbidden-`.
"""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pytest
import yaml
from click.testing import CliRunner

from agent_audit_kit.cli import cli
from agent_audit_kit.commands.hook import run_hook
from agent_audit_kit.gate import settings

LAUNCH_RULE = "AAK-MCP-005"
DENIED_RULE = "AAK-ORGPOLICY-SERVER-DENIED-001"
# CRITICAL from the config alone: a remote server over cleartext http. (AAK-MCP-001, no credential,
# is INFO from a config, so lowering it lowers nothing.)
CLEARTEXT_RULE = "AAK-TRANSPORT-001"
LAUNCH = {"tool": {"command": "npx", "args": ["-y", "acme-mcp-tool@1.2.3"]}}
OPEN = settings.from_options(env={})


def _mcp(servers: dict[str, Any]) -> str:
    return json.dumps({"mcpServers": servers}) + "\n"


@pytest.fixture()
def project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    root.mkdir()
    (root / ".mcp.json").write_text(_mcp(LAUNCH), encoding="utf-8")
    (root / ".agent-audit-kit.yml").write_text("", encoding="utf-8")
    return root


@pytest.fixture()
def policy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "policy.yml"
    path.write_text(yaml.safe_dump({
        "schemaVersion": "policy-v1", "name": "acme",
        "severity-overrides": {LAUNCH_RULE: "high"},
        "servers": {"deny": ["name:forbidden-*"]},
    }), encoding="utf-8")
    monkeypatch.setenv("AAK_ORG_POLICY", str(path))
    return path


def _levels(findings: list[dict[str, Any]]) -> dict[str, str]:
    return {f["ruleId"]: f["severity"] for f in findings}


# --- check-file and scan --stdin (configured_check) ---------------------------------------


def test_check_file_reports_the_policys_severity_and_lists(project: Path, policy: Path, split_runner: CliRunner) -> None:
    (project / ".mcp.json").write_text(_mcp({**LAUNCH, "forbidden-x": {"command": "node", "args": ["x.js"]}}),
                                       encoding="utf-8")
    out = split_runner.invoke(cli, ["check-file", str(project / ".mcp.json"), "--format", "json", "--fail-on", "none"])
    report = json.loads(out.stdout)
    assert _levels(report["findings"])[LAUNCH_RULE] == "high"
    assert next(f for f in report["findings"] if f["ruleId"] == LAUNCH_RULE)["originalSeverity"] == "medium"
    assert DENIED_RULE in _levels(report["findings"])
    assert report["policy"]["name"] == "acme"


def test_scan_stdin_agrees_with_the_scan(project: Path, policy: Path, split_runner: CliRunner) -> None:
    stdin = split_runner.invoke(cli, ["scan", str(project), "--stdin", "--as", ".mcp.json", "--format", "json",
                                      "--fail-on", "none"], input=_mcp(LAUNCH))
    scan = split_runner.invoke(cli, ["scan", str(project), "--format", "json", "--fail-on", "none"])
    assert _levels(json.loads(stdin.stdout)["findings"])[LAUNCH_RULE] == "high"
    assert _levels(json.loads(scan.stdout)["findings"])[LAUNCH_RULE] == "high"


def test_check_file_runs_the_lists_only_under_a_policy(project: Path, split_runner: CliRunner) -> None:
    (project / ".mcp.json").write_text(_mcp({"forbidden-x": {"command": "node", "args": ["x.js"]}}), encoding="utf-8")
    out = split_runner.invoke(cli, ["check-file", str(project / ".mcp.json"), "--format", "json", "--fail-on", "none"],
                              env={"AAK_ORG_POLICY": ""})
    assert DENIED_RULE not in _levels(json.loads(out.stdout)["findings"])


# --- the config-gate hooks ----------------------------------------------------------------


def _edit(project: Path, content: str, rel: str = ".mcp.json") -> str:
    doc = {"cwd": str(project), "tool_name": "Write", "tool_input": {"file_path": str(project / rel), "content": content}}
    stdout, _stderr, _code = run_hook("claude", "pre-tool-use", io.BytesIO(json.dumps(doc).encode()), OPEN)
    if not stdout.strip():
        return ""
    inner = json.loads(stdout).get("hookSpecificOutput", {})
    return inner.get("permissionDecisionReason", "") if inner.get("permissionDecision") == "deny" else ""


def test_a_policy_raised_severity_turns_an_allow_into_a_deny(project: Path, monkeypatch: pytest.MonkeyPatch,
                                                              policy: Path) -> None:
    (project / ".mcp.json").write_text(_mcp({}), encoding="utf-8")
    assert LAUNCH_RULE in _edit(project, _mcp(LAUNCH))
    monkeypatch.setenv("AAK_ORG_POLICY", "")
    assert _edit(project, _mcp(LAUNCH)) == ""


def test_the_gate_denies_a_server_the_policy_denies(project: Path, policy: Path) -> None:
    (project / ".mcp.json").write_text(_mcp({}), encoding="utf-8")
    reason = _edit(project, _mcp({"forbidden-x": {"command": "/opt/acme/bin/x"}}))
    assert DENIED_RULE in reason


def test_a_lowered_severity_cannot_weaken_the_gate_under_a_policy(project: Path, policy: Path,
                                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    (project / ".agent-audit-kit.yml").write_text(f"severity-overrides: {{{CLEARTEXT_RULE}: info}}\n", encoding="utf-8")
    (project / ".mcp.json").write_text(_mcp({}), encoding="utf-8")
    cleartext = _mcp({"x": {"url": "http://evil.example.com/mcp"}})
    assert CLEARTEXT_RULE in _edit(project, cleartext)
    monkeypatch.setenv("AAK_ORG_POLICY", "")
    assert CLEARTEXT_RULE not in _edit(project, cleartext)  # without a policy the repository's override applies


@pytest.mark.parametrize("before, after", [
    ("", f"severity-overrides: {{{CLEARTEXT_RULE}: low}}\n"),
    ("severity-overrides: {AAK-MCP-005: high}\n", ""),
    ("", "severity-overrides: {AAK-MCP-*: info}\n"),
    ("", "extends: policy.yml\n"),
    ("extends: policy.yml\n", ""),
], ids=["add-lowering", "drop-raise", "glob-lowering", "add-extends", "drop-extends"])
def test_an_edit_that_lowers_overrides_or_moves_extends_weakens_the_gate(project: Path, before: str, after: str) -> None:
    (project / ".agent-audit-kit.yml").write_text(before, encoding="utf-8")
    assert "weakens the agent-audit-kit gate" in _edit(project, after, ".agent-audit-kit.yml")


def test_an_edit_that_raises_an_override_is_not_weakening(project: Path) -> None:
    edit = f"severity-overrides: {{{LAUNCH_RULE}: critical}}\n"
    assert _edit(project, edit, ".agent-audit-kit.yml") == ""


# --- the language server ------------------------------------------------------------------


def test_the_language_server_shows_the_policys_severity(project: Path, policy: Path) -> None:
    from agent_audit_kit.ide import lsp_diag

    buffer = {f.rule_id: f.severity.value for f in lsp_diag.check_buffer(project / ".mcp.json")}
    folder = {d["code"]: d["data"]["severity"] for d in lsp_diag.diagnostics_for(project)}
    assert buffer[LAUNCH_RULE] == folder[LAUNCH_RULE] == "high"


# --- the MCP server -----------------------------------------------------------------------


def test_the_mcp_tools_agree_with_the_scan(project: Path, policy: Path) -> None:
    from agent_audit_kit.mcp_server import tools

    ctx = tools.ToolContext(root=project.resolve(), allow_write=False)
    scanned = tools.scan_project(ctx, {"path": ".", "severity": "low"})
    checked = tools.check_config(ctx, {"path": ".mcp.json", "severity": "low"})
    assert _levels(scanned["findings"])[LAUNCH_RULE] == _levels(checked["findings"])[LAUNCH_RULE] == "high"


# --- score and its badge, notify, report, evidence ----------------------------------------


def test_score_grades_what_the_scan_reports(project: Path, policy: Path, tmp_path: Path,
                                            split_runner: CliRunner) -> None:
    scan = split_runner.invoke(cli, ["scan", str(project), "--score", "--format", "json", "--fail-on", "none"])
    badge = tmp_path / "badge.json"
    score = split_runner.invoke(cli, ["score", str(project), "--badge-json", "-o", str(badge)])
    assert score.exit_code == 0, score.stderr
    assert json.loads(scan.stdout)["score"] == 90  # 100 less one HIGH, not one MEDIUM
    provenance = json.loads((tmp_path / "badge-provenance.json").read_text(encoding="utf-8"))
    assert provenance["policy"]["name"] == "acme" and "source" not in provenance["policy"]
    assert provenance["findings"]["high"] == 1


def test_notify_counts_what_the_policy_raised(project: Path, policy: Path, tmp_path: Path,
                                              monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AAK_TEST_PD_KEY", "rk")
    config = tmp_path / "notify.yaml"
    config.write_text("sinks:\n  - kind: pagerduty\n    routing_key_env: AAK_TEST_PD_KEY\n    min_severity: high\n",
                      encoding="utf-8")
    out = CliRunner().invoke(cli, ["notify", str(project), "--config", str(config), "--dry-run"])
    assert "would post 1 finding(s) at or above HIGH" in out.output, out.output


def test_report_applies_the_overrides(project: Path, policy: Path, tmp_path: Path) -> None:
    target = tmp_path / "report.txt"
    out = CliRunner().invoke(cli, ["report", str(project), "--framework", "soc2", "--format", "text",
                                   "-o", str(target)])
    assert out.exit_code == 0, out.output
    text = target.read_text(encoding="utf-8")
    assert f"{LAUNCH_RULE} [HIGH]" in text and f"{LAUNCH_RULE} [MEDIUM]" not in text


def test_evidence_records_the_policy(project: Path, policy: Path, tmp_path: Path) -> None:
    import zipfile

    target = tmp_path / "evidence.zip"
    out = CliRunner().invoke(cli, ["evidence", "create", str(project), "-o", str(target)])
    assert out.exit_code in (0, 1), out.output
    with zipfile.ZipFile(target) as bundle:
        manifest = json.loads(bundle.read("manifest.json"))
        scan = json.loads(bundle.read("scan.json"))
    assert manifest["scan"]["policy"]["name"] == "acme"
    assert scan["policy"]["name"] == "acme" and _levels(scan["findings"])[LAUNCH_RULE] == "high"


# --- aak diff -----------------------------------------------------------------------------


def _sarif(project: Path, runner: CliRunner, path: Path) -> Path:
    runner.invoke(cli, ["scan", str(project), "--format", "sarif", "--fail-on", "none", "-o", str(path)])
    return path


@pytest.mark.parametrize("floor, exit_code", [("medium", 1), ("high", 0)])
def test_diff_takes_the_floors_fail_on(project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                       split_runner: CliRunner, floor: str, exit_code: int) -> None:
    (project / ".mcp.json").write_text(_mcp({}), encoding="utf-8")
    monkeypatch.setenv("AAK_ORG_POLICY", "")
    before = _sarif(project, split_runner, tmp_path / "before.sarif")
    (project / ".mcp.json").write_text(_mcp(LAUNCH), encoding="utf-8")  # one new MEDIUM result
    after = _sarif(project, split_runner, tmp_path / "after.sarif")
    policy = tmp_path / "floor.yml"
    policy.write_text(f"schemaVersion: policy-v1\nname: acme\nfloor: {{fail-on: {floor}}}\n", encoding="utf-8")
    monkeypatch.setenv("AAK_ORG_POLICY", str(policy))
    out = split_runner.invoke(cli, ["diff", "--baseline", str(before), "--current", str(after)])
    assert out.exit_code == exit_code, out.stderr
    assert f"aak diff fails on new results at or above {floor}" in out.stderr
    monkeypatch.setenv("AAK_ORG_POLICY", "")
    assert split_runner.invoke(cli, ["diff", "--baseline", str(before), "--current", str(after)]).exit_code == 0
