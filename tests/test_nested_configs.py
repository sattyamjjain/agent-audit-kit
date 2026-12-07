"""Nested `.agent-audit-kit.yml` files in a monorepo (`agent_audit_kit/config_tree.py`).

A subdirectory's config sets the path-scoped keys for the files below it; the
configs from the root down to a file's nearest one govern it (lists append, single
values and maps override); a scan-wide key in a nested file is warned about and
ignored; nothing gets below an org policy's floor; and every report path (`aak
scan`, `aak check-file`, `aak scan --stdin`, the one-file check the language
server, the MCP server and the hooks share, the MCP server's project scan) gives
a file below one the same answer.
"""

from __future__ import annotations

import json
import os
import random
from pathlib import Path
from typing import Any

import pytest
import yaml
from click.testing import CliRunner

from agent_audit_kit import config_tree, fastpath
from agent_audit_kit.cli import cli
from agent_audit_kit.commands import _config_keys
from agent_audit_kit.config_tree import CONFIG_NAME, discover, for_paths

#: npx with the whole filesystem: AAK-MCP-005 (MEDIUM) and AAK-MCP-010 (HIGH), and
#: the advisory-tier AAK-MCP-ATTEST-001 (hidden unless asked for).
SERVER = {"mcpServers": {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"]}}}
NPX_RULE = "AAK-MCP-005"
ROOT_FS_RULE = "AAK-MCP-010"
ADVISORY_RULE = "AAK-MCP-ATTEST-001"
WAIVER = {"reason": "lab", "owner": "sec@example.com", "expires": "2099-01-01"}


def _write_yaml(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data), encoding="utf-8")


def _monorepo(
    tmp_path: Path, nested: dict[str, Any] | None = None, root_config: dict[str, Any] | None = None,
    packages: tuple[str, ...] = ("packages/a", "packages/b"),
) -> Path:
    """A git root with an `.mcp.json` in each package and the configs given."""
    root = tmp_path / "mono"
    (root / ".git").mkdir(parents=True)
    if root_config is not None:
        _write_yaml(root / CONFIG_NAME, root_config)
    for package in packages:
        target = root / package / ".mcp.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(SERVER, indent=2), encoding="utf-8")
    for directory, config in (nested or {}).items():
        _write_yaml(root / directory / CONFIG_NAME, config)
    return root


def _scan(runner: CliRunner, root: Path, *args: str) -> Any:
    return runner.invoke(cli, ["scan", str(root), "--format", "json", "--fail-on", "none", *args],
                         catch_exceptions=False)


def _report(result: Any) -> dict[str, Any]:
    assert result.exit_code in (0, 1), (result.exit_code, result.stderr)
    return json.loads(result.stdout)


def _found(report: dict[str, Any], path: str) -> dict[str, dict[str, Any]]:
    return {f["ruleId"]: f for f in report["findings"] if f["filePath"] == path}


def _policy(tmp_path: Path, **floor: Any) -> Path:
    path = tmp_path / "policy.yml"
    _write_yaml(path, {"schemaVersion": "policy-v1", "name": "acme", "floor": floor})
    return path


# ---- Merge order --------------------------------------------------------------------------


def test_a_two_package_monorepo_applies_different_exclusions_per_package(
    tmp_path: Path, split_runner: CliRunner,
) -> None:
    root = _monorepo(tmp_path, {"packages/a": {"exclude-rules": [NPX_RULE]}})
    report = _report(_scan(split_runner, root))
    assert NPX_RULE not in _found(report, "packages/a/.mcp.json")
    assert ROOT_FS_RULE in _found(report, "packages/a/.mcp.json")
    assert {NPX_RULE, ROOT_FS_RULE} <= set(_found(report, "packages/b/.mcp.json"))


def test_lists_append_and_values_override_down_the_tree(tmp_path: Path, split_runner: CliRunner) -> None:
    root = _monorepo(tmp_path, {
        "packages/a": {"exclude-rules": [NPX_RULE], "owner": "team-a", "business-unit": "payments",
                       "severity-overrides": {ROOT_FS_RULE: "low", "AAK-KNOWN-VULN-*": "info"}},
        "packages/a/sub": {"owner": "team-sub", "severity-overrides": {ROOT_FS_RULE: "critical"}},
    }, root_config={"severity-overrides": {ROOT_FS_RULE: "medium"}}, packages=("packages/a", "packages/a/sub"))
    report = _report(_scan(split_runner, root))
    upper = _found(report, "packages/a/.mcp.json")
    lower = _found(report, "packages/a/sub/.mcp.json")
    # The parent's exclusion reaches the subdirectory (lists append) ...
    assert NPX_RULE not in upper and NPX_RULE not in lower
    # ... the nearest override and owner win, the parent's business unit is inherited.
    assert upper[ROOT_FS_RULE]["severity"] == "low" and lower[ROOT_FS_RULE]["severity"] == "critical"
    assert upper[ROOT_FS_RULE]["owner"] == "team-a" and lower[ROOT_FS_RULE]["owner"] == "team-sub"
    assert lower[ROOT_FS_RULE]["businessUnit"] == "payments"
    assert lower[ROOT_FS_RULE]["config"] == "packages/a/sub/.agent-audit-kit.yml"
    # An entry the nearer config does not name comes from above it.
    vulns = [f for f in report["findings"] if f["ruleId"].startswith("AAK-KNOWN-VULN-")
             and f["filePath"] == "packages/a/sub/.mcp.json"]
    assert all(f["severity"] == "info" for f in vulns)


def test_a_nested_ignore_path_is_relative_to_its_directory(tmp_path: Path, split_runner: CliRunner) -> None:
    root = _monorepo(tmp_path, {"packages/a": {"ignore-paths": [".mcp.json"]}})
    report = _report(_scan(split_runner, root))
    assert not _found(report, "packages/a/.mcp.json")
    assert _found(report, "packages/b/.mcp.json")


def test_a_nested_ignore_path_cannot_leave_its_directory(tmp_path: Path, split_runner: CliRunner) -> None:
    root = _monorepo(tmp_path, {"packages/a": {"ignore-paths": ["../b", "/etc"]}})
    result = _scan(split_runner, root)
    assert _found(_report(result), "packages/b/.mcp.json")
    assert "ignore-paths entry ../b leaves packages/a/" in result.stderr


def test_include_advisory_is_decided_per_subtree(tmp_path: Path, split_runner: CliRunner) -> None:
    root = _monorepo(tmp_path, {"packages/a": {"include-advisory": True}})
    report = _report(_scan(split_runner, root))
    assert ADVISORY_RULE in _found(report, "packages/a/.mcp.json")
    assert ADVISORY_RULE not in _found(report, "packages/b/.mcp.json")
    assert report["summary"]["advisoryHidden"] >= 1


def test_a_nested_false_beats_the_root_but_not_the_command_line(tmp_path: Path, split_runner: CliRunner) -> None:
    root = _monorepo(tmp_path, {"packages/a": {"include-advisory": False}}, root_config={"include-advisory": True})
    report = _report(_scan(split_runner, root))
    assert ADVISORY_RULE not in _found(report, "packages/a/.mcp.json")
    assert ADVISORY_RULE in _found(report, "packages/b/.mcp.json")
    forced = _report(_scan(split_runner, root, "--include-advisory"))
    assert ADVISORY_RULE in _found(forced, "packages/a/.mcp.json")


def test_a_scan_wide_key_in_a_nested_config_is_warned_about_and_ignored(
    tmp_path: Path, split_runner: CliRunner,
) -> None:
    root = _monorepo(tmp_path, {"packages/a": {"fail-on": "none", "format": "sarif", "rules": ["AAK-X-001"],
                                               "output": "x.sarif", "fail_onn": "high"}})
    result = split_runner.invoke(cli, ["scan", str(root), "--format", "json"], catch_exceptions=False)
    assert result.exit_code == 0 or result.exit_code == 1
    assert "packages/a/.agent-audit-kit.yml: fail-on is ignored: it applies to the whole scan" in result.stderr
    assert "packages/a/.agent-audit-kit.yml: rules is ignored" in result.stderr
    assert "only the command line sets it" in result.stderr
    assert "fail_onn is not a key aak scan reads" in result.stderr
    # The root's default gate (critical) still decides, not the nested `fail-on: none`;
    # nothing is CRITICAL here, and both packages still report.
    report = json.loads(result.stdout)
    assert _found(report, "packages/a/.mcp.json") and _found(report, "packages/b/.mcp.json")
    assert not (root / "packages" / "a" / "x.sarif").exists()


def test_owner_in_the_root_config_is_warned_about() -> None:
    lines = _config_keys.config_warnings({"owner": "x", "business-unit": "y"})
    assert len(lines) == 2 and all("only a nested .agent-audit-kit.yml" in line for line in lines)
    assert _config_keys.nested_config_warnings({"owner": "x", "exclude-rules": []}, "a/.agent-audit-kit.yml") == []


def test_nested_keys_are_the_registry_rows_that_say_so() -> None:
    assert set(_config_keys.nested_keys()) == {
        "ignore-paths", "exclude-rules", "custom-rules", "waivers", "inline-suppressions", "include-advisory",
        "severity-overrides", "owner", "business-unit",
    }
    assert {k.where for k in _config_keys.CONFIG_KEYS} <= set(_config_keys.WHERE)


# ---- Suppressions -------------------------------------------------------------------------


def test_a_nested_waiver_covers_its_own_directory(tmp_path: Path, split_runner: CliRunner) -> None:
    root = _monorepo(tmp_path, {"packages/a": {"waivers": [{"rule": ROOT_FS_RULE, **WAIVER}]}})
    report = _report(_scan(split_runner, root))
    assert ROOT_FS_RULE not in _found(report, "packages/a/.mcp.json")
    assert ROOT_FS_RULE in _found(report, "packages/b/.mcp.json")
    waived = [f for f in report.get("suppressedFindings", []) if f["ruleId"] == ROOT_FS_RULE]
    assert [f["filePath"] for f in waived] == ["packages/a/.mcp.json"]
    assert waived[0]["suppression"]["source"] == "packages/a/.agent-audit-kit.yml waivers[0]"


def test_a_nested_waiver_path_is_relative_and_cannot_leave(tmp_path: Path, split_runner: CliRunner) -> None:
    root = _monorepo(tmp_path, {"packages/a": {"waivers": [{"rule": ROOT_FS_RULE, "path": ".mcp.json", **WAIVER}]}})
    assert ROOT_FS_RULE not in _found(_report(_scan(split_runner, root)), "packages/a/.mcp.json")
    _write_yaml(root / "packages/a" / CONFIG_NAME,
                {"waivers": [{"rule": ROOT_FS_RULE, "path": "../b/.mcp.json", **WAIVER}]})
    result = _scan(split_runner, root)
    assert result.exit_code == 2
    assert "leaves packages/a/" in result.stderr


@pytest.mark.parametrize(("given", "held"), [
    (None, "packages/a/"), (".", "packages/a/"), ("sub/", "packages/a/sub/"), ("./x.json", "packages/a/x.json"),
    ("*.json", "packages/a/*.json"),
])
def test_a_nested_waiver_path_is_held_to_its_directory(given: str | None, held: str) -> None:
    from agent_audit_kit.suppression.waivers import parse_waivers

    entry = {"rule": ROOT_FS_RULE, **WAIVER, **({"path": given} if given else {})}
    (waiver,) = parse_waivers([entry], "packages/a/.agent-audit-kit.yml")
    assert config_tree._scoped_waiver(waiver, "packages/a").path == held


def test_waivers_in_two_configs_are_told_apart(tmp_path: Path, split_runner: CliRunner) -> None:
    """Both configs' first waiver is `waivers[0]`; only the unused one is reported unused."""
    root = _monorepo(tmp_path, {"packages/a": {"waivers": [{"rule": ROOT_FS_RULE, **WAIVER}]}},
                     root_config={"waivers": [{"rule": "AAK-SECRET-001", **WAIVER}]})
    notices = [n["message"] for n in _report(_scan(split_runner, root))["notices"] if n["kind"] == "waiver-unused"]
    assert len(notices) == 1 and notices[0].startswith(".agent-audit-kit.yml waivers[0]")


@pytest.mark.parametrize("root_on", [True, False])
def test_inline_suppressions_are_decided_by_the_nearest_config(tmp_path: Path, root_on: bool) -> None:
    from agent_audit_kit.commands import _policy_scan
    from agent_audit_kit.models import ScanResult
    from agent_audit_kit.scanners._helpers import make_finding
    from agent_audit_kit.suppression import SuppressionSettings, apply_suppressions

    root = _monorepo(tmp_path, {"packages/a": {"inline-suppressions": not root_on}})
    for package in ("a", "b"):
        (root / "packages" / package / "a.py").write_text("x = 1  # aak-ignore: AAK-MCP-009 lab\n", encoding="utf-8")
    run = _policy_scan.PolicyRun()
    _policy_scan.attach_tree(run, discover(root))
    settings = _policy_scan.clamp_suppressions(run, SuppressionSettings(inline=root_on))
    result = ScanResult(findings=[make_finding("AAK-MCP-009", f"packages/{p}/a.py", "e", 1) for p in "ab"])
    apply_suppressions(result, root, settings)
    open_in = "packages/a/a.py" if root_on else "packages/b/a.py"
    assert [f.file_path for f in result.findings] == [open_in]
    # A caller that turns comments off (the MCP server's proposed content) wins over a nested `true`.
    forced = _policy_scan.clamp_suppressions(run, SuppressionSettings(enabled=False, inline=False))
    assert forced.inline_scopes == () and forced.waivers == ()


def test_no_suppressions_ignores_nested_waivers(tmp_path: Path, split_runner: CliRunner) -> None:
    root = _monorepo(tmp_path, {"packages/a": {"waivers": [{"rule": ROOT_FS_RULE, **WAIVER}],
                                               "inline-suppressions": True}})
    report = _report(_scan(split_runner, root, "--no-suppressions"))
    assert ROOT_FS_RULE in _found(report, "packages/a/.mcp.json")
    assert report.get("suppressedFindings", []) == []


# ---- Custom rules -------------------------------------------------------------------------

CUSTOM_RULE_ID = "CUSTOM-MONO-NPX-001"
CUSTOM_RULES = {"schemaVersion": "custom-rules-v1", "rules": [{
    "id": CUSTOM_RULE_ID, "title": "A server launched through npx", "severity": "medium", "target": "mcp-server",
    "remediation": "Pin it.", "match": {"path": "command", "equals": "npx"},
}]}


def test_a_nested_custom_rule_judges_only_its_own_directory(tmp_path: Path, split_runner: CliRunner) -> None:
    root = _monorepo(tmp_path, {"packages/a": {"custom-rules": ["rules"]}})
    _write_yaml(root / "packages/a/rules/npx.yml", CUSTOM_RULES)
    report = _report(_scan(split_runner, root))
    assert CUSTOM_RULE_ID in _found(report, "packages/a/.mcp.json")
    assert CUSTOM_RULE_ID not in _found(report, "packages/b/.mcp.json")


def test_a_nested_custom_rule_file_must_stay_inside_its_directory(tmp_path: Path, split_runner: CliRunner) -> None:
    root = _monorepo(tmp_path, {"packages/a": {"custom-rules": ["../shared/npx.yml"]}})
    _write_yaml(root / "packages/shared/npx.yml", CUSTOM_RULES)
    result = split_runner.invoke(cli, ["scan", str(root), "--format", "json"], catch_exceptions=False)
    report = json.loads(result.stdout)
    assert result.exit_code == 1 and "INCOMPLETE" in result.stderr
    assert not [f for f in report["findings"] if f["ruleId"] == CUSTOM_RULE_ID]
    assert "packages/shared/npx.yml" in {f["filePath"] for f in report["findings"]
                                         if f["ruleId"] == "AAK-INTERNAL-SCANNER-FAIL"}


# ---- The org policy's floor ------------------------------------------------------------------


def test_a_nested_config_cannot_unlock_a_rule(tmp_path: Path, split_runner: CliRunner) -> None:
    policy = _policy(tmp_path, **{"locked-rules": [ROOT_FS_RULE]})
    root = _monorepo(tmp_path, {"packages/a": {
        "exclude-rules": [ROOT_FS_RULE], "waivers": [{"rule": ROOT_FS_RULE, **WAIVER}],
    }})
    result = _scan(split_runner, root, "--org-policy", str(policy))
    report = _report(result)
    assert ROOT_FS_RULE in _found(report, "packages/a/.mcp.json")
    assert not [f for f in report.get("suppressedFindings", []) if f["ruleId"] == ROOT_FS_RULE]
    assert "exclude-rules AAK-MCP-010 in packages/a/.agent-audit-kit.yml not excluded: locked" in result.stderr
    assert "dropped: the rule is locked" in result.stderr


def test_a_nested_config_cannot_lower_a_severity_under_a_policy(tmp_path: Path, split_runner: CliRunner) -> None:
    policy = _policy(tmp_path, **{"fail-on": "high"})
    root = _monorepo(tmp_path, {"packages/a": {"severity-overrides": {ROOT_FS_RULE: "low", NPX_RULE: "high"}}})
    result = _scan(split_runner, root, "--org-policy", str(policy))
    found = _found(_report(result), "packages/a/.mcp.json")
    assert found[ROOT_FS_RULE]["severity"] == "high"  # not lowered
    assert found[NPX_RULE]["severity"] == "high"  # raised
    assert "may only raise a severity" in result.stderr


def test_a_nested_config_cannot_ignore_outside_the_allowed_paths(tmp_path: Path, split_runner: CliRunner) -> None:
    policy = _policy(tmp_path, **{"allowed-ignore-paths": ["vendor/**"]})
    root = _monorepo(tmp_path, {"packages/a": {"ignore-paths": [".mcp.json"]}})
    result = _scan(split_runner, root, "--org-policy", str(policy))
    assert _found(_report(result), "packages/a/.mcp.json")
    assert "packages/a/.mcp.json in packages/a/.agent-audit-kit.yml scanned anyway" in result.stderr


def test_a_nested_config_cannot_hide_what_the_floor_shows(tmp_path: Path, split_runner: CliRunner) -> None:
    policy = _policy(tmp_path, **{"include-advisory": True})
    root = _monorepo(tmp_path, {"packages/a": {"include-advisory": False}})
    report = _report(_scan(split_runner, root, "--org-policy", str(policy)))
    assert ADVISORY_RULE in _found(report, "packages/a/.mcp.json")


def test_a_nested_fail_on_cannot_loosen_the_gate(tmp_path: Path, split_runner: CliRunner) -> None:
    policy = _policy(tmp_path, **{"fail-on": "high"})
    root = _monorepo(tmp_path, {"packages/a": {"fail-on": "none"}})
    result = split_runner.invoke(cli, ["scan", str(root), "--org-policy", str(policy)], catch_exceptions=False)
    assert result.exit_code == 1 and "FAILED" in result.stderr


# ---- Every report path gives the same answer --------------------------------------------


def _key(findings: Any) -> set[tuple[str, str, str, str | None]]:
    out = set()
    for f in findings:
        if isinstance(f, dict):
            out.add((f["ruleId"], f["filePath"], f["severity"], f.get("owner")))
        else:
            out.add((f.rule_id, f.file_path, f.severity.value, f.owner))
    return out


def _governed_monorepo(tmp_path: Path) -> Path:
    return _monorepo(tmp_path, {"packages/a": {
        "exclude-rules": [NPX_RULE], "owner": "team-a", "include-advisory": True,
        "severity-overrides": {ROOT_FS_RULE: "critical"},
    }}, root_config={"exclude-rules": ["AAK-KNOWN-VULN-003"]})


def test_scan_and_check_file_agree_on_a_nested_file(tmp_path: Path, split_runner: CliRunner) -> None:
    root = _governed_monorepo(tmp_path)
    scanned = {k for k in _key(_report(_scan(split_runner, root, "--severity", "info"))["findings"])
               if k[1] == "packages/a/.mcp.json"}
    checked = split_runner.invoke(cli, ["check-file", str(root / "packages/a/.mcp.json"), "--format", "json",
                                        "--fail-on", "none", "--severity", "info"], catch_exceptions=False)
    doc = json.loads(checked.stdout)
    assert doc["fileCheck"]["projectRoot"] == str(root)
    assert _key(doc["findings"]) == scanned
    assert (ROOT_FS_RULE, "packages/a/.mcp.json", "critical", "team-a") in scanned
    assert (ADVISORY_RULE, "packages/a/.mcp.json", "medium", "team-a") in scanned
    assert not any(k[0] == NPX_RULE for k in scanned)


def test_scan_stdin_agrees_with_scan(tmp_path: Path, split_runner: CliRunner) -> None:
    root = _governed_monorepo(tmp_path)
    scanned = {k for k in _key(_report(_scan(split_runner, root, "--severity", "info"))["findings"])
               if k[1] == "packages/a/.mcp.json"}
    piped = split_runner.invoke(
        cli, ["scan", str(root), "--stdin", "--as", "packages/a/.mcp.json", "--format", "json", "--fail-on", "none",
              "--severity", "info"],
        input=json.dumps(SERVER, indent=2), catch_exceptions=False,
    )
    assert _key(json.loads(piped.stdout)["findings"]) == scanned


def test_the_one_file_check_and_the_mcp_project_scan_agree(tmp_path: Path, split_runner: CliRunner) -> None:
    """`configured_check` is what the language server, `aak_check_config` and the
    hooks run; `_project_scan` is the MCP server's `aak_scan_project`."""
    from agent_audit_kit.commands.check_file import configured_check
    from agent_audit_kit.mcp_server import tools

    root = _governed_monorepo(tmp_path)
    scanned = {k for k in _key(_report(_scan(split_runner, root, "--severity", "info"))["findings"])
               if k[1] == "packages/a/.mcp.json"}
    check, _floor, _fail_on = configured_check(root / "packages/a/.mcp.json")
    assert _key(check.result.findings) == scanned
    project = tools._project_scan(tools.ToolContext(root=root.resolve()), root.resolve())
    assert {k for k in _key(project.findings) if k[1] == "packages/a/.mcp.json"} == scanned


def test_score_reads_the_nested_exclusions(tmp_path: Path, split_runner: CliRunner) -> None:
    root = _monorepo(tmp_path)
    before = split_runner.invoke(cli, ["score", str(root)], catch_exceptions=False).stdout
    _write_yaml(root / "packages/a" / CONFIG_NAME, {"exclude-rules": [NPX_RULE, ROOT_FS_RULE]})
    _write_yaml(root / "packages/b" / CONFIG_NAME, {"exclude-rules": [NPX_RULE, ROOT_FS_RULE]})
    after = split_runner.invoke(cli, ["score", str(root)], catch_exceptions=False).stdout
    assert before != after


def test_the_project_root_skips_nested_configs(tmp_path: Path) -> None:
    root = _monorepo(tmp_path, {"packages/a": {"owner": "x"}}, root_config={})
    assert fastpath.find_project_root(root / "packages/a/.mcp.json") == root
    # Limitation (docs/monorepo.md): with no config at the root, the one config is the
    # root it always was, so a monorepo keeps a root config (an empty one will do).
    (root / CONFIG_NAME).unlink()
    assert fastpath.find_project_root(root / "packages/a/.mcp.json") == root / "packages/a"
    # Without .git, the highest config is the root.
    (root / ".git").rmdir()
    (root / CONFIG_NAME).write_text("", encoding="utf-8")
    assert fastpath.find_project_root(root / "packages/a/.mcp.json") == root


# ---- SARIF --------------------------------------------------------------------------------


def test_sarif_names_the_governing_config(tmp_path: Path, split_runner: CliRunner) -> None:
    root = _monorepo(tmp_path, {"packages/a": {"owner": "team-a", "business-unit": "payments"}})
    result = split_runner.invoke(cli, ["scan", str(root), "--format", "sarif", "--fail-on", "none"],
                                 catch_exceptions=False)
    (run,) = json.loads(result.stdout)["runs"]
    props = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]: r.get("properties", {})
             for r in run["results"]}
    assert props["packages/a/.mcp.json"]["aakConfig"] == "packages/a/.agent-audit-kit.yml"
    assert props["packages/a/.mcp.json"]["aakOwner"] == "team-a"
    assert props["packages/a/.mcp.json"]["aakBusinessUnit"] == "payments"
    assert "aakConfig" not in props["packages/b/.mcp.json"]  # no root config file to name


def test_split_by_config_writes_a_run_per_config(tmp_path: Path, split_runner: CliRunner) -> None:
    root = _monorepo(tmp_path, {"packages/a": {"owner": "team-a"}, "packages/c": {"owner": "team-c"}},
                     root_config={})
    result = split_runner.invoke(cli, ["scan", str(root), "--format", "sarif", "--fail-on", "none",
                                       "--split-by-config"], catch_exceptions=False)
    runs = json.loads(result.stdout)["runs"]
    ids = [r["automationDetails"]["id"] for r in runs]
    assert ids == ["agent-audit-kit/", "agent-audit-kit/packages/a/", "agent-audit-kit/packages/c/"]
    uris = [{r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in run["results"]}
            for run in runs]
    assert uris[0] == {"packages/b/.mcp.json"} and uris[1] == {"packages/a/.mcp.json"}
    assert runs[2]["results"] == [] and runs[2]["properties"] == {"aakConfig": "packages/c/.agent-audit-kit.yml"}
    assert "agentSurfaceFiles" in runs[0]["properties"]


def test_split_by_config_needs_a_sarif_report(tmp_path: Path, split_runner: CliRunner) -> None:
    root = _monorepo(tmp_path)
    result = split_runner.invoke(cli, ["scan", str(root), "--split-by-config"], catch_exceptions=False)
    assert result.exit_code == 2 and "--split-by-config shapes a SARIF report" in result.stderr
    # The root config's `format: sarif` is a SARIF report too.
    _write_yaml(root / CONFIG_NAME, {"format": "sarif", "fail-on": "none"})
    _write_yaml(root / "packages/a" / CONFIG_NAME, {"owner": "team-a"})
    result = split_runner.invoke(cli, ["scan", str(root), "--split-by-config"], catch_exceptions=False)
    assert result.exit_code == 0 and len(json.loads(result.stdout)["runs"]) == 2


def test_without_nested_configs_nothing_changes(tmp_path: Path, split_runner: CliRunner) -> None:
    root = _monorepo(tmp_path, root_config={"exclude-rules": ["AAK-KNOWN-VULN-003"]})
    report = _report(_scan(split_runner, root))
    assert all(key not in f for f in report["findings"] for key in ("config", "owner", "businessUnit"))
    split = split_runner.invoke(cli, ["scan", str(root), "--format", "sarif", "--fail-on", "none",
                                      "--split-by-config"], catch_exceptions=False)
    assert len(json.loads(split.stdout)["runs"]) == 1


# ---- Listing, refusals and errors -----------------------------------------------------------


def test_list_configs_prints_the_tree_and_scans_nothing(tmp_path: Path, split_runner: CliRunner) -> None:
    root = _monorepo(tmp_path, {"packages/a": {"owner": "team-a", "exclude-rules": [NPX_RULE]}}, root_config={})
    result = split_runner.invoke(cli, ["scan", str(root), "--list-configs"], catch_exceptions=False)
    assert result.exit_code == 0
    assert result.stdout.splitlines() == [
        "Root: .agent-audit-kit.yml",
        "packages/a/.agent-audit-kit.yml (governs packages/a/)",
        "  owner: team-a",
        f"  exclude-rules: {NPX_RULE}",
    ]


def test_list_configs_and_split_are_usage_errors_with_stdin_and_machine(
    tmp_path: Path, split_runner: CliRunner,
) -> None:
    root = _monorepo(tmp_path)
    stdin = split_runner.invoke(cli, ["scan", str(root), "--stdin", "--as", ".mcp.json", "--list-configs"], input="{}")
    machine = split_runner.invoke(cli, ["scan", "--machine", "--split-by-config"])
    assert stdin.exit_code == 2 and machine.exit_code == 2


def test_a_malformed_nested_config_is_an_error(tmp_path: Path, split_runner: CliRunner) -> None:
    root = _monorepo(tmp_path, {"packages/a": {"owner": ["not", "text"]}})
    result = _scan(split_runner, root)
    assert result.exit_code == 2 and "owner in packages/a/.agent-audit-kit.yml" in result.stderr
    (root / "packages/a" / CONFIG_NAME).write_text("owner: [unclosed\n", encoding="utf-8")
    result = _scan(split_runner, root)
    assert result.exit_code == 2 and "packages/a/.agent-audit-kit.yml is not valid YAML" in result.stderr


def test_a_nested_config_the_capped_reader_refuses_makes_the_scan_incomplete(
    tmp_path: Path, split_runner: CliRunner,
) -> None:
    root = _monorepo(tmp_path)
    (root / "packages/a" / CONFIG_NAME).write_text("owner: x\n" + "#" * 1_000_001, encoding="utf-8")
    result = split_runner.invoke(cli, ["scan", str(root), "--format", "json"], catch_exceptions=False)
    assert result.exit_code == 1 and "INCOMPLETE" in result.stderr
    fails = [f for f in json.loads(result.stdout)["findings"] if f["ruleId"] == "AAK-INTERNAL-SCANNER-FAIL"]
    assert [f["filePath"] for f in fails] == ["packages/a/.agent-audit-kit.yml"]


def test_configs_past_the_cap_are_reported_unread(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_tree, "MAX_CONFIGS", 3)
    for i in range(5):
        _write_yaml(tmp_path / f"p{i}" / CONFIG_NAME, {"owner": f"t{i}"})
    tree = discover(tmp_path)
    assert [s.directory for s in tree.scopes] == ["p0", "p1", "p2"]
    assert tree.unread == 2
    assert list(tree.refused) == ["p3/.agent-audit-kit.yml"]


# ---- Discovery ------------------------------------------------------------------------------


def test_discovery_skips_vendored_trees_ignored_paths_and_links(tmp_path: Path) -> None:
    for directory in ("a", "node_modules/x", ".claude/worktrees/w", "vendor/y", "b/c"):
        _write_yaml(tmp_path / directory / CONFIG_NAME, {"owner": "x"})
    if hasattr(os, "symlink"):
        os.symlink(tmp_path / "a", tmp_path / "link", target_is_directory=True)
    tree = discover(tmp_path, ignore=["vendor"])
    assert [s.directory for s in tree.scopes] == ["a", "b/c"]


def test_for_paths_finds_what_the_walk_finds_for_each_file(tmp_path: Path) -> None:
    rng = random.Random(1031)
    names = ["a", "b", "node_modules", "c", "vendor"]
    dirs: set[str] = set()
    for _ in range(60):
        depth = rng.randint(1, 5)
        dirs.add("/".join(rng.choice(names) for _ in range(depth)))
    for directory in sorted(dirs):
        (tmp_path / directory).mkdir(parents=True, exist_ok=True)
        if rng.random() < 0.5:
            _write_yaml(tmp_path / directory / CONFIG_NAME, {"owner": directory})
    walked = discover(tmp_path, ignore=["vendor"])
    for directory in sorted(dirs):
        rel = f"{directory}/.mcp.json"
        alone = for_paths(tmp_path, [rel], ignore=["vendor"])
        expected = walked.nearest(rel)
        got = alone.nearest(rel)
        assert (got.source if got else None) == (expected.source if expected else None), rel
