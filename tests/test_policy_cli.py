"""`aak policy validate` and `aak policy show` (agent_audit_kit/commands/policy.py)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import yaml
from click.testing import CliRunner

from agent_audit_kit.cli import cli

FIXTURE_POLICY = Path(__file__).parent / "fixtures" / "org_policy" / "policy.yml"


def _policy(path: Path, **body: Any) -> Path:
    path.write_text(yaml.safe_dump({"schemaVersion": "policy-v1", "name": "acme", **body}), encoding="utf-8")
    return path


def _invoke(runner: CliRunner, *args: str, env: dict[str, str] | None = None) -> Any:
    return runner.invoke(cli, ["policy", *args], env={"AAK_ORG_POLICY": "", **(env or {})}, catch_exceptions=False)


def test_validate_accepts_a_usable_policy(split_runner: CliRunner) -> None:
    result = _invoke(split_runner, "validate", str(FIXTURE_POLICY))
    assert result.exit_code == 0
    digest = hashlib.sha256(FIXTURE_POLICY.read_bytes()).hexdigest()
    assert f"policy fixture-policy (sha256 {digest[:8]}) is valid" in result.stdout
    assert "servers 6, hosts 3, packages 4" in result.stdout


def test_validate_refuses_an_unknown_rule_a_scan_only_warns_about(tmp_path: Path, split_runner: CliRunner) -> None:
    path = _policy(tmp_path / "p.yml", floor={"locked-rules": ["AAK-NO-SUCH-001"]})
    result = _invoke(split_runner, "validate", str(path))
    assert result.exit_code == 2 and "AAK-NO-SUCH-001 names no rule" in result.stderr


def test_validate_refuses_a_malformed_policy_and_a_missing_file(tmp_path: Path, split_runner: CliRunner) -> None:
    bad = _policy(tmp_path / "p.yml", servers={"deny": ["nope"]})
    assert _invoke(split_runner, "validate", str(bad)).exit_code == 2
    missing = _invoke(split_runner, "validate", str(tmp_path / "none.yml"))
    assert missing.exit_code == 2 and "no policy file" in missing.stderr


def test_show_without_a_policy_lists_defaults_and_the_repository(tmp_path: Path, split_runner: CliRunner) -> None:
    (tmp_path / ".agent-audit-kit.yml").write_text("fail-on: medium\n", encoding="utf-8")
    result = _invoke(split_runner, "show", str(tmp_path), "--format", "json")
    shown = json.loads(result.stdout)
    rows = {row["key"]: (row["value"], row["source"]) for row in shown["settings"]}
    assert shown["schemaVersion"] == "policy-show-v1" and shown["policy"] is None
    assert rows["fail-on"] == ("medium", "repo") and rows["format"] == ("console", "default")


def test_show_names_every_source_and_the_clamps(tmp_path: Path, split_runner: CliRunner) -> None:
    policy = _policy(tmp_path / "policy.yml", defaults={"format": "sarif", "severity": "high"},
                     floor={"fail-on": "high", "severity": "medium", "locked-rules": ["AAK-MCP-001"]},
                     servers={"deny": ["name:retired-*"]})
    project = tmp_path / "project"
    project.mkdir()
    (project / ".agent-audit-kit.yml").write_text(
        "fail-on: none\nexclude-rules: [AAK-MCP-001, AAK-MCP-005]\n", encoding="utf-8",
    )
    result = _invoke(split_runner, "show", str(project), "--org-policy", str(policy), "--format", "json")
    assert result.exit_code == 0, result.stderr
    shown = json.loads(result.stdout)
    rows = {row["key"]: (row["value"], row["source"]) for row in shown["settings"]}
    assert rows["format"] == ("sarif", "org-default")
    assert rows["fail-on"] == ("high", "floor")
    assert rows["severity"] == ("medium", "floor")
    assert rows["exclude-rules"][0] == ["AAK-MCP-005"]
    assert any("fail-on none in .agent-audit-kit.yml raised to high" in line for line in shown["clamps"])
    assert any("not excluded: locked" in line for line in shown["clamps"])
    assert "AAK-MCP-001" in shown["lockedRules"]
    assert all(rule in shown["lockedRules"] for rule in ("AAK-ORGPOLICY-SERVER-DENIED-001",))


def test_show_text_reads_the_environment(tmp_path: Path, split_runner: CliRunner) -> None:
    policy = _policy(tmp_path / "policy.yml", floor={"fail-on": "high"})
    result = _invoke(split_runner, "show", str(tmp_path), env={"AAK_ORG_POLICY": str(policy)})
    assert result.exit_code == 0
    assert result.stdout.startswith("Org policy: acme (sha256 ")
    assert "fail-on" in result.stdout and "floor" in result.stdout


def test_show_refuses_a_policy_it_cannot_use(tmp_path: Path, split_runner: CliRunner) -> None:
    result = _invoke(split_runner, "show", str(tmp_path), "--org-policy", "https://p.example/x.yml")
    assert result.exit_code == 2 and "#sha256=" in result.stderr


def test_the_group_is_listed_under_org_and_fleet(split_runner: CliRunner) -> None:
    result = split_runner.invoke(cli, ["--help"])
    assert "Org and fleet" in result.stdout and "policy" in result.stdout
