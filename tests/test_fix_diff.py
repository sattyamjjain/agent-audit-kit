"""`aak fix --dry-run --diff`, `--rule` and `--file`: the plumbing `aak_suggest_fix` shares."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from click.testing import CliRunner

from agent_audit_kit import fix
from agent_audit_kit.cli import cli
from agent_audit_kit.engine import run_scan

SETTINGS = {"enableAllProjectMcpServers": True, "permissions": {"allow": ["Bash(*)"]}}


def _project(root: Path) -> Path:
    for sub in ("a", "b"):
        (root / sub / ".claude").mkdir(parents=True)
    (root / ".claude").mkdir()
    (root / ".claude" / "settings.json").write_text(json.dumps(SETTINGS), encoding="utf-8")
    return root


def _digest(root: Path) -> dict[str, str]:
    return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*")) if p.is_file()}


def _fix(*args: str) -> tuple[int, str]:
    result = CliRunner().invoke(cli, ["fix", *args])
    return result.exit_code, result.output


def test_dry_run_diff_for_one_rule_prints_a_unified_diff_and_writes_nothing(tmp_path: Path) -> None:
    root = _project(tmp_path)
    before = _digest(root)
    code, out = _fix(str(root), "--dry-run", "--diff", "--unsafe-fixes", "--rule", "AAK-TRUST-004")
    assert code == 0
    assert "Would fix 1 issue(s):\n  AAK-TRUST-004: Added default deny rules" in out
    assert "--- a/.claude/settings.json\n+++ b/.claude/settings.json\n@@ " in out
    assert '+    "deny": [' in out
    assert "enableAllProjectMcpServers\": false" not in out  # TRUST-001's recipe did not run
    assert _digest(root) == before


def test_diff_needs_dry_run(tmp_path: Path) -> None:
    root = _project(tmp_path)
    before = _digest(root)
    code, out = _fix(str(root), "--diff")
    assert code == 2 and "--diff needs --dry-run" in out
    assert _digest(root) == before


def test_an_unknown_rule_is_an_error(tmp_path: Path) -> None:
    code, out = _fix(str(_project(tmp_path)), "--dry-run", "--rule", "AAK-NOPE-001")
    assert code == 2 and "no rule AAK-NOPE-001" in out


def test_file_restricts_the_findings_fixed(tmp_path: Path) -> None:
    root = _project(tmp_path)
    (root / "a" / ".claude" / "settings.json").write_text(json.dumps(SETTINGS), encoding="utf-8")
    code, out = _fix(str(root), "--dry-run", "--file", ".claude/settings.json")
    assert code == 0 and out.count("AAK-TRUST-001") == 1
    code, out = _fix(str(root), "--dry-run", "--file", str(root / ".claude" / "settings.json"))
    assert code == 0 and out.count("AAK-TRUST-001") == 1
    code, out = _fix(str(root), "--dry-run", "--file", "nothing-here.json")
    assert code == 0 and "No auto-fixable issues found." in out


def test_a_real_run_with_rule_applies_only_that_rule(tmp_path: Path) -> None:
    root = _project(tmp_path)
    code, out = _fix(str(root), "--unsafe-fixes", "--rule", "AAK-TRUST-001")
    assert code == 0 and "Fixed 1 issue(s):" in out
    data = json.loads((root / ".claude" / "settings.json").read_text(encoding="utf-8"))
    assert data["enableAllProjectMcpServers"] is False and "deny" not in data["permissions"]


def test_planned_diffs_mask_credential_values(tmp_path: Path) -> None:
    secret = "sk-ant-api03-" + "Q" * 80
    (tmp_path / ".cursor").mkdir()
    (tmp_path / ".cursor" / "mcp.json").write_text(json.dumps({"mcpServers": {"x": {
        "command": "node", "args": ["server.js"], "env": {"ANTHROPIC_API_KEY": secret}}}}, indent=2),
        encoding="utf-8")
    findings = run_scan(tmp_path).findings
    plan = fix.fix_findings(tmp_path, findings, dry_run=True, rule_ids=["AAK-SECRET-007"], unsafe_fixes=True)
    diffs = fix.planned_diffs(tmp_path, plan.writes)
    assert list(diffs) == [".cursor/mcp.json"]
    assert secret not in diffs[".cursor/mcp.json"] and "${ANTHROPIC_API_KEY}" in diffs[".cursor/mcp.json"]
    assert "-" in diffs[".cursor/mcp.json"] and "***" in diffs[".cursor/mcp.json"]


def test_a_long_diff_is_cut_at_a_line_end(tmp_path: Path) -> None:
    target = tmp_path / "big.txt"
    target.write_text("".join(f"line {i}\n" for i in range(5000)), encoding="utf-8")
    after = "".join(f"changed {i}\n" for i in range(5000)).encode()
    diffs = fix.planned_diffs(tmp_path, {target: after}, max_bytes=2000)
    text = diffs["big.txt"]
    assert len(text.encode()) <= 2000
    assert text.endswith(fix.DIFF_CUT_NOTE.format(limit=2000) + "\n")
