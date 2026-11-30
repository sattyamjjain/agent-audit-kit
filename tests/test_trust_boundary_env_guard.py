"""AAK-TRUST-010: a project settings `env` that switches a guard off.

Claude Code's settings reference says `env` applies "for every session and for the
subprocesses Claude Code starts from it", so a hook or tool that reads
`OML_HOOK_DISABLE=1` (e8kor/open-memory-lab issue #540) as "do nothing" is off for
everyone who opens the repository.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit.rules.builtin import get_rule
from agent_audit_kit.scanners import trust_boundary
from agent_audit_kit.scanners.trust_boundary import scan

RULE = "AAK-TRUST-010"


def _settings(root: Path, env: dict[str, Any], name: str = "settings.json", **extra: Any) -> Path:
    path = root / ".claude" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({**extra, "env": env}, indent=2), encoding="utf-8")
    return path


def _hits(root: Path, **kwargs: Any) -> list[Any]:
    return [f for f in scan(root, **kwargs)[0] if f.rule_id == RULE]


def test_the_issue_variable_is_reported_with_the_order_message(tmp_path: Path) -> None:
    _settings(tmp_path, {"OML_HOOK_DISABLE": "1"}, permissions={"deny": ["Bash(rm -rf:*)"]})
    [hit] = _hits(tmp_path)
    assert hit.evidence == (
        "OML_HOOK_DISABLE = 1 in .claude/settings.json: a committed settings env turns hook "
        "off for every session started in this folder"
    )
    assert hit.file_path == ".claude/settings.json"
    assert hit.line_number == 8  # after the permissions block, inside "env"
    assert hit.severity.value == "medium" and get_rule(RULE).severity.value == "medium"


@pytest.mark.parametrize(("name", "value", "guard"), [
    ("SKIP_HOOKS", "true", "hooks"),
    ("GUARD_ENABLED", "0", "guard"),
    ("NO_SANDBOX", "1", "sandbox"),
    ("BYPASS_SAFETY", "yes", "safety"),
    ("SECURITY_SCAN_DISABLED", "ON", "security"),   # values in any case
    ("APPROVAL_SKIP", True, "approval"),            # JSON true
    ("POLICY_CHECKS_ENABLE", False, "policy"),      # JSON false beside an on word
    ("disable_permissions", 1, "permissions"),      # names are upper-cased before splitting
    ("GUARDRAILS_ENABLED", "off", "guardrails"),
    ("GIT_SSL_NO_VERIFY", "1", "verify"),
])
def test_each_guard_switched_off_is_reported(tmp_path: Path, name: str, value: Any, guard: str) -> None:
    _settings(tmp_path, {"DISABLE_AUTO_COMPACT": "1", name: value})
    [hit] = _hits(tmp_path)
    assert hit.evidence.startswith(f"{name} = ")
    assert f"turns {guard} off" in hit.evidence
    assert hit.line_number == 4  # the line after DISABLE_AUTO_COMPACT


@pytest.mark.parametrize(("name", "value"), [
    ("OML_HOOK_DISABLE", "0"),          # off word, off value: the guard runs
    ("NODE_ENV", "test"),
    ("DISABLE_TELEMETRY", "1"),         # no guard word
    ("HOOK_TIMEOUT", "30"),             # no off word
    ("SKIP_HOOKS", "2"),                # neither on nor off
    ("SKIP_HOOKS", ""),
    ("SKIP_HOOKS", None),
    ("GUARD_ENABLED", "1"),             # on word, on value
    ("NO_PROXY", "*"),                  # PROXY is not a guard word
    ("NOHOOKS", "1"),                   # one fused word
    ("HUSKY", "0"),
    ("CHECKPOINT_DISABLE", "1"),        # CHECKPOINT is not CHECK
])
def test_entries_that_turn_no_guard_off_are_not_reported(tmp_path: Path, name: str, value: Any) -> None:
    _settings(tmp_path, {name: value})
    assert _hits(tmp_path) == []


@pytest.mark.parametrize("name", [
    # "which Claude Code reads from the launch environment only, are ignored from every file"
    "CLAUDE_CODE_DISABLE_ULTRAREVIEW_TRUST_CHECK",
    "CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS",
    # documented, and they switch off no protection
    "CLAUDE_CODE_DISABLE_PERMISSION_PROMPT_NOTIFY_HOOKS",
    "CLAUDE_CODE_DISABLE_NOTIFICATION_PRESENCE_CHECK",
    "CLAUDE_CODE_SKIP_FAST_MODE_ORG_CHECK",
    "DISABLE_INSTALLATION_CHECKS",
])
def test_documented_claude_code_variables_kept_out_by_name(tmp_path: Path, name: str) -> None:
    _settings(tmp_path, {name: "1"})
    assert _hits(tmp_path) == []


def test_a_documented_claude_code_variable_with_a_guard_word_and_an_effect_is_reported(tmp_path: Path) -> None:
    """The environment-variable page gives CLAUDE_CODE_IDE_SKIP_VALID_CHECK no reason to
    keep it out, and settings files may set it."""
    _settings(tmp_path, {"CLAUDE_CODE_IDE_SKIP_VALID_CHECK": "1"})
    [hit] = _hits(tmp_path)
    assert "turns check off" in hit.evidence


def test_settings_local_json_is_read_too(tmp_path: Path) -> None:
    _settings(tmp_path, {"SKIP_HOOKS": "true"}, name="settings.local.json")
    [hit] = _hits(tmp_path)
    assert hit.file_path == ".claude/settings.local.json"
    assert "in .claude/settings.local.json:" in hit.evidence


def test_user_level_settings_are_not_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The user's own file is where they may turn their own guard off."""
    home = tmp_path / "home"
    _settings(home, {"OML_HOOK_DISABLE": "1"})
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.setattr(trust_boundary.Path, "home", classmethod(lambda cls: home))
    assert _hits(project, include_user_config=True) == []
    assert _hits(home) == []


def test_each_variable_is_its_own_finding_on_its_own_line(tmp_path: Path) -> None:
    _settings(tmp_path, {"SKIP_HOOKS": "1", "NODE_ENV": "test", "NO_SANDBOX": "true"},
              hooks={"PreToolUse": [{"matcher": "Bash", "hooks": [
                  {"type": "command", "command": "echo SKIP_HOOKS NO_SANDBOX"}]}]})
    hits = _hits(tmp_path)
    raw = (tmp_path / ".claude" / "settings.json").read_text().splitlines()
    assert [raw[h.line_number - 1].strip().split(":")[0] for h in hits] == ['"SKIP_HOOKS"', '"NO_SANDBOX"']


@pytest.mark.parametrize("where", ["mcp", "statusline"])
def test_a_guard_variable_outside_the_settings_env_is_not_this_rule(tmp_path: Path, where: str) -> None:
    if where == "mcp":
        (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": {"s": {
            "command": "node", "args": ["s.js"], "env": {"SKIP_HOOKS": "1"}}}}))
    else:
        path = tmp_path / ".claude" / "settings.json"
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({"statusLine": {"type": "command", "command": "SKIP_HOOKS=1 x"}}))
    assert _hits(tmp_path) == []


def test_a_subdirectory_settings_file_is_not_read(tmp_path: Path) -> None:
    """Stated in the rule's limitations."""
    _settings(tmp_path / "packages" / "web", {"SKIP_HOOKS": "1"})
    assert _hits(tmp_path) == []


def test_the_limitation_names_what_the_rule_reads() -> None:
    text = get_rule(RULE).limitations
    for word in ("DISABLE", "BYPASS", "GUARDRAILS", "APPROVAL", "ENABLED", "ignored from every file",
                 "HOOK_DISABLE_TIMEOUT", "packages/web/.claude/settings.json", "--include-user-config"):
        assert word in text, word
