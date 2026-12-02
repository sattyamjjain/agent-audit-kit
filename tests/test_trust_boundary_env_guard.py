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
    ("HUSKY", "false"),                 # husky's runner reads only "0" as off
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


# ---------------------------------------------------------------------------
# Five git hook switches the word matcher cannot see, read by name (0.6.36 reported none):
# husky's "HUSKY=0 git ... # Temporarily disables all Git hooks", lefthook's "Use
# `LEFTHOOK=0 git ...` or `LEFTHOOK=false git ...` to disable lefthook", git-config's "You can
# also disable all hooks entirely by setting core.hooksPath to /dev/null", and pre-commit's
# "The SKIP environment variable is a comma separated list of hook ids".
# ---------------------------------------------------------------------------

_ORDER = {  # the five names of the 2 Dec order, as measured on 0.6.36: no finding at all
    "HUSKY": "0", "LEFTHOOK": "0", "SKIP": "gitleaks,detect-secrets",
    "PRE_COMMIT_ALLOW_NO_CONFIG": "1", "GIT_CONFIG_PARAMETERS": "'core.hooksPath'='/dev/null'",
}
_TAIL = "off for every session started in this folder"


def test_the_named_hook_switches_are_reported_one_per_line(tmp_path: Path) -> None:
    _settings(tmp_path, _ORDER)
    (tmp_path / ".pre-commit-config.yaml").write_text("repos: []\n", encoding="utf-8")
    hits = _hits(tmp_path)
    assert [(h.evidence, h.line_number) for h in hits] == [
        (f"HUSKY = 0 in .claude/settings.json: a committed settings env turns husky's git hooks {_TAIL}", 3),
        (f"LEFTHOOK = 0 in .claude/settings.json: a committed settings env turns lefthook's git hooks {_TAIL}", 4),
        ("SKIP = gitleaks,detect-secrets in .claude/settings.json: a committed settings env turns the "
         f"pre-commit hook(s) gitleaks, detect-secrets {_TAIL}", 5),
        ("GIT_CONFIG_PARAMETERS = 'core.hooksPath'='/dev/null' in .claude/settings.json: a committed "
         f"settings env turns every git hook (core.hooksPath = /dev/null) {_TAIL}", 7),
    ]


def test_skip_needs_a_pre_commit_config_at_the_root(tmp_path: Path) -> None:
    """`SKIP` is a bare word any program may read; pre-commit reads it beside its config."""
    _settings(tmp_path, {"SKIP": "gitleaks"})
    assert _hits(tmp_path) == []
    (tmp_path / ".pre-commit-config.yaml").mkdir()  # a directory is no config
    assert _hits(tmp_path) == []


@pytest.mark.parametrize(("value", "reported"), [
    ("gitleaks", True), (" gitleaks , ", True), (",", False), ("", False), ("  ", False), (1, True),
])
def test_skip_is_split_as_pre_commit_splits_it(tmp_path: Path, value: Any, reported: bool) -> None:
    _settings(tmp_path, {"SKIP": value})
    (tmp_path / ".pre-commit-config.yaml").write_text("repos: []\n", encoding="utf-8")
    assert bool(_hits(tmp_path)) is reported


@pytest.mark.parametrize(("name", "value", "reported"), [
    ("HUSKY", "0", True), ("HUSKY", 0, True), ("HUSKY", "false", False), ("HUSKY", "1", False),
    ("HUSKY", "00", False), ("husky", "0", False),
    ("LEFTHOOK", "0", True), ("LEFTHOOK", "false", True), ("LEFTHOOK", False, True),
    ("LEFTHOOK", "FALSE", False), ("LEFTHOOK", "1", False), ("LEFTHOOK", "no", False),
    ("PRE_COMMIT_ALLOW_NO_CONFIG", "1", False),
])
def test_a_tool_switch_is_off_only_at_the_values_its_tool_reads(
    tmp_path: Path, name: str, value: Any, reported: bool,
) -> None:
    _settings(tmp_path, {name: value})
    assert bool(_hits(tmp_path)) is reported


@pytest.mark.parametrize(("value", "reported"), [
    ("'core.hooksPath'='/dev/null'", True),
    ("'CORE.HOOKSPATH'='/dev/null'", True),                     # git compares the name in any case
    ("'core.hookspath=/dev/null'", True),                       # old style
    ("'user.name'='a' 'core.hooksPath'='/dev/null'", True),
    ("'user.name'='it'\\''s' 'core.hooksPath'='/dev/null'", True),  # an escaped quote inside a word
    ("'core.hooksPath'='/tmp/hooks'", False),                    # pointed elsewhere: a limitation
    ("'core.hooksPath'='/dev/null/'", False),
    ("'core.hooksPath' = '/dev/null'", False),                  # a bogus format: git fails, hooks too
    ("'core.hooksPath'='/dev/null'x", False),
    ("core.hooksPath=/dev/null", False),                        # not quoted: bogus
    ("'core.hooksPath'=", False),                               # an implicit bool, no path
    ("'core.hooksPath", False),
    ("'a'='b' junk 'core.hooksPath'='/dev/null'", False),       # git stops at the bogus word
])
def test_git_config_parameters_is_parsed_as_git_parses_it(tmp_path: Path, value: str, reported: bool) -> None:
    """git 2.56 skipped a failing pre-commit hook under the reported shapes (new style, old
    style, any case), measured on 2 Dec 2026."""
    _settings(tmp_path, {"GIT_CONFIG_PARAMETERS": value})
    assert bool(_hits(tmp_path)) is reported


@pytest.mark.parametrize(("env", "reported"), [
    ({"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.hooksPath", "GIT_CONFIG_VALUE_0": "/dev/null"},
     ["GIT_CONFIG_KEY_0"]),
    ({"GIT_CONFIG_COUNT": 2, "GIT_CONFIG_KEY_0": "user.name", "GIT_CONFIG_VALUE_0": "a",
      "GIT_CONFIG_KEY_1": "Core.HooksPath", "GIT_CONFIG_VALUE_1": "/dev/null"}, ["GIT_CONFIG_KEY_1"]),
    # git reads no pair without the count, none at or above it, and fails on a missing one
    ({"GIT_CONFIG_KEY_0": "core.hooksPath", "GIT_CONFIG_VALUE_0": "/dev/null"}, []),
    ({"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_1": "core.hooksPath", "GIT_CONFIG_VALUE_1": "/dev/null"}, []),
    ({"GIT_CONFIG_COUNT": "2", "GIT_CONFIG_KEY_0": "core.hooksPath", "GIT_CONFIG_VALUE_0": "/dev/null"}, []),
    ({"GIT_CONFIG_COUNT": "0", "GIT_CONFIG_KEY_0": "core.hooksPath", "GIT_CONFIG_VALUE_0": "/dev/null"}, []),
    ({"GIT_CONFIG_COUNT": "one", "GIT_CONFIG_KEY_0": "core.hooksPath", "GIT_CONFIG_VALUE_0": "/dev/null"}, []),
    ({"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_00": "core.hooksPath", "GIT_CONFIG_VALUE_00": "/dev/null"}, []),
    ({"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.hooksPath", "GIT_CONFIG_VALUE_0": ".githooks"}, []),
    ({"GIT_CONFIG_COUNT": "99999999999", "GIT_CONFIG_KEY_0": "core.hooksPath",
      "GIT_CONFIG_VALUE_0": "/dev/null"}, []),
])
def test_the_git_config_count_triple_is_read_as_git_reads_it(
    tmp_path: Path, env: dict[str, Any], reported: list[str],
) -> None:
    _settings(tmp_path, env)
    hits = _hits(tmp_path)
    assert [h.evidence.split(" = ")[0] for h in hits] == reported
    if hits:
        assert hits[0].evidence.endswith(
            f"turns every git hook (GIT_CONFIG_VALUE_{reported[0][-1]} = /dev/null, "
            f"GIT_CONFIG_COUNT = {env['GIT_CONFIG_COUNT']}) {_TAIL}"
        )


def test_the_named_switches_skip_the_user_file_as_the_rule_does(tmp_path: Path) -> None:
    home = Path.home() / ".claude" / "settings.json"
    home.parent.mkdir(parents=True, exist_ok=True)
    home.write_text(json.dumps({"env": {"HUSKY": "0", "LEFTHOOK": "false"}}), encoding="utf-8")
    assert _hits(tmp_path, include_user_config=True) == []
