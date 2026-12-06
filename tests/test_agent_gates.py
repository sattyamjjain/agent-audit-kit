"""AAK-POLICY-OPTIONAL-TRUST-001, AAK-HOOK-FAILOPEN-001, AAK-HOOK-MISSING-BLOCKS-001,
AAK-PERM-ASK-BYPASS-001, AAK-AGENT-TRUST-012 and AAK-AGENT-SUBAGENT-TOOLS-001.

The shape sources are fixture files under `tests/fixtures/agent_gates/`, so the self-scan does not
read them here. The hook scripts are real scripts: the first hook tests run them through a real
interpreter where one is installed, so the rule's verdict and the exit code are checked side by side.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Category, Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.scanners.agent_gates import (
    _ANY, _NONZERO, RULE_ASK, RULE_HOOK, RULE_LAUNCH, RULE_MISSING_BLOCKS, RULE_OPTIONAL, RULE_SUBAGENT, _Missing,
    _outcome, _Parser, _Resolved, _run_body, _shell_words, _tokens, _World, scan,
)

FIXTURES = Path(__file__).parent / "fixtures" / "agent_gates"
OPTIONAL = FIXTURES / "optional"
HOOKS = FIXTURES / "hooks"


def _rules(root: Path, rule: str) -> list[Any]:
    return [f for f in scan(root)[0] if f.rule_id == rule]


def test_rules_are_registered() -> None:
    assert RULES[RULE_OPTIONAL].severity is Severity.MEDIUM
    assert RULES[RULE_OPTIONAL].category is Category.TRUST_BOUNDARY
    assert RULES[RULE_HOOK].severity is Severity.HIGH
    assert RULES[RULE_HOOK].category is Category.HOOK_INJECTION
    assert RULES[RULE_SUBAGENT].severity is Severity.MEDIUM
    assert RULES[RULE_SUBAGENT].category is Category.AGENT_CONFIG
    assert RULES[RULE_ASK].severity is Severity.HIGH  # what AAK-HOOK-FAILOPEN-001 gave it
    assert RULES[RULE_ASK].category is Category.TRUST_BOUNDARY
    assert RULES[RULE_LAUNCH].severity is Severity.HIGH
    assert RULES[RULE_LAUNCH].category is Category.AGENT_CONFIG
    # Every call refused is a broken setup, not an opening: below the DoS rules a peer can trigger.
    assert RULES[RULE_MISSING_BLOCKS].severity is Severity.LOW
    assert RULES[RULE_MISSING_BLOCKS].category is Category.HOOK_INJECTION
    assert RULES[RULE_MISSING_BLOCKS].aicm_references == ["BCR-01"]
    for rule in (RULE_OPTIONAL, RULE_HOOK, RULE_MISSING_BLOCKS, RULE_ASK, RULE_LAUNCH, RULE_SUBAGENT):
        assert RULES[rule].limitations
        assert not RULES[rule].owasp_mcp_references, "not an MCP surface"


def test_the_engine_runs_the_module(tmp_path: Path) -> None:
    shutil.copy(OPTIONAL / "positive_none.py", tmp_path / "guard.py")
    result = run_scan(project_root=tmp_path, rules=[RULE_OPTIONAL], strict_loading=True)
    assert [f.rule_id for f in result.findings] == [RULE_OPTIONAL]


# -- AAK-POLICY-OPTIONAL-TRUST-001 ------------------------------------------------------------


@pytest.mark.parametrize("name, expected", [
    ("positive_none.py", "key_matches_pin is False"),
    ("positive_required_optional.py", "token_valid is False"),
    ("positive_refute.py", "key_revoked is True"),
    ("positive_default_true.py", "verified=True"),
    ("positive_default_false.py", "revoked=False"),
])
def test_a_check_that_passes_on_nothing_fires(tmp_path: Path, name: str, expected: str) -> None:
    shutil.copy(OPTIONAL / name, tmp_path / "guard.py")
    found = _rules(tmp_path, RULE_OPTIONAL)
    assert len(found) == 1
    assert expected in found[0].evidence
    assert found[0].line_number and found[0].line_number > 1


@pytest.mark.parametrize("name", sorted(p.name for p in OPTIONAL.glob("negative_*.py")))
def test_a_check_that_answers_none_does_not_fire(tmp_path: Path, name: str) -> None:
    shutil.copy(OPTIONAL / name, tmp_path / "guard.py")
    assert _rules(tmp_path, RULE_OPTIONAL) == []


@pytest.mark.parametrize("rel", ["tests/guard.py", "fixtures/guard.py", "test_guard.py", "guard_test.py", "conftest.py"])
def test_test_paths_are_skipped(tmp_path: Path, rel: str) -> None:
    target = tmp_path / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(OPTIONAL / "positive_none.py", target)
    assert _rules(tmp_path, RULE_OPTIONAL) == []


def test_a_nested_function_is_read_on_its_own(tmp_path: Path) -> None:
    (tmp_path / "guard.py").write_text(
        "def outer(verified=None):\n"
        "    def inner(verified=None):\n"
        "        if verified is None:\n"
        "            return 'unknown'\n"
        "        return 'known'\n"
        "    if verified is False:\n"
        "        return inner()\n"
        "    return 'admit'\n"
    )
    found = _rules(tmp_path, RULE_OPTIONAL)
    assert [f.line_number for f in found] == [6]


def test_a_test_in_an_and_or_is_read(tmp_path: Path) -> None:
    (tmp_path / "guard.py").write_text(
        "def admit(strict, verified=None):\n"
        "    if strict and verified is False:\n"
        "        raise PermissionError('no')\n"
        "    return 'admit'\n"
    )
    assert len(_rules(tmp_path, RULE_OPTIONAL)) == 1


@pytest.mark.parametrize("annotation", ['"Optional[bool]"', '"typing.Optional[bool]"', '"bool | None"', '"Union[None, bool]"'])
def test_a_quoted_annotation_is_read(tmp_path: Path, annotation: str) -> None:
    (tmp_path / "guard.py").write_text(
        f"def admit(verified: {annotation}):\n    if verified is False:\n        raise PermissionError('no')\n"
    )
    assert len(_rules(tmp_path, RULE_OPTIONAL)) == 1


def test_a_branch_that_goes_on_is_no_refusal(tmp_path: Path) -> None:
    (tmp_path / "guard.py").write_text(
        "def admit(verified=None):\n"
        "    if verified is False:\n"
        "        print('note it')\n"
        "    return 'admit'\n"
    )
    assert _rules(tmp_path, RULE_OPTIONAL) == []


# -- AAK-HOOK-FAILOPEN-001: the script ---------------------------------------------------------

_FIRES = [
    "py_uncaught.py", "py_main_uncaught.py", "py_except_passes.py", "py_narrow_except.py", "py_exit_one.py",
    "py_exit_message.py", "py_return_one.py",
    "sh_errexit.sh", "sh_shebang.sh", "sh_exit_one.sh",
    "js_uncaught.mjs", "js_catch_allows.mjs", "js_exit_one.mjs",
]
_QUIET = [
    "py_wrapped.py", "py_wrapped_in_main.py", "py_deny_json.py", "py_helper_blocks.py", "py_usage.py", "py_logger.py",
    "py_allow_only.py",
    "sh_trap.sh", "sh_trap_function.sh", "sh_set_off.sh", "sh_comment.sh", "sh_usage.sh",
    "js_catch_blocks.mjs", "js_catch_helper.mjs", "js_arrow_helper.mjs", "js_uncaught_handler.mjs", "js_deny_json.mjs",
    "js_allow_only.mjs",
]
_INTERPRETERS = {".py": sys.executable, ".sh": "bash", ".mjs": "node"}
#: These run the fixture under /bin/sh, or bash with nothing else on PATH, as Claude
#: Code runs a hook on Linux and macOS; Windows has neither.
_POSIX_SHELL = pytest.mark.skipif(os.name == "nt", reason="runs the hook under a POSIX /bin/sh")


def _settings(tmp_path: Path, *handlers: dict[str, Any], event: str = "PreToolUse", name: str = "settings.json") -> None:
    target = tmp_path / ".claude" / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps({"hooks": {event: [{"matcher": "Bash", "hooks": list(handlers)}]}}))


def _project(tmp_path: Path, script: str, **handler: Any) -> str:
    hooks = tmp_path / ".claude" / "hooks"
    hooks.mkdir(parents=True, exist_ok=True)
    shutil.copy(HOOKS / script, hooks / script)
    _settings(tmp_path, {"type": "command", "command": f"{_INTERPRETERS[Path(script).suffix]} .claude/hooks/{script}", **handler})
    return f".claude/hooks/{script}"


@pytest.mark.parametrize("script", _FIRES)
def test_a_gate_that_can_fail_open_fires(tmp_path: Path, script: str) -> None:
    rel = _project(tmp_path, script)
    found = _rules(tmp_path, RULE_HOOK)
    assert [f.file_path for f in found] == [rel]
    assert "fails open" in found[0].evidence
    assert ".claude/settings.json" in found[0].evidence


@pytest.mark.parametrize("script", _QUIET)
def test_a_gate_that_closes_on_failure_does_not_fire(tmp_path: Path, script: str) -> None:
    _project(tmp_path, script)
    assert _rules(tmp_path, RULE_HOOK) == []


def test_every_fixture_script_is_in_a_list() -> None:
    assert sorted(p.name for p in HOOKS.iterdir()) == sorted(_FIRES + _QUIET)


# What the rule says about a script is what the script does when it hits an error. Empty stdin
# breaks JSON parsing, `{}` breaks the field lookup, and the shell ones find no jq on an empty PATH.
@pytest.mark.parametrize("script, stdin", [
    ("py_uncaught.py", ""), ("py_main_uncaught.py", ""), ("py_except_passes.py", ""), ("py_narrow_except.py", "{}"),
    ("py_exit_one.py", ""), ("py_exit_message.py", ""), ("py_return_one.py", "[]"),
])
def test_the_scripts_it_fires_on_do_not_exit_two_on_an_error(script: str, stdin: str) -> None:
    done = subprocess.run([sys.executable, str(HOOKS / script)], input=stdin, capture_output=True, text=True, timeout=30)
    assert done.returncode != 2


@pytest.mark.parametrize("script", ["py_wrapped.py", "py_wrapped_in_main.py", "py_helper_blocks.py", "py_usage.py"])
def test_the_scripts_it_stays_quiet_on_exit_two_on_bad_input(script: str) -> None:
    done = subprocess.run([sys.executable, str(HOOKS / script)], input="", capture_output=True, text=True, timeout=30)
    assert done.returncode == 2


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
@pytest.mark.parametrize("script, blocks", [
    ("js_uncaught.mjs", False), ("js_catch_allows.mjs", False), ("js_catch_blocks.mjs", True), ("js_catch_helper.mjs", True),
])
def test_node_scripts_exit_as_the_rule_says(script: str, blocks: bool) -> None:
    done = subprocess.run(["node", str(HOOKS / script)], input="", capture_output=True, text=True, timeout=30)
    assert (done.returncode == 2) is blocks


@_POSIX_SHELL
@pytest.mark.parametrize("script, blocks", [("sh_errexit.sh", False), ("sh_trap.sh", True), ("sh_trap_function.sh", True)])
def test_shell_scripts_exit_as_the_rule_says(script: str, blocks: bool, tmp_path: Path) -> None:
    bash = shutil.which("bash")
    assert bash
    # No jq on this PATH, so the first command fails with 127.
    done = subprocess.run([bash, str(HOOKS / script)], input="", capture_output=True, text=True, timeout=30,
                          env={"PATH": str(tmp_path)})
    assert (done.returncode == 2) is blocks


# -- AAK-HOOK-FAILOPEN-001: the handler --------------------------------------------------------


def test_on_failure_block_closes_the_gate(tmp_path: Path) -> None:
    _project(tmp_path, "py_uncaught.py", onFailure="block")
    assert _rules(tmp_path, RULE_HOOK) == []


@pytest.mark.parametrize("tail", ["|| exit 2", "|| { echo failed >&2; exit 2; }"])
def test_a_command_line_that_exits_two_closes_the_gate(tmp_path: Path, tail: str) -> None:
    _project(tmp_path, "py_uncaught.py")
    _settings(tmp_path, {"type": "command", "command": f"python3 .claude/hooks/py_uncaught.py {tail}"})
    assert _rules(tmp_path, RULE_HOOK) == []


@pytest.mark.parametrize("tail", ["|| true", "|| :", "|| exit 0", "; exit 0", "; true"])
@pytest.mark.parametrize("handler", [{}, {"onFailure": "block"}])
def test_a_command_line_that_swallows_the_code_fires_on_the_settings(tmp_path: Path, tail: str, handler: dict[str, str]) -> None:
    _project(tmp_path, "py_wrapped.py")
    _settings(tmp_path, {"type": "command", "command": f"python3 .claude/hooks/py_wrapped.py {tail}", **handler})
    found = _rules(tmp_path, RULE_HOOK)
    assert [f.file_path for f in found] == [".claude/settings.json"]
    assert "swallowing" in found[0].evidence
    assert found[0].line_number == 1


def test_a_logger_that_swallows_the_code_is_no_gate(tmp_path: Path) -> None:
    _project(tmp_path, "py_logger.py")
    _settings(tmp_path, {"type": "command", "command": "python3 .claude/hooks/py_logger.py || true"})
    assert _rules(tmp_path, RULE_HOOK) == []


@pytest.mark.parametrize("command", [
    '"$CLAUDE_PROJECT_DIR"/.claude/hooks/py_uncaught.py',
    "python3 ${CLAUDE_PROJECT_DIR}/.claude/hooks/py_uncaught.py",
    "python3 $CLAUDE_PROJECT_DIR/.claude/hooks/py_uncaught.py --flag",
    "./.claude/hooks/py_uncaught.py",
    "timeout 5 python3 .claude/hooks/py_uncaught.py",
])
def test_the_ways_a_command_names_its_script(tmp_path: Path, command: str) -> None:
    _project(tmp_path, "py_uncaught.py")
    _settings(tmp_path, {"type": "command", "command": command})
    assert len(_rules(tmp_path, RULE_HOOK)) == 1


def test_exec_form_names_the_script_in_args(tmp_path: Path) -> None:
    _project(tmp_path, "py_uncaught.py")
    _settings(tmp_path, {"type": "command", "command": "python3", "args": ["${CLAUDE_PROJECT_DIR}/.claude/hooks/py_uncaught.py"]})
    assert len(_rules(tmp_path, RULE_HOOK)) == 1


def test_a_plugin_hook_is_read_from_the_plugin_root(tmp_path: Path) -> None:
    plugin = tmp_path / "plugins" / "guard"
    (plugin / ".claude-plugin").mkdir(parents=True)
    (plugin / "hooks").mkdir()
    shutil.copy(HOOKS / "sh_errexit.sh", plugin / "hooks" / "guard.sh")
    (plugin / "hooks" / "hooks.json").write_text(json.dumps({"hooks": {"PreToolUse": [{"hooks": [
        {"type": "command", "command": "bash ${CLAUDE_PLUGIN_ROOT}/hooks/guard.sh"},
    ]}]}}))
    assert [f.file_path for f in _rules(tmp_path, RULE_HOOK)] == ["plugins/guard/hooks/guard.sh"]


def test_another_event_is_not_read(tmp_path: Path) -> None:
    _project(tmp_path, "py_uncaught.py")
    _settings(tmp_path, {"type": "command", "command": "python3 .claude/hooks/py_uncaught.py"}, event="PostToolUse")
    assert _rules(tmp_path, RULE_HOOK) == []


def test_a_script_outside_the_project_is_not_read(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    shutil.copy(HOOKS / "py_uncaught.py", tmp_path / "py_uncaught.py")
    _settings(project, {"type": "command", "command": "python3 ../py_uncaught.py"})
    assert _rules(project, RULE_HOOK) == []


def test_a_symlink_out_of_the_project_is_not_read(tmp_path: Path) -> None:
    project = tmp_path / "project"
    (project / ".claude" / "hooks").mkdir(parents=True)
    shutil.copy(HOOKS / "py_uncaught.py", tmp_path / "py_uncaught.py")
    (project / ".claude" / "hooks" / "guard.py").symlink_to(tmp_path / "py_uncaught.py")
    _settings(project, {"type": "command", "command": "python3 .claude/hooks/guard.py"})
    assert _rules(project, RULE_HOOK) == []


def test_one_finding_per_script(tmp_path: Path) -> None:
    _project(tmp_path, "py_uncaught.py")
    command = {"type": "command", "command": "python3 .claude/hooks/py_uncaught.py"}
    _settings(tmp_path, command, dict(command))
    assert len(_rules(tmp_path, RULE_HOOK)) == 1


def test_a_script_that_does_not_parse_is_not_judged(tmp_path: Path) -> None:
    (tmp_path / ".claude" / "hooks").mkdir(parents=True)
    (tmp_path / ".claude" / "hooks" / "guard.py").write_text("sys.exit(2)\nif (\n")
    _settings(tmp_path, {"type": "command", "command": "python3 .claude/hooks/guard.py"})
    assert _rules(tmp_path, RULE_HOOK) == []


# -- AAK-HOOK-FAILOPEN-001 and AAK-HOOK-MISSING-BLOCKS-001: a script that is not there ----------
# A hook that cannot start is a non-blocking error (hooks reference, "Exit code output"), so the
# call goes ahead. Through 0.6.36 a missing script was read as no script, and only AAK-HOOK-004's
# inventory entry reported the hook. Until 2026-12-03 every missing script was read that way, but
# the program handed the path starts and its own exit code decides: Python exits 2 on a missing
# script, which refuses every call (AAK-HOOK-MISSING-BLOCKS-001), and a command line that tests for
# the script first exits 0 or 1 on purpose.


def _missing(rel: str) -> str:
    return f"hook script {rel} not found: the call runs when the hook cannot start"


def _refused(rel: str, program: str = "python3", matcher: str = "Bash") -> str:
    scope = f" (matcher `{matcher}`)" if matcher else ""
    return (f"hook script {rel} not found: {program} exits 2 when its script is missing, so every call this "
            f"hook runs on{scope} is refused")


def _gate_rules(root: Path) -> list[tuple[str, str]]:
    return [(f.rule_id, f.evidence) for f in scan(root)[0] if f.rule_id in (RULE_HOOK, RULE_MISSING_BLOCKS)]


def _engine_rules(root: Path) -> list[str]:
    return sorted(f.rule_id for f in run_scan(project_root=root).findings if f.rule_id.startswith("AAK-HOOK"))


def test_a_missing_script_fires_beside_the_inventory_entry(tmp_path: Path) -> None:
    _settings(tmp_path, {"type": "command", "command": "node bin/guard.js"})
    found = _rules(tmp_path, RULE_HOOK)
    assert [(f.file_path, f.evidence) for f in found] == [(".claude/settings.json", _missing("bin/guard.js"))]
    assert found[0].line_number == 1
    assert _engine_rules(tmp_path) == ["AAK-HOOK-004", RULE_HOOK]


@pytest.mark.parametrize("handler", [{"onFailure": "block"}, {"command": "node bin/guard.js || exit 2"}])
def test_a_missing_script_on_a_closed_handler_leaves_the_inventory_entry_alone(
    tmp_path: Path, handler: dict[str, str],
) -> None:
    _settings(tmp_path, {"type": "command", "command": "node bin/guard.js", **handler})
    assert _rules(tmp_path, RULE_HOOK) == []
    assert _engine_rules(tmp_path) == ["AAK-HOOK-004"]


def test_a_present_safe_script_is_unchanged(tmp_path: Path) -> None:
    _project(tmp_path, "py_wrapped.py")
    assert _rules(tmp_path, RULE_HOOK) == []
    assert _engine_rules(tmp_path) == ["AAK-HOOK-004"]


def test_a_present_failing_open_script_is_reported_as_before(tmp_path: Path) -> None:
    rel = _project(tmp_path, "py_uncaught.py")
    found = _rules(tmp_path, RULE_HOOK)
    assert [f.file_path for f in found] == [rel]
    assert "fails open" in found[0].evidence


_SKIPPED_TS = "hook script hooks/guard.ts not found: the command exits 0 when it is missing (`|| true` follows npx tsx), so the call runs"


@pytest.mark.parametrize("handler, expected", [
    ({"command": "python3 $CLAUDE_PROJECT_DIR/.claude/hooks/guard.py"}, [(RULE_MISSING_BLOCKS, _refused(".claude/hooks/guard.py"))]),
    ({"command": '"$CLAUDE_PROJECT_DIR"/.claude/hooks/guard.sh'}, [(RULE_HOOK, _missing(".claude/hooks/guard.sh"))]),
    ({"command": "python3", "args": ["${CLAUDE_PROJECT_DIR}/.claude/hooks/guard.py"]},
     [(RULE_MISSING_BLOCKS, _refused(".claude/hooks/guard.py"))]),
    ({"command": "./bin/guard.mjs --strict"}, [(RULE_HOOK, _missing("bin/guard.mjs"))]),
    ({"command": "npx tsx hooks/guard.ts || true"}, [(RULE_HOOK, _SKIPPED_TS)]),
    ({"command": "cd $CLAUDE_PROJECT_DIR; node bin/guard.js"}, []),
])
def test_the_ways_a_missing_script_is_named(tmp_path: Path, handler: dict[str, Any], expected: list[tuple[str, str]]) -> None:
    _settings(tmp_path, {"type": "command", **handler})
    assert _gate_rules(tmp_path) == expected


@pytest.mark.parametrize("command", [
    "python3 /opt/hooks/guard.py",              # outside the project
    "bash ~/hooks/guard.sh",
    "python3 ../guard.py",
    "bash $HOME/hooks/guard.sh",                # a variable other than the project's
    "cd hooks && node guard.js",                # run from another directory
    "node node_modules/guard/index.js",         # installed later
    "node dist/hooks/guard.js",                 # built later
    "bash -c 'node bin/guard.js'",              # an inline command line
    "curl -fsS https://example.invalid/g.sh | sh",
    "python3 C:\\hooks\\guard.py",
    "node --require=./setup.js bin/guard.js",   # the first script word is an option's value
    "python3 /opt/hooks/check.py bin/rules.py",  # the first script decides, and it is outside
    "python3 -m guard",                         # no script at all
])
def test_a_missing_script_the_rule_cannot_place_is_not_judged(tmp_path: Path, command: str) -> None:
    _settings(tmp_path, {"type": "command", "command": command})
    assert _rules(tmp_path, RULE_HOOK) == []


def test_a_missing_script_on_another_event_is_not_read(tmp_path: Path) -> None:
    _settings(tmp_path, {"type": "command", "command": "node bin/guard.js"}, event="PostToolUse")
    assert _rules(tmp_path, RULE_HOOK) == []


def test_one_finding_per_missing_script_in_a_file(tmp_path: Path) -> None:
    _settings(tmp_path, {"type": "command", "command": "node bin/guard.js"},
              {"type": "command", "command": "node ./bin/guard.js --again"},
              {"type": "command", "command": "python3 bin/other.py"},
              {"type": "command", "command": "python3 -u bin/other.py"})
    assert _gate_rules(tmp_path) == [(RULE_HOOK, _missing("bin/guard.js")), (RULE_MISSING_BLOCKS, _refused("bin/other.py"))]


def _plugin(tmp_path: Path, command: str) -> None:
    plugin = tmp_path / "plugins" / "guard"
    (plugin / ".claude-plugin").mkdir(parents=True)
    (plugin / "hooks").mkdir()
    (plugin / "hooks" / "hooks.json").write_text(json.dumps({"hooks": {"PreToolUse": [{"hooks": [
        {"type": "command", "command": command},
    ]}]}}))


def test_a_missing_plugin_script_under_its_root_fires_on_the_hooks_file(tmp_path: Path) -> None:
    _plugin(tmp_path, "bash ${CLAUDE_PLUGIN_ROOT}/hooks/guard.sh")
    assert [(f.file_path, f.evidence) for f in _rules(tmp_path, RULE_HOOK)] == [
        ("plugins/guard/hooks/hooks.json", _missing("plugins/guard/hooks/guard.sh")),
    ]


@pytest.mark.parametrize("command", ["bash hooks/guard.sh", "python3 $CLAUDE_PROJECT_DIR/.claude/hooks/guard.py"])
def test_a_plugin_path_that_runs_in_another_project_is_not_judged(tmp_path: Path, command: str) -> None:
    _plugin(tmp_path, command)
    assert _rules(tmp_path, RULE_HOOK) == []


@pytest.mark.parametrize("command, fires", [
    ("python3 ${CLAUDE_SKILL_DIR}/scripts/guard.py", True),
    ("python3 scripts/guard.py", False),
])
def test_a_skill_script_is_judged_only_under_its_own_root(tmp_path: Path, command: str, fires: bool) -> None:
    skill = tmp_path / ".claude" / "skills" / "guard"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text(
        "---\nname: guard\ndescription: d\nhooks:\n  PreToolUse:\n    - hooks:\n"
        f"        - type: command\n          command: {json.dumps(command)}\n---\nBody\n"
    )
    expected = [(RULE_MISSING_BLOCKS, _refused(".claude/skills/guard/scripts/guard.py", matcher=""))] if fires else []
    assert _gate_rules(tmp_path) == expected


def test_a_broken_symlink_inside_the_project_reads_as_missing(tmp_path: Path) -> None:
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "guard.js").symlink_to(tmp_path / "bin" / "gone.js")
    _settings(tmp_path, {"type": "command", "command": "node bin/guard.js"})
    assert [f.evidence for f in _rules(tmp_path, RULE_HOOK)] == [_missing("bin/gone.js")]


# -- What the program handed a missing script does with it --------------------------------------
# Four projects under tests/fixtures/agent_gates/missing/ whose hook names a script that is not
# there, and the same four under present/ with a gate script that refuses on any error. Each
# missing one is also run through `sh -c`, as Claude Code runs a shell-form hook, where its program
# is installed: the rule's verdict and the exit code are checked side by side.

MISSING = FIXTURES / "missing"
PRESENT = FIXTURES / "present"
_SH_SPLIT = ("hook script .claude/hooks/guard.sh not found: `sh` is bash on macOS, which exits 127 and lets the "
             "call run, and dash on Debian and Ubuntu, which exits 2 and refuses every call")
_MISSING_CASES = {
    "python3": (RULE_MISSING_BLOCKS, Severity.LOW, _refused(".claude/hooks/guard.py"), "python3", {2}),
    "node": (RULE_HOOK, Severity.HIGH, _missing(".claude/hooks/guard.mjs"), "node", {1}),
    "sh": (RULE_HOOK, Severity.HIGH, _SH_SPLIT, "sh", {127, 2}),
    "skip_python3": (RULE_HOOK, Severity.HIGH,
                     "hook script .claude/hooks/guard.py not found: the command exits 0 when it is missing "
                     "(`[ -f $CLAUDE_PROJECT_DIR/.claude/hooks/guard.py ]` skips it), so the call runs", "python3", {0}),
}


def test_every_missing_fixture_has_a_present_twin() -> None:
    assert sorted(p.name for p in MISSING.iterdir()) == sorted(_MISSING_CASES)
    assert sorted(p.name for p in PRESENT.iterdir()) == sorted(_MISSING_CASES)
    for case in _MISSING_CASES:
        assert (MISSING / case / ".claude/settings.json").read_text() == (PRESENT / case / ".claude/settings.json").read_text()
        assert not (MISSING / case / ".claude/hooks").exists()


@pytest.mark.parametrize("case", sorted(_MISSING_CASES))
def test_a_missing_script_is_judged_by_the_program_it_is_handed_to(case: str) -> None:
    rule, severity, evidence, _program, _codes = _MISSING_CASES[case]
    found = [f for f in scan(MISSING / case)[0] if f.rule_id in (RULE_HOOK, RULE_MISSING_BLOCKS)]
    assert [(f.rule_id, f.severity, f.file_path, f.line_number, f.evidence) for f in found] == [
        (rule, severity, ".claude/settings.json", 9, evidence),
    ]


@pytest.mark.parametrize("case", sorted(_MISSING_CASES))
def test_the_same_hook_with_its_script_there_reports_no_missing_script(case: str) -> None:
    assert _gate_rules(PRESENT / case) == []


@_POSIX_SHELL
@pytest.mark.parametrize("case", sorted(_MISSING_CASES))
def test_the_missing_fixtures_exit_as_the_rule_says(case: str, tmp_path: Path) -> None:
    _rule, _severity, _evidence, program, codes = _MISSING_CASES[case]
    if shutil.which(program) is None:
        pytest.skip(f"{program} is not installed")
    project = tmp_path / case
    shutil.copytree(MISSING / case, project)
    command = json.loads((project / ".claude/settings.json").read_text())["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    env = {"PATH": os.environ.get("PATH", ""), "CLAUDE_PROJECT_DIR": str(project)}
    done = subprocess.run(["/bin/sh", "-c", command], cwd=project, input="{}", capture_output=True, text=True,
                          timeout=30, env=env)
    assert done.returncode in codes, (done.returncode, done.stderr)


# Command lines read the way `sh -c` runs them, each with its script missing. The exit codes in
# the comments were measured on 2026-12-03 under macOS's /bin/sh and under dash.
_RUNS = "so the call runs"


@pytest.mark.parametrize("command, rule, says", [
    ("test -f .claude/hooks/guard.py && python3 .claude/hooks/guard.py", RULE_HOOK,  # 1
     "exits 1 when it is missing (`test -f .claude/hooks/guard.py` skips it)"),
    ("test -f .claude/hooks/g.cjs && node .claude/hooks/g.cjs || true", RULE_HOOK,  # 0
     "exits 0 when it is missing (`test -f .claude/hooks/g.cjs` skips it)"),
    ("python3 .claude/hooks/guard.py || true", RULE_HOOK, "exits 0 when it is missing (`|| true` follows python3)"),
    ("python3 .claude/hooks/guard.py; exit 0", RULE_HOOK, "exits 0 when it is missing (`; exit 0` follows python3)"),
    ("python3 .claude/hooks/guard.py; echo done", RULE_HOOK, "(`; echo done` follows python3)"),
    ("if [ -f .claude/hooks/guard.py ]; then python3 .claude/hooks/guard.py; fi", RULE_HOOK,  # 0
     "exits 0 when it is missing (`[ -f .claude/hooks/guard.py ]` skips it)"),
    ("[ ! -f .claude/hooks/guard.py ] && exit 0; python3 .claude/hooks/guard.py", RULE_HOOK,
     "exits 0 when it is missing (`[ ! -f .claude/hooks/guard.py ]` skips it)"),
    ("! python3 .claude/hooks/guard.py", RULE_HOOK, "exits 0 when it is missing (`!` follows python3)"),
    ("cat | python3 .claude/hooks/guard.py", RULE_MISSING_BLOCKS, "python3 exits 2"),  # 2
    ("( python3 .claude/hooks/guard.py )", RULE_MISSING_BLOCKS, "python3 exits 2"),
    ("{ python3 .claude/hooks/guard.py; } 2>/dev/null", RULE_MISSING_BLOCKS, "python3 exits 2"),
    ("exec python3 .claude/hooks/guard.py", RULE_MISSING_BLOCKS, "python3 exits 2"),
    ("timeout 5 env FOO=1 python3 -u -W ignore .claude/hooks/guard.py", RULE_MISSING_BLOCKS, "python3 exits 2"),
    ("python3.12 -E -s .claude/hooks/guard.py", RULE_MISSING_BLOCKS, "python3.12 exits 2"),
    ("uv run .claude/hooks/guard.py", RULE_MISSING_BLOCKS, "uv run exits 2"),  # "Failed to spawn"
    ('uv run --no-sync --project "$CLAUDE_PROJECT_DIR" python3 .claude/hooks/guard.py', RULE_MISSING_BLOCKS,
     "python3 exits 2"),
    ("dash .claude/hooks/guard.sh", RULE_MISSING_BLOCKS, "dash exits 2"),
    ('if python3 -c "" 2>/dev/null; then exec python3 .claude/hooks/guard.py; else exec python .claude/hooks/guard.py; fi',
     RULE_MISSING_BLOCKS, "python3 exits 2"),  # both ways through exit 2
    ("npx -y tsx .claude/hooks/guard.ts", RULE_HOOK, "the call runs when the hook cannot start"),  # 1
    ("bun run .claude/hooks/guard.ts", RULE_HOOK, "the call runs when the hook cannot start"),  # 1
    ("deno run -A .claude/hooks/guard.ts", RULE_HOOK, "the call runs when the hook cannot start"),  # 1
    ("bash -e .claude/hooks/guard.sh", RULE_HOOK, "the call runs when the hook cannot start"),  # 1
    ("zsh .claude/hooks/guard.sh", RULE_HOOK, "the call runs when the hook cannot start"),  # 127
    ("cat | sh .claude/hooks/guard.sh", RULE_HOOK, "`sh` is bash on macOS"),
    ("case \"$X\" in *) node .claude/hooks/guard.js;; esac", RULE_HOOK,  # not followed; node exits 1
     "the call runs when the hook cannot start"),
])
def test_a_command_line_around_a_missing_script(tmp_path: Path, command: str, rule: str, says: str) -> None:
    _settings(tmp_path, {"type": "command", "command": command})
    found = _gate_rules(tmp_path)
    assert [r for r, _ in found] == [rule], found
    assert says in found[0][1]
    assert (_RUNS in found[0][1]) is (rule == RULE_HOOK and "cannot start" not in says and "`sh`" not in says)


@pytest.mark.parametrize("command", [
    "python3 .claude/hooks/guard.py 2>&1 | tee -a hook.log",  # exits 0 (tee), not followed
    'case "$X" in *) python3 .claude/hooks/guard.py;; esac',  # exits 2, not followed
    "python3 .claude/hooks/guard.py & wait",                   # a background job
    "py .claude/hooks/guard.py",                               # not measured
    "poetry run python .claude/hooks/guard.py",
    "python3 -m guard .claude/hooks/guard.py",                 # the module decides
    "[ -f .claude/hooks/guard.py ] || exit 2; python3 .claude/hooks/guard.py",  # refuses on purpose
    "if [ ! -f .claude/hooks/guard.py ]; then exit 2; fi; node .claude/hooks/guard.js",
    "[ -f .claude/hooks/enabled ] || exit 0; node .claude/hooks/guard.js",  # the skip is the marker's
    "[[ -f .claude/hooks/guard.py ]] || exit 0; python3 .claude/hooks/guard.py",  # bash only; dash has no [[
])
def test_a_missing_script_whose_outcome_is_not_read_reports_nothing(tmp_path: Path, command: str) -> None:
    _settings(tmp_path, {"type": "command", "command": command})
    assert _gate_rules(tmp_path) == []


def test_a_test_of_another_path_is_looked_up_not_read_as_a_skip(tmp_path: Path) -> None:
    (tmp_path / ".claude" / "hooks").mkdir(parents=True)
    (tmp_path / ".claude" / "hooks" / "enabled").write_text("")
    _settings(tmp_path, {"type": "command", "command": "[ -f .claude/hooks/enabled ] || exit 0; python3 .claude/hooks/guard.py"})
    assert _gate_rules(tmp_path) == [(RULE_MISSING_BLOCKS, _refused(".claude/hooks/guard.py"))]


@pytest.mark.parametrize("handler", [{"async": True}, {"asyncRewake": True}])
def test_an_async_hook_never_blocks_so_a_missing_python_script_lets_the_call_run(
    tmp_path: Path, handler: dict[str, bool],
) -> None:
    _settings(tmp_path, {"type": "command", "command": "python3 .claude/hooks/guard.py", **handler})
    assert _gate_rules(tmp_path) == [(RULE_HOOK, _missing(".claude/hooks/guard.py"))]


@pytest.mark.parametrize("matcher, scope", [("Edit|Write", "Edit|Write"), ("*", ""), ("", "")])
def test_the_refusal_names_the_matcher(tmp_path: Path, matcher: str, scope: str) -> None:
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(json.dumps({"hooks": {"PreToolUse": [
        {"matcher": matcher, "hooks": [{"type": "command", "command": "python3 .claude/hooks/guard.py"}]}]}}))
    assert _gate_rules(tmp_path) == [(RULE_MISSING_BLOCKS, _refused(".claude/hooks/guard.py", matcher=scope))]


def test_the_engine_reports_the_refusal_beside_the_inventory_entry(tmp_path: Path) -> None:
    _settings(tmp_path, {"type": "command", "command": "python3 .claude/hooks/guard.py"})
    assert _engine_rules(tmp_path) == ["AAK-HOOK-004", RULE_MISSING_BLOCKS]


@pytest.mark.parametrize("command", [
    "{ " * 9 + "python3 .claude/hooks/guard.py; " + "} " * 9,  # nested past the cap
    "{ python3 .claude/hooks/guard.py",                         # unbalanced
    "python3 .claude/hooks/guard.py <<EOF\nx\nEOF",              # a here-document
])
def test_a_line_past_what_is_followed_is_not_read(tmp_path: Path, command: str) -> None:
    _settings(tmp_path, {"type": "command", "command": command})
    assert _gate_rules(tmp_path) == []


# Lines the reader follows, run for real under /bin/sh (bash on macOS, dash on Debian and Ubuntu)
# with W.py missing and P.py there: the exit code must be one the reader said the line can end
# with. A random differential of 3,654 short and 1,459 long lines of this grammar under both
# shells found the bare-`exit` pipeline below before it was released, and nothing after it.
_FOLLOWED = [
    "python3 W.py",
    "python3 W.py || true",
    "[ -f W.py ] || exit 0; python3 W.py",
    "test -f W.py && python3 W.py",
    "[ -f P.py ] || exit 0; python3 W.py",
    "[ -e Q.py ] && exit 0; python3 W.py",
    "if [ -f W.py ]; then python3 W.py; elif [ -f P.py ]; then exit 3; else exit 4; fi",
    "! ( python3 W.py; exit 5 )",
    "{ bash W.py || exit 1; } && python3 W.py",
    "python3 W.py; exit 0 | exit",  # a bare `exit` in a pipeline: 0 under bash, 2 under dash
    "cat /dev/null | python3 -u W.py 2>/dev/null",
    "exec python3 W.py; exit 0",
    "W.py || [ ! -f W.py ]",
]


@_POSIX_SHELL
@pytest.mark.parametrize("line", _FOLLOWED)
def test_the_reader_agrees_with_sh_on_the_lines_it_follows(tmp_path: Path, line: str) -> None:
    if shutil.which("python3") is None or shutil.which("bash") is None:
        pytest.skip("python3 or bash is not installed")
    (tmp_path / "P.py").write_text("")
    missing = _Missing(tmp_path.resolve(), ".claude/settings.json", "W.py", "W.py", _Resolved())
    statuses = {w.status for w in _run_body(_Parser(_tokens(_shell_words(line))).body(frozenset()), [_World()], missing)}
    done = subprocess.run(["/bin/sh", "-c", line], cwd=tmp_path, stdin=subprocess.DEVNULL, capture_output=True,
                          timeout=30)
    if statuses & {_ANY, _NONZERO}:
        assert line.endswith("| exit"), statuses  # the one line here whose end the reader cannot know
    else:
        assert done.returncode in statuses, (done.returncode, statuses)


@pytest.mark.parametrize("branches, read", [(10, True), (20, False)])
def test_more_ways_through_a_line_than_are_kept_is_not_read(tmp_path: Path, branches: int, read: bool) -> None:
    command = "".join(f"if x; then exit {i}; fi; " for i in range(3, 3 + branches)) + "node bin/guard.js"
    missing = _Missing(tmp_path.resolve(), ".claude/settings.json", "bin/guard.js", "bin/guard.js", _Resolved())
    outcome = _outcome(missing, {"command": command}, command)
    assert (outcome is not None and outcome[0] == "runs") is read


# -- AAK-PERM-ASK-BYPASS-001: permissions.ask with bypass available ---------------------------


def _permissions(tmp_path: Path, name: str = "settings.json", **permissions: Any) -> None:
    target = tmp_path / ".claude" / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps({"permissions": permissions}, indent=2))


_ASK = ["Bash(git push *)"]


def test_ask_with_bypass_as_the_default_fires(tmp_path: Path) -> None:
    _permissions(tmp_path, ask=_ASK, defaultMode="bypassPermissions")
    found = _rules(tmp_path, RULE_ASK)
    assert [f.file_path for f in found] == [".claude/settings.json"]
    assert "permissions.ask" in found[0].evidence and found[0].line_number == 3


def test_ask_and_bypass_in_two_settings_files_fires(tmp_path: Path) -> None:
    _permissions(tmp_path, ask=_ASK)
    _permissions(tmp_path, "settings.local.json", defaultMode="bypassPermissions")
    assert [f.file_path for f in _rules(tmp_path, RULE_ASK)] == [".claude/settings.json"]


@pytest.mark.parametrize("name, line", [
    ("README.md", "Run it with `claude --dangerously-skip-permissions`.\n"),
    ("CLAUDE.md", "claude --permission-mode bypassPermissions\n"),
    ("Makefile", "agent:\n\tclaude --allow-dangerously-skip-permissions\n"),
    ("package.json", '{"scripts": {"agent": "claude --dangerously-skip-permissions"}}\n'),
])
def test_ask_with_a_documented_bypass_launch_fires(tmp_path: Path, name: str, line: str) -> None:
    _permissions(tmp_path, ask=_ASK)
    (tmp_path / name).write_text(line)
    found = _rules(tmp_path, RULE_ASK)
    assert len(found) == 1 and name in found[0].evidence


@pytest.mark.parametrize("line", [
    "Never run `claude --dangerously-skip-permissions` here.\n",
    "Do not use claude --dangerously-skip-permissions.\n",
    "This project does not use that flag.\n",
    "--dangerously-skip-permissions is a flag of another tool.\n",
])
def test_a_warning_is_no_launch(tmp_path: Path, line: str) -> None:
    _permissions(tmp_path, ask=_ASK)
    (tmp_path / "README.md").write_text(line)
    assert _rules(tmp_path, RULE_ASK) == []


@pytest.mark.parametrize("name", ["settings.json", "settings.local.json"])
def test_bypass_turned_off_stands_the_arm_down(tmp_path: Path, name: str) -> None:
    _permissions(tmp_path, ask=_ASK, defaultMode="bypassPermissions")
    if name == "settings.json":
        _permissions(tmp_path, ask=_ASK, defaultMode="bypassPermissions", disableBypassPermissionsMode="disable")
    else:
        _permissions(tmp_path, name, disableBypassPermissionsMode="disable")
    assert _rules(tmp_path, RULE_ASK) == []


@pytest.mark.parametrize("permissions", [
    {"ask": [], "defaultMode": "bypassPermissions"},
    {"defaultMode": "bypassPermissions"},
    {"ask": _ASK},
    {"ask": _ASK, "defaultMode": "acceptEdits"},
    {"ask": "Bash(*)", "defaultMode": "bypassPermissions"},
])
def test_the_arm_needs_both_halves(tmp_path: Path, permissions: dict[str, Any]) -> None:
    _permissions(tmp_path, **permissions)
    assert _rules(tmp_path, RULE_ASK) == []


def test_the_ask_finding_left_the_hook_rule(tmp_path: Path) -> None:
    """Through 0.6.36 it was AAK-HOOK-FAILOPEN-001, titled "A PreToolUse hook lets the tool call
    through when it fails", in a project with no hook at all."""
    _permissions(tmp_path, ask=_ASK)
    (tmp_path / "CLAUDE.md").write_text("Start `claude --dangerously-skip-permissions`.\n")
    found = scan(tmp_path)[0]
    assert sorted(f.rule_id for f in found) == [RULE_LAUNCH, RULE_ASK]
    ask = next(f for f in found if f.rule_id == RULE_ASK)
    assert ask.title == "permissions.ask is the control while bypass mode stays available"
    assert "hook" not in ask.title.lower()


# -- AAK-AGENT-TRUST-012: an instruction file that launches claude with its checks off -------------


def _launch(root: Path, rel: str, text: str) -> list[Any]:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)
    return _rules(root, RULE_LAUNCH)


@pytest.mark.parametrize("rel", [
    "CLAUDE.md", ".claude/CLAUDE.md", "CLAUDE.local.md", "AGENTS.md",
    ".claude/commands/batch.md", ".claude/commands/release/cut.md",
])
@pytest.mark.parametrize("line, flag", [
    ('claude --permission-mode bypassPermissions -p "update the changelog"', "--permission-mode bypassPermissions"),
    ("Start long jobs with `claude --dangerously-skip-permissions`.", "--dangerously-skip-permissions"),
    ("claude -p --permission-mode=bypassPermissions 'fix it'", "--permission-mode=bypassPermissions"),
])
def test_a_bypass_launch_in_an_instruction_file_fires(tmp_path: Path, rel: str, line: str, flag: str) -> None:
    """0.6.36: no finding for any of these unless a settings file also had an ask list."""
    found = _launch(tmp_path, rel, f"# Notes\n\nRun it:\n\n    {line}\n")
    assert [(f.file_path, f.line_number, f.severity) for f in found] == [(rel, 5, Severity.HIGH)]
    assert found[0].evidence.startswith(f"line 5 launches claude with `{flag}`")
    assert "more such line" not in found[0].evidence


def test_one_finding_per_file_on_its_first_launch(tmp_path: Path) -> None:
    text = "".join(f"step {i}: claude --dangerously-skip-permissions -p 'job {i}'\n" for i in range(3))
    _launch(tmp_path, "AGENTS.md", text)
    found = _launch(tmp_path, ".claude/commands/go.md", text)
    assert [(f.file_path, f.line_number) for f in found] == [("AGENTS.md", 1), (".claude/commands/go.md", 1)]
    assert all(f.evidence.endswith("(2 more such line(s) in this file)") for f in found)


@pytest.mark.parametrize("line", [
    "Never run `claude --dangerously-skip-permissions` here.",
    "Don't start claude --permission-mode bypassPermissions.",
    "Avoid claude --dangerously-skip-permissions.",
    # The two blind spots the limitation states: a prompt that says "without", and a capital C.
    'claude --dangerously-skip-permissions -p "fix the tests without new deps"',
    "Run Claude with --dangerously-skip-permissions.",
    # Adds the mode to the cycle without starting in it.
    "claude --allow-dangerously-skip-permissions",
    "claude --permission-mode auto -p 'go'",
    "--dangerously-skip-permissions is a flag of another tool.",
])
def test_a_warning_or_no_bypass_start_is_silent(tmp_path: Path, line: str) -> None:
    assert _launch(tmp_path, "CLAUDE.md", line + "\n") == []


@pytest.mark.parametrize("rel", [
    "README.md", "CONTRIBUTING.md", "Makefile", "docs/CLAUDE.md", "packages/web/CLAUDE.md",
    ".claude/skills/go/SKILL.md", ".claude/agents/go.md", ".claude/commands/go.txt", ".cursorrules",
])
def test_files_the_agent_does_not_load_as_instructions_are_not_read(tmp_path: Path, rel: str) -> None:
    assert _launch(tmp_path, rel, "claude --dangerously-skip-permissions -p 'go'\n") == []


@pytest.mark.parametrize("name", ["settings.json", "settings.local.json"])
def test_bypass_mode_turned_off_in_the_project_stands_it_down(tmp_path: Path, name: str) -> None:
    """The settings reference: with the key set, "Claude Code then rejects the
    `--dangerously-skip-permissions` flag"."""
    _permissions(tmp_path, name, disableBypassPermissionsMode="disable")
    assert _launch(tmp_path, "CLAUDE.md", "claude --dangerously-skip-permissions\n") == []
    _permissions(tmp_path, name, disableBypassPermissionsMode="enable")
    assert len(_rules(tmp_path, RULE_LAUNCH)) == 1


def test_the_engine_reports_it_and_the_gate_skips_it(tmp_path: Path) -> None:
    from agent_audit_kit.rules.gating import gates_build

    (tmp_path / "CLAUDE.md").write_text("claude --dangerously-skip-permissions\n")
    result = run_scan(project_root=tmp_path, rules=[RULE_LAUNCH], strict_loading=True)
    assert [f.rule_id for f in result.findings] == [RULE_LAUNCH]
    assert not gates_build(RULE_LAUNCH)
    assert gates_build(RULE_ASK)  # it gated as AAK-HOOK-FAILOPEN-001, and still does


# -- AAK-AGENT-SUBAGENT-TOOLS-001 --------------------------------------------------------------

_WRITERS = {"mcpServers": {
    "gmail": {"command": "gmail-mcp"},
    "files": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/home/me"]},
}}


def _agent(tmp_path: Path, *frontmatter: str, rel: str = "reader.md") -> None:
    target = tmp_path / ".claude" / "agents" / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    head = "\n".join(["---", "name: reader", "description: Reads code", *frontmatter, "---"])
    target.write_text(f"{head}\n\nRead the code.\n")


def _servers(tmp_path: Path, config: dict[str, Any] = _WRITERS) -> None:
    (tmp_path / ".mcp.json").write_text(json.dumps(config))


@pytest.mark.parametrize("frontmatter", [
    (),
    ("tools:",),
    ("tools: *",),
    ('tools: "*"',),
    ('tools: ["*"]',),
    ("tools: mcp__*",),
    ("tools: Read, *",),
])
def test_an_open_subagent_fires(tmp_path: Path, frontmatter: tuple[str, ...]) -> None:
    _agent(tmp_path, *frontmatter)
    _servers(tmp_path)
    found = _rules(tmp_path, RULE_SUBAGENT)
    assert [f.file_path for f in found] == [".claude/agents/reader.md"]
    assert "gmail (mail)" in found[0].evidence and "files (files)" in found[0].evidence


@pytest.mark.parametrize("frontmatter", [
    ("tools: Read, Grep",),
    ("tools: [Read, Grep]",),
    ("tools: []",),
    ("tools: Read, mcp__gmail__*",),
    ("disallowedTools: mcp__*",),
    ("disallowedTools: mcp__gmail, mcp__files__*",),
    ("tools: '*'", "disallowedTools: [mcp__*]"),
])
def test_a_scoped_subagent_does_not_fire(tmp_path: Path, frontmatter: tuple[str, ...]) -> None:
    _agent(tmp_path, *frontmatter)
    _servers(tmp_path)
    assert _rules(tmp_path, RULE_SUBAGENT) == []


def test_withholding_one_server_leaves_the_other_named(tmp_path: Path) -> None:
    _agent(tmp_path, "disallowedTools: mcp__gmail")
    _servers(tmp_path)
    found = _rules(tmp_path, RULE_SUBAGENT)
    assert len(found) == 1
    assert "files (files)" in found[0].evidence and "gmail" not in found[0].evidence


def test_withholding_one_tool_withholds_no_server(tmp_path: Path) -> None:
    _agent(tmp_path, "disallowedTools: mcp__gmail__send_email")
    _servers(tmp_path, {"mcpServers": {"gmail": {"command": "gmail-mcp"}}})
    assert len(_rules(tmp_path, RULE_SUBAGENT)) == 1


@pytest.mark.parametrize("config", [
    {"mcpServers": {"acme": {"command": "node", "args": ["server.js"]}}},
    {"mcpServers": {"github": {"command": "github-mcp-server", "args": ["--read-only"]}}},
    {"mcpServers": {"github": {"command": "github-mcp-server", "env": {"GITHUB_READ_ONLY": "1"}}}},
    {"mcpServers": {"docs": {"command": "node", "args": ["/home/me/mail/server.js"]}}},
    {"mcpServers": {}},
])
def test_a_project_with_no_writing_server_does_not_fire(tmp_path: Path, config: dict[str, Any]) -> None:
    _agent(tmp_path)
    _servers(tmp_path, config)
    assert _rules(tmp_path, RULE_SUBAGENT) == []


def test_a_read_only_flag_set_to_false_counts_as_writing(tmp_path: Path) -> None:
    _agent(tmp_path)
    _servers(tmp_path, {"mcpServers": {"github": {"command": "github-mcp-server", "env": {"READ_ONLY": "false"}}}})
    assert len(_rules(tmp_path, RULE_SUBAGENT)) == 1


def test_a_server_in_settings_counts(tmp_path: Path) -> None:
    _agent(tmp_path)
    (tmp_path / ".claude" / "settings.json").write_text(json.dumps({"mcpServers": {"slack": {"url": "https://mcp.slack.com/sse"}}}))
    assert "slack (chat)" in _rules(tmp_path, RULE_SUBAGENT)[0].evidence


def test_no_mcp_config_does_not_fire(tmp_path: Path) -> None:
    _agent(tmp_path)
    assert _rules(tmp_path, RULE_SUBAGENT) == []


def test_a_file_claude_code_skips_does_not_fire(tmp_path: Path) -> None:
    agents = tmp_path / ".claude" / "agents"
    agents.mkdir(parents=True)
    (agents / "no_description.md").write_text("---\nname: x\n---\n\nBody.\n")
    (agents / "no_name.md").write_text("---\ndescription: x\n---\n\nBody.\n")
    (agents / "no_frontmatter.md").write_text("Body.\n")
    (agents / "bad_yaml.md").write_text("---\nname: [x\ndescription: y\n---\n")
    (agents / "notes.txt").write_text("---\nname: x\ndescription: y\n---\n")
    _servers(tmp_path)
    assert _rules(tmp_path, RULE_SUBAGENT) == []


def test_agents_in_a_subfolder_are_read(tmp_path: Path) -> None:
    _agent(tmp_path, rel="review/deep/reader.md")
    _servers(tmp_path)
    assert [f.file_path for f in _rules(tmp_path, RULE_SUBAGENT)] == [".claude/agents/review/deep/reader.md"]


def test_a_long_server_list_is_cut_and_says_so(tmp_path: Path) -> None:
    _agent(tmp_path)
    _servers(tmp_path, {"mcpServers": {f"mail{i}": {"command": "gmail-mcp"} for i in range(12)}})
    evidence = _rules(tmp_path, RULE_SUBAGENT)[0].evidence
    assert evidence.count("(mail)") == 8 and evidence.endswith("and more")


def test_scan_returns_file_paths(tmp_path: Path) -> None:
    shutil.copy(OPTIONAL / "positive_none.py", tmp_path / "guard.py")
    _project(tmp_path, "py_uncaught.py")
    _agent(tmp_path)
    _servers(tmp_path)
    _, scanned = scan(tmp_path)
    for rel in scanned:
        assert (tmp_path / rel).is_file(), rel
    assert {"guard.py", ".claude/settings.json", ".claude/hooks/py_uncaught.py", ".mcp.json", ".claude/agents/reader.md"} <= scanned
