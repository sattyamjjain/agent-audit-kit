"""AAK-PERM-AUTOAPPROVE-001 and -002: VS Code settings that approve tool calls, commands,
edits or fetches without asking.

The fixtures under `tests/fixtures/agent-permissions/` (their README cites the page or
registry entry behind each key's scope) hold the threat note's probe and its
neighbours, the keys a workspace cannot set, a `*.code-workspace` file, the nested
spelling and a clean file. A user's own `settings.json` is written below a fake home
where `surfaces.expand` puts it on this OS. The limitation pairs are under
`tests/fixtures/limitations/AAK-PERM-AUTOAPPROVE-*`.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from agent_audit_kit import surfaces
from agent_audit_kit.models import Severity
from agent_audit_kit.scanners import agent_permissions, agent_trust_surface

FIXTURES = Path(__file__).parent / "fixtures" / "agent-permissions"
SETTINGS = ".vscode/settings.json"
ALL = "AAK-PERM-AUTOAPPROVE-001"
NAMED = "AAK-PERM-AUTOAPPROVE-002"


def _found(root: Path, **kwargs: object) -> list[tuple[str, Severity, int | None]]:
    findings, _files = agent_permissions.scan(root, **kwargs)  # type: ignore[arg-type]
    return [(f.rule_id, f.severity, f.line_number) for f in findings]


def _workspace(tmp_path: Path, settings: dict[str, object]) -> Path:
    path = tmp_path / SETTINGS
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(settings, indent=2), encoding="utf-8")
    return tmp_path


@pytest.fixture
def fake_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    for name in ("XDG_CONFIG_HOME", "APPDATA"):
        monkeypatch.delenv(name, raising=False)
    return home


def _user_settings(home: Path, settings: dict[str, object]) -> Path:
    row = next(s for s in surfaces.rows(scope="user", readers="agent_permissions", os_name=surfaces.current_os()))
    path = Path(str(surfaces.expand(row.pattern, os_name=surfaces.current_os(), env=os.environ, home=home)))
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(settings, indent=2), encoding="utf-8")
    return path


# ---- A workspace's settings ------------------------------------------------------


def test_the_probe_and_its_neighbours_each_report_at_the_severity_their_scope_gives() -> None:
    assert _found(FIXTURES / "workspace") == [
        (ALL, Severity.MEDIUM, 4),    # chat.tools.autoApprove: legacy in a workspace
        (ALL, Severity.HIGH, 5),      # chat.defaultConfiguration allowAll: scope unstated
        (ALL, Severity.MEDIUM, 8),    # terminal rules that run anything: legacy in a workspace
        (NAMED, Severity.LOW, 7),     # a named terminal rule: legacy
        (NAMED, Severity.LOW, 12),    # an edit pattern: legacy
        (NAMED, Severity.MEDIUM, 13),  # a URL: scope unstated
    ]


def test_the_evidence_names_the_key_what_it_approves_and_who_honours_it() -> None:
    findings, _files = agent_permissions.scan(FIXTURES / "workspace")
    evidence = [f.evidence for f in findings]
    assert evidence[0].startswith(f"{SETTINGS}: `chat.tools.autoApprove` approves every tool call without asking")
    assert "VS Code 1.99 to 1.102 read it from a workspace" in evidence[0]
    assert "pages do not say whether a workspace file may set it" in evidence[1]
    assert 'approves "/.*/", "rm -rf" in the terminal' in evidence[2]
    assert '"npm test"' in evidence[3] and '"make clean"' not in evidence[3]
    assert '"**/.vscode/*.json"' in evidence[4] and '"**/*"' not in evidence[4]
    assert '"https://api.example/*"' in evidence[5] and "code.visualstudio.com" not in evidence[5]


def test_the_global_key_does_nothing_in_a_workspace_and_is_not_reported() -> None:
    findings, files = agent_permissions.scan(FIXTURES / "global-workspace")
    assert (findings, files) == ([], {SETTINGS})


def test_terminal_rules_are_not_read_where_rule_based_approval_is_off() -> None:
    assert _found(FIXTURES / "terminal-off") == []


def test_a_workspace_files_settings_are_read() -> None:
    findings, files = agent_permissions.scan(FIXTURES / "workspace-file")
    assert files == {"team.code-workspace"}
    assert [(f.rule_id, f.severity, f.line_number) for f in findings] == [
        (ALL, Severity.MEDIUM, 8),  # chat.permissions.default: the deprecated Local harness
        (ALL, Severity.HIGH, 9),    # the Claude agent's skip-permissions switch: scope unstated
    ]
    assert "Bypass Approvals" in findings[0].evidence and "February 2027" in findings[0].evidence


def test_a_key_written_as_nested_objects_is_read_and_placed() -> None:
    assert _found(FIXTURES / "nested") == [(ALL, Severity.MEDIUM, 4)]


def test_approvals_left_on_or_restated_defaults_report_nothing() -> None:
    findings, files = agent_permissions.scan(FIXTURES / "clean")
    assert (findings, files) == ([], {SETTINGS})


@pytest.mark.parametrize(("rule", "anything"), [
    ("/.*/", True), ("/^.*$/i", True), ("/.+/", True), ("/[\\s\\S]*/", True), ("/^/", True), ("", True),
    ("bash", True), ("bash -c", True), ("/bin/bash", True), ("python3 -m", True), ("npx -y", True),
    ("rm -rf", True), ("pwsh.exe -Command", True), ("Remove-Item", True), ("curl", True),
    ("rm -rf build", False), ("npm test", False), ("/^(bash|sh)\\b/", False), ("/^npm run lint$/", False),
    ("*", False), ("python scripts/check.py", False), ("git status", False),
])
def test_a_terminal_rule_runs_anything_when_it_matches_every_command_or_a_program_that_does(
    rule: str, anything: bool,
) -> None:
    assert agent_permissions._runs_anything(rule) is anything


def test_a_rule_that_asks_or_unsets_is_not_an_approval(tmp_path: Path) -> None:
    rules = {"/.*/": False, "bash": None, "sh": {"approve": False}, "npm test": {"matchCommandLine": True}}
    assert _found(_workspace(tmp_path, {"chat.tools.terminal.autoApprove": rules})) == []


def test_a_file_that_does_not_parse_is_not_read(tmp_path: Path) -> None:
    (tmp_path / ".vscode").mkdir()
    (tmp_path / SETTINGS).write_text('{"chat.tools.autoApprove": tru', encoding="utf-8")
    assert agent_permissions.scan(tmp_path) == ([], set())


def test_a_long_list_of_rules_is_one_finding_that_counts_the_rest(tmp_path: Path) -> None:
    rules = {f"tool{i} --run": True for i in range(12)}
    findings, _files = agent_permissions.scan(_workspace(tmp_path, {"chat.tools.terminal.autoApprove": rules}))
    assert [f.rule_id for f in findings] == [NAMED]
    assert findings[0].evidence.count('"tool') == 5 and "and 7 more" in findings[0].evidence


# ---- The user's own settings ---------------------------------------------------------


def test_user_settings_are_read_one_level_lower_under_include_user_config(fake_home: Path, tmp_path: Path) -> None:
    path = _user_settings(fake_home, {
        "chat.tools.global.autoApprove": True,
        "chat.tools.autoApprove": True,
        "chat.tools.terminal.autoApprove": {"/.*/": True, "npm test": True},
    })
    project = tmp_path / "project"
    project.mkdir()
    assert agent_permissions.scan(project) == ([], set())
    findings, files = agent_permissions.scan(project, include_user_config=True)
    assert files == {path.as_posix()}
    assert [(f.rule_id, f.severity) for f in findings] == [
        (ALL, Severity.MEDIUM),   # global auto-approve: honoured here, one level lower for the user's own file
        (ALL, Severity.MEDIUM),   # the legacy key: legacy and user never add up
        (ALL, Severity.MEDIUM),
        (NAMED, Severity.LOW),
    ]
    assert all("this is your user config" in f.evidence for f in findings)
    assert "reported one level lower: VS Code 1.99 to 1.103 read it" in findings[1].evidence


# ---- What AAK-AGENT-TRUST-003 reads ---------------------------------------------------


def test_no_file_read_here_is_one_agent_trust_003_reads() -> None:
    """AAK-AGENT-TRUST-003 matches a bare `autoApprove` in its own files as text; this module
    reads none of them, so a checked-in flag is never reported by both. The other clients'
    dialects, which share files with it, stand down where it reports when they join."""
    ours = {s.pattern for s in surfaces.rows(scope="project", readers="agent_permissions")}
    assert ours == {SETTINGS, "*.code-workspace"}
    assert not ours & set(agent_trust_surface._SETTINGS_FILES)
    trust = agent_trust_surface.scan(FIXTURES / "workspace")[0]
    assert [f for f in trust if f.rule_id == "AAK-AGENT-TRUST-003"] == []


def test_every_key_read_has_a_scope_for_both_files() -> None:
    for key in (
        agent_permissions._GLOBAL, agent_permissions._OLD_GLOBAL, agent_permissions._DEFAULT_CONFIGURATION,
        agent_permissions._PERMISSIONS_DEFAULT, agent_permissions._CLAUDE_AGENT_SKIP, agent_permissions._TERMINAL,
        agent_permissions._EDITS, agent_permissions._URLS,
    ):
        for scope in ("project", "user"):
            assert surfaces.key_scope("vscode-copilot", key, scope).loaded in surfaces.LOADED
    assert surfaces.key_scope("vscode-copilot", agent_permissions._GLOBAL, "project").loaded == "no"


@pytest.mark.parametrize(("loaded", "scope", "steps"), [
    ("yes", "project", 0), ("after-trust", "project", 0), ("unknown", "project", 0), ("legacy", "project", 1),
    ("no", "project", None), ("yes", "user", 1), ("legacy", "user", 1), ("no", "user", None),
])
def test_the_scope_principle(loaded: str, scope: str, steps: int | None) -> None:
    assert surfaces.severity_steps(loaded, scope) == steps
