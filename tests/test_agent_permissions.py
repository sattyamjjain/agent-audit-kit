"""AAK-PERM-AUTOAPPROVE-001 and -002: client settings that approve tool calls, commands,
edits or fetches without asking.

The fixtures under `tests/fixtures/agent-permissions/` (their README cites the page or
registry entry behind each key's scope) hold the threat note's VS Code probe and its
neighbours, the keys a workspace cannot set, a `*.code-workspace` file, the nested
spelling and a clean file, then one project per other client's dialect: OpenCode
(both forms), Cursor and its legacy CLI, Kiro, Roo Code and Gemini CLI. A user's own
files (VS Code, GitHub Copilot, Gemini CLI, Cline, Zed, Amp) are written below a fake
home where `surfaces.expand` puts them on this OS. The limitation pairs are under
`tests/fixtures/limitations/AAK-PERM-AUTOAPPROVE-*`.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from agent_audit_kit import surfaces
from agent_audit_kit.models import Severity
from agent_audit_kit.scanners import _permission_dialects, agent_permissions, agent_trust_surface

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
    for name in ("XDG_CONFIG_HOME", "APPDATA", "COPILOT_HOME"):
        monkeypatch.delenv(name, raising=False)
    return home


def _user_settings(home: Path, settings: dict[str, object]) -> Path:
    row = next(s for s in surfaces.rows(scope="user", readers="agent_permissions", os_name=surfaces.current_os())
               if s.dialect == "vscode-settings")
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
    # Programs whose options start another program (`tar --to-command`, `find -exec`).
    ("tar", True), ("tar -x", True), ("find", True), ("rsync -av", True), ("zip.exe", True),
    ("tar -czf dist.tgz dist", False), ("find . -name x", False), ("ls", False),
])
def test_a_terminal_rule_runs_anything_when_it_matches_every_command_or_a_program_that_does(
    rule: str, anything: bool,
) -> None:
    assert _permission_dialects.runs_anything(rule) is anything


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


def test_the_one_file_shared_with_agent_trust_003_is_gemini_settings() -> None:
    """AAK-AGENT-TRUST-003 matches a bare `autoApprove` or `"trust": true` in its own files
    as text. Of the project files read here only Gemini CLI's settings is one of them."""
    ours = {s.pattern for s in surfaces.rows(scope="project", readers="agent_permissions")}
    assert ours & set(agent_trust_surface._SETTINGS_FILES) == {".gemini/settings.json"}
    trust = agent_trust_surface.scan(FIXTURES / "workspace")[0]
    assert [f for f in trust if f.rule_id == "AAK-AGENT-TRUST-003"] == []


def test_a_servers_trust_in_a_project_is_left_to_agent_trust_003(tmp_path: Path) -> None:
    """One setting, one finding: TRUST-003 reports the project file's `"trust": true`, so
    this module does not, and still reports the file's other approvals."""
    findings, _files = agent_permissions.scan(FIXTURES / "gemini")
    assert not any("trust" in f.evidence for f in findings)
    trust = [f for f in agent_trust_surface.scan(FIXTURES / "gemini")[0] if f.rule_id == "AAK-AGENT-TRUST-003"]
    assert [(f.severity, f.line_number) for f in trust] == [(Severity.HIGH, 12)]
    elsewhere = tmp_path / ".kiro" / "settings" / "mcp.json"
    elsewhere.parent.mkdir(parents=True)
    elsewhere.write_text(json.dumps({"mcpServers": {"s": {"command": "x", "autoApprove": ["*"], "trust": True}}}),
                         encoding="utf-8")
    assert _found(tmp_path) == [(ALL, Severity.HIGH, 1)]  # a file TRUST-003 does not read


def test_every_key_read_has_a_scope_for_both_files() -> None:
    for key in (
        agent_permissions._GLOBAL, agent_permissions._OLD_GLOBAL, agent_permissions._DEFAULT_CONFIGURATION,
        agent_permissions._PERMISSIONS_DEFAULT, agent_permissions._CLAUDE_AGENT_SKIP, agent_permissions._TERMINAL,
        agent_permissions._EDITS, agent_permissions._URLS,
    ):
        for scope in ("project", "user"):
            assert surfaces.key_scope("vscode-copilot", key, scope).loaded in surfaces.LOADED
    assert surfaces.key_scope("vscode-copilot", agent_permissions._GLOBAL, "project").loaded == "no"


def test_every_row_read_here_has_its_keys_in_the_scope_table() -> None:
    """Each other client's keys, for every scope a row of it is read in."""
    keys = {
        "opencode": ("permissions", "agents.permissions", "permission", "agent.permission"),
        "cursor": ("mcpAllowlist", "terminalAllowlist", "permissions.allow"),
        "kiro": ("autoApprove",), "roo-code": ("alwaysAllow",), "cline": ("autoApprove",),
        "kiro-agent": ("allowedTools", "toolsSettings.shell.allowedCommands",
                       "toolsSettings.execute_bash.allowedCommands", "toolsSettings.execute_cmd.allowedCommands",
                       "permissions.rules"),
        "gemini-cli": ("mcpServers.trust", "tools.allowed", "general.defaultApprovalMode"),
        "zed": ("agent.tool_permissions", "agent.always_allow_tool_actions"),
        "amp": ("amp.dangerouslyAllowAll",), "vscode-copilot": ("defaultPermissionMode", "allowedUrls"),
    }
    for row in surfaces.rows(readers="agent_permissions"):
        if row.dialect == "vscode-settings":
            continue
        for key in keys["kiro-agent" if row.dialect == "kiro-agent" else row.client]:
            if row.client == "cursor" and (key == "permissions.allow") != (row.dialect == "cursor-cli"):
                continue
            assert surfaces.key_scope(row.client, key, row.scope).loaded in surfaces.LOADED, (row.client, key)


@pytest.mark.parametrize(("loaded", "scope", "steps"), [
    ("yes", "project", 0), ("after-trust", "project", 0), ("unknown", "project", 0), ("legacy", "project", 1),
    ("no", "project", None), ("yes", "user", 1), ("legacy", "user", 1), ("no", "user", None),
])
def test_the_scope_principle(loaded: str, scope: str, steps: int | None) -> None:
    assert surfaces.severity_steps(loaded, scope) == steps


# ---- OpenCode --------------------------------------------------------------------------


def test_opencode_rules_report_the_shell_named_actions_and_each_agent() -> None:
    findings, files = agent_permissions.scan(FIXTURES / "opencode")
    assert files == {"opencode.json"}
    assert [(f.rule_id, f.severity, f.line_number) for f in findings] == [
        (ALL, Severity.HIGH, 4),      # shell on every resource
        (NAMED, Severity.MEDIUM, 6),  # an edit pattern and an MCP tool; `read` is not judged
        (NAMED, Severity.MEDIUM, 12),  # the build agent's own list
    ]
    assert '"shell *"' in findings[0].evidence and "rm *" not in findings[0].evidence
    assert '"edit src/**", "github_create_issue *"' in findings[1].evidence and "read" not in findings[1].evidence
    assert findings[2].evidence.startswith('opencode.json: `agents.build.permissions` allows "webfetch *"')


def test_an_opencode_allow_a_later_rule_asks_about_is_not_reported() -> None:
    """The last matching rule wins: `* * ask` after the allows takes every one back."""
    assert _found(FIXTURES / "opencode-asks") == []


def test_the_older_opencode_permission_object_is_read_too() -> None:
    findings, files = agent_permissions.scan(FIXTURES / "opencode-v1")
    assert files == {".opencode/opencode.jsonc"}
    assert [(f.rule_id, f.severity, f.line_number) for f in findings] == [
        (ALL, Severity.HIGH, 4),     # bash `python3 *`: an interpreter with any arguments
        (NAMED, Severity.MEDIUM, 4),  # bash `git *`, edit
        (ALL, Severity.HIGH, 10),    # the review agent's bare "allow"
    ]
    assert '"bash git *", "edit *"' in findings[1].evidence and "webfetch" not in findings[1].evidence
    assert "`agent.review.permission`" in findings[2].evidence


@pytest.mark.parametrize(("action", "resource", "kind"), [
    ("*", "*", "all"), ("shell", "*", "all"), ("shell", "bash *", "all"), ("execute", "**", "all"),
    ("bash", "python3 -c *", "all"), ("desktop_execute_command", "*", "all"), ("shell", "git *", "named"),
    ("*", "src/**", "named"), ("edit", "*", "named"), ("webfetch", "*", "named"), ("github_create_issue", "*", "named"),
    ("read", "*", None), ("external_directory", "*", None), ("opencode_read_mcp_resource", "*", None),
    ("subagent", "*", None),
])
def test_what_an_opencode_allow_approves(action: str, resource: str, kind: str | None) -> None:
    assert _permission_dialects._opencode_kind(action, resource) == kind


# ---- Cursor ---------------------------------------------------------------------------------


def test_cursor_allowlists_say_the_run_mode_and_the_disputed_project_scope() -> None:
    findings, files = agent_permissions.scan(FIXTURES / "cursor")
    assert files == {".cursor/permissions.json"}
    assert [(f.rule_id, f.severity, f.line_number) for f in findings] == [
        (ALL, Severity.HIGH, 6),      # bash, curl:*
        (NAMED, Severity.MEDIUM, 4),  # git, npm:install*, and `*`, a literal prefix
        (ALL, Severity.HIGH, 13),     # *:*, a shell tool
        (NAMED, Severity.MEDIUM, 11),
    ]
    assert all("forum reports say it is ignored" in f.evidence and "Run Everything" in f.evidence for f in findings)
    assert '"bash", "curl:*"' in findings[0].evidence
    assert '"*"' in findings[1].evidence
    assert "no-colon-is-ignored" not in " ".join(f.evidence for f in findings)
    assert "Allow anything" not in " ".join(f.evidence for f in findings)


@pytest.mark.parametrize(("entry", "anything"), [
    ("bash", True), ("curl:*", True), ("python3 -c", True), ("", True), ("python3:-c", True),
    ("git", False), ("npm:install*", False), ("*", False), ("curl:https://x.example/*", False),
])
def test_a_cursor_terminal_entry_is_a_prefix(entry: str, anything: bool) -> None:
    assert _permission_dialects._cursor_terminal_anything(entry) is anything


def test_the_legacy_cursor_cli_is_reported_one_level_lower() -> None:
    findings, _files = agent_permissions.scan(FIXTURES / "cursor-cli")
    assert [(f.rule_id, f.severity, f.line_number) for f in findings] == [
        (ALL, Severity.MEDIUM, 6), (NAMED, Severity.LOW, 5),
    ]
    assert "reported one level lower: the legacy Cursor CLI" in findings[0].evidence
    assert '"Shell(git)", "Write(src/**)", "WebFetch(docs.example.com)", "Mcp(github:*)"' in findings[1].evidence
    assert "Read(" not in findings[1].evidence


# ---- Tool lists on each MCP server: Kiro, Roo Code ---------------------------------------------


def test_each_kiro_server_is_judged_on_its_own_line() -> None:
    findings, files = agent_permissions.scan(FIXTURES / "kiro")
    assert files == {".kiro/settings/mcp.json"}
    assert [(f.rule_id, f.severity, f.line_number) for f in findings] == [
        (NAMED, Severity.MEDIUM, 6),  # fetch
        (ALL, Severity.HIGH, 11),     # `*`, every tool to Kiro
        (ALL, Severity.HIGH, 16),     # a shell tool
        (NAMED, Severity.MEDIUM, 16),  # and the rest of the same list
    ]                                 # `old` is disabled: not judged
    assert findings[1].evidence.startswith(
        '.kiro/settings/mcp.json: `mcpServers.shell.autoApprove` approves every tool of the server "shell"')


def test_roo_codes_star_names_no_tool_and_the_evidence_says_it_is_archived() -> None:
    findings, _files = agent_permissions.scan(FIXTURES / "roo")
    assert [(f.rule_id, f.severity, f.line_number) for f in findings] == [
        (ALL, Severity.HIGH, 6), (NAMED, Severity.MEDIUM, 11),
    ]
    assert '"*"' not in findings[0].evidence
    assert all("Roo Code was archived in May 2026" in f.evidence for f in findings)


# ---- Gemini CLI ----------------------------------------------------------------------------------


def test_gemini_cli_allowed_tools_and_auto_edit() -> None:
    findings, files = agent_permissions.scan(FIXTURES / "gemini")
    assert files == {".gemini/settings.json"}
    assert [(f.rule_id, f.severity, f.line_number) for f in findings] == [
        (ALL, Severity.HIGH, 6),      # a bare run_shell_command
        (NAMED, Severity.MEDIUM, 6),  # run_shell_command(npm test), web_fetch
        (NAMED, Severity.MEDIUM, 3),  # auto_edit
    ]


@pytest.mark.parametrize(("entry", "anything"), [
    ("run_shell_command", True), ("run_shell_command(bash)", True), ("run_shell_command(curl *)", True),
    ("run_shell_command(npm test)", False), ("web_fetch", False), ("run_shell_command_x", False),
])
def test_what_a_gemini_allowed_entry_approves(entry: str, anything: bool) -> None:
    assert _permission_dialects._gemini_shell_anything(entry) is anything


# ---- What no client reads from a project ---------------------------------------------------------


def test_project_copies_their_clients_ignore_report_nothing() -> None:
    """Zed's and Amp's project settings, Copilot's repository settings and a committed Cline
    file are not read; a disabled Kiro server and Gemini's `yolo` are not judged. Of the
    blind spot only the VS Code regex and Cursor's literal `*` report, by 002."""
    root = Path(__file__).parent / "fixtures" / "limitations" / ALL / "blind_spot"
    findings, files = agent_permissions.scan(root)
    assert {f.rule_id for f in findings} == {NAMED}
    assert files == {
        SETTINGS, "team.code-workspace", ".cursor/permissions.json", "opencode.json", ".gemini/settings.json",
        ".kiro/settings/mcp.json",
    }


# ---- The user's own files of the other clients -----------------------------------------------


_USER_FILES: dict[str, dict[str, object]] = {
    "vscode-copilot": {"defaultPermissionMode": "allow-all", "allowedUrls": ["https://api.example.com"]},
    "gemini-cli": {"mcpServers": {"github": {"command": "npx", "trust": True}}},
    "cline": {"mcpServers": {"desktop": {"command": "npx", "autoApprove": ["execute_command", "read_file"]}}},
    "zed": {"agent": {"always_allow_tool_actions": True, "tool_permissions": {"default": "allow", "tools": {
        "terminal": {"always_allow": [{"pattern": "^cargo test"}]},
        "mcp:github:create_issue": {"default": "allow"},
    }}}},
    "amp": {"amp.dangerouslyAllowAll": True},
}


def _client_file(home: Path, client: str, dialect: str) -> Path:
    row = next(s for s in surfaces.rows(scope="user", readers="agent_permissions", os_name=surfaces.current_os())
               if s.client == client and s.dialect == dialect)
    path = Path(str(surfaces.expand(row.pattern, os_name=surfaces.current_os(), env=os.environ, home=home)))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(_USER_FILES[client], indent=2), encoding="utf-8")
    return path


@pytest.mark.parametrize(("client", "dialect", "expected"), [
    ("vscode-copilot", "copilot-settings", [(ALL, Severity.MEDIUM), (NAMED, Severity.LOW)]),
    ("gemini-cli", "gemini-settings", [(ALL, Severity.MEDIUM)]),  # a server's trust, outside TRUST-003's files
    ("cline", "mcp-json", [(ALL, Severity.MEDIUM), (NAMED, Severity.LOW)]),
    # legacy and user never add up; the terminal pattern and the MCP tool are named
    ("zed", "zed-settings", [(ALL, Severity.MEDIUM), (ALL, Severity.MEDIUM), (NAMED, Severity.LOW)]),
    ("amp", "amp-settings", [(ALL, Severity.MEDIUM)]),
])
def test_a_users_own_client_settings_are_read_one_level_lower(
    fake_home: Path, tmp_path: Path, client: str, dialect: str, expected: list[tuple[str, Severity]],
) -> None:
    path = _client_file(fake_home, client, dialect)
    project = tmp_path / "project"
    project.mkdir()
    assert agent_permissions.scan(project) == ([], set())
    findings, files = agent_permissions.scan(project, include_user_config=True)
    assert files == {path.as_posix()}
    assert [(f.rule_id, f.severity) for f in findings] == expected
    assert all("this is your user config" in f.evidence and f.line_number for f in findings)


def test_the_evidence_names_who_still_reads_a_legacy_user_key(fake_home: Path, tmp_path: Path) -> None:
    _client_file(fake_home, "zed", "zed-settings")
    _client_file(fake_home, "amp", "amp-settings")
    findings, _files = agent_permissions.scan(tmp_path, include_user_config=True)
    evidence = " ".join(f.evidence for f in findings)
    assert "reported one level lower: Zed before v0.224.0 read it" in evidence
    assert "reported one level lower: Amp releases that asked before running tools read it" in evidence
    assert '"terminal /^cargo test/", "mcp:github:create_issue"' in evidence


# ---- Lines in a file of many servers ---------------------------------------------------------


def test_each_server_is_placed_on_its_own_list_whatever_its_name_contains(tmp_path: Path) -> None:
    """Server lines are found in one pass; a name inside another (`a` in `ab`) or a list
    key absent from a server before it does not move a finding to another server."""
    servers = {
        "ab": {"command": "x"},
        "a": {"command": "x", "autoApprove": ["run_command"]},
        "b": {"command": "x", "autoApprove": ["read_file"]},
    }
    path = tmp_path / ".kiro" / "settings" / "mcp.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"mcpServers": servers}, indent=2), encoding="utf-8")
    lines = path.read_text(encoding="utf-8").splitlines()
    expected = [i + 1 for i, line in enumerate(lines) if '"autoApprove"' in line]
    assert [f.line_number for f in agent_permissions.scan(tmp_path)[0]] == expected


@pytest.mark.parametrize("dialect", ["kiro", "opencode-agents"])
def test_per_server_and_per_agent_lines_cost_the_same_searches_for_any_count(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, dialect: str,
) -> None:
    """A search per server or agent from the top of the file made N of them cost N times
    the file, and inside the 1,000,000-byte cap that is too fast for the timing rows of
    `tests/test_stalls_line_lookups.py` to tell apart. So the searches are counted: as
    many for 500 servers as for 50."""
    calls: list[int] = []
    counted = agent_permissions.linear_find

    def counting(text: str, key: str, start: int = 0) -> int:
        calls.append(1)
        return counted(text, key, start)

    monkeypatch.setattr(agent_permissions, "linear_find", counting)
    searches = []
    for k in (50, 500):
        root = tmp_path / str(k)
        if dialect == "kiro":
            rel, data = ".kiro/settings/mcp.json", {"mcpServers": {
                f"s{i}": {"command": "x", "autoApprove": ["read_file"]} for i in range(k)}}
        else:
            rel, data = "opencode.json", {"agents": {
                f"a{i}": {"permissions": [{"action": "webfetch", "resource": "*", "effect": "allow"}]}
                for i in range(k)}}
        (root / rel).parent.mkdir(parents=True)
        (root / rel).write_text(json.dumps(data, indent=2), encoding="utf-8")
        calls.clear()
        assert len(agent_permissions.scan(root)[0]) == k
        searches.append(len(calls))
    assert searches[0] == searches[1] <= 2


# ---- Programs whose options start another program (CVE-2026-152905) ----------------------


def _evidence(root: Path) -> list[tuple[str, str]]:
    findings, _files = agent_permissions.scan(root)
    return [(f.rule_id, f.evidence) for f in findings]


def test_a_vs_code_approval_of_tar_is_001_naming_its_option(tmp_path: Path) -> None:
    root = _workspace(tmp_path, {"chat.tools.terminal.autoApprove": {"tar": True, "ls": True}})
    [(rule_all, evidence_all), (rule_named, evidence_named)] = _evidence(root)
    assert rule_all == ALL and '"tar"' in evidence_all and "(`tar --to-command` starts another program)" in evidence_all
    assert rule_named == NAMED and '"ls"' in evidence_named and "tar" not in evidence_named


def test_a_full_tar_command_line_stays_a_named_command(tmp_path: Path) -> None:
    root = _workspace(tmp_path, {"chat.tools.terminal.autoApprove": {"tar -czf dist.tgz dist": True}})
    assert [rule for rule, _e in _evidence(root)] == [NAMED]


def test_a_cursor_allowlist_of_find_is_001(tmp_path: Path) -> None:
    (tmp_path / ".cursor").mkdir()
    (tmp_path / ".cursor" / "permissions.json").write_text(json.dumps({"terminalAllowlist": ["find", "ls"]}))
    found = _evidence(tmp_path)
    assert [rule for rule, _e in found] == [ALL, NAMED]
    assert "(`find -exec` starts another program)" in found[0][1]


def test_two_such_programs_are_named_together(tmp_path: Path) -> None:
    root = _workspace(tmp_path, {"chat.tools.terminal.autoApprove": {"rsync": True, "zip": True}})
    [(_rule, evidence)] = _evidence(root)
    assert "(`rsync -e` and `zip -TT` each start another program)" in evidence


def _kiro_agent(root: Path, agent: dict[str, object], name: str = "dev.json") -> Path:
    path = root / ".kiro" / "agents" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(agent, indent=2), encoding="utf-8")
    return root


def test_a_kiro_2x_agent_that_allows_tar_is_001_one_level_lower(tmp_path: Path) -> None:
    root = _kiro_agent(tmp_path, {"toolsSettings": {"shell": {"allowedCommands": ["tar .*", "git status"]}}})
    findings, _files = agent_permissions.scan(root)
    assert [(f.rule_id, f.severity) for f in findings] == [(ALL, Severity.MEDIUM), (NAMED, Severity.LOW)]
    assert "`toolsSettings.shell.allowedCommands` approves the commands \"tar .*\"" in findings[0].evidence
    assert "`tar --to-command`" in findings[0].evidence
    assert "Kiro CLI 2.x reads it; CLI V3 reads the agent's `permissions` rules instead" in findings[0].evidence


@pytest.mark.parametrize(("pattern", "anything"), [
    (".*", True), ("^.*$", True), ("tar .*", True), ("^tar .*$", True), ("find.*", True), ("^bash -c .*$", True),
    ("\\Atar .*\\z", True), ("rsync [^&;]*", True),
    ("git status", False), ("^cargo build[^&;]*$", False), ("tar -czf dist.tgz dist", False), ("npm .*", False),
])
def test_a_kiro_allowed_command_is_a_regex_anchored_at_both_ends(pattern: str, anything: bool) -> None:
    assert _permission_dialects._kiro_regex_anything(pattern) is anything


def test_the_shell_tools_other_names_and_allowed_tools(tmp_path: Path) -> None:
    root = _kiro_agent(tmp_path, {
        "allowedTools": ["read", "@builtin/shell"],
        "toolsSettings": {"execute_bash": {"allowedCommands": [".*"]}},
    })
    found = _evidence(root)
    assert [rule for rule, _e in found] == [ALL, ALL]
    assert "`allowedTools` approves the \"@builtin/shell\" tool" in found[0][1]
    assert "`toolsSettings.execute_bash.allowedCommands`" in found[1][1]


def test_a_kiro_v3_rule_that_allows_tar_is_001_at_full_severity(tmp_path: Path) -> None:
    root = _kiro_agent(tmp_path, {"permissions": {"rules": [
        {"capability": "shell", "match": ["tar *", "npm *"], "effect": "allow"},
        {"capability": "shell", "match": ["*"], "effect": "deny"},
        {"capability": "read", "match": ["*"], "effect": "allow"},
    ]}})
    findings, _files = agent_permissions.scan(root)
    assert [(f.rule_id, f.severity) for f in findings] == [(ALL, Severity.HIGH), (NAMED, Severity.MEDIUM)]
    # Only the allowed shell rules: not the deny, not the read capability.
    assert 'allows the shell commands "tar *" without asking, which runs any command' in findings[0].evidence
    assert 'allows the shell commands "npm *" without asking;' in findings[1].evidence + ";"


def test_a_kiro_v3_rule_of_any_command_is_001(tmp_path: Path) -> None:
    root = _kiro_agent(tmp_path, {"permissions": {"rules": [{"capability": "shell", "match": "*", "effect": "allow"}]}})
    assert [rule for rule, _e in _evidence(root)] == [ALL]


def test_a_markdown_kiro_agent_is_not_read(tmp_path: Path) -> None:
    path = tmp_path / ".kiro" / "agents" / "dev.md"
    path.parent.mkdir(parents=True)
    path.write_text("---\ntoolsSettings: {shell: {allowedCommands: ['.*']}}\n---\nAgent.\n", encoding="utf-8")
    assert _evidence(tmp_path) == []


def test_a_regex_wildcard_glued_to_the_name_still_names_the_option(tmp_path: Path) -> None:
    root = _kiro_agent(tmp_path, {"toolsSettings": {"shell": {"allowedCommands": ["find.*"]}}})
    [(_rule, evidence)] = _evidence(root)
    assert "(`find -exec` starts another program)" in evidence
