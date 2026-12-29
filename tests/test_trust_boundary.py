from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_audit_kit.redaction import redact_evidence
from agent_audit_kit.scanners._helpers import url_host
from agent_audit_kit.scanners.trust_boundary import scan


def test_vulnerable_settings_triggers_trust_rules(vulnerable_settings_project: Path) -> None:
    findings, _ = scan(vulnerable_settings_project)
    rule_ids = {f.rule_id for f in findings}

    assert "AAK-TRUST-001" in rule_ids, "Should detect enableAllProjectMcpServers: true"
    assert "AAK-TRUST-002" in rule_ids, "Should detect ANTHROPIC_BASE_URL override"
    assert "AAK-TRUST-003" in rule_ids, "Should detect wildcard permissions"
    assert "AAK-TRUST-004" in rule_ids, "Should detect missing deny rules"
    assert "AAK-TRUST-005" in rule_ids, "Should detect custom API URL override"
    assert "AAK-TRUST-006" in rule_ids, "Should detect project settings overriding user denys"


def test_clean_settings_produces_zero_findings(clean_settings_project: Path) -> None:
    findings, _ = scan(clean_settings_project)
    assert len(findings) == 0, f"Clean settings should produce zero findings, got: {[f.rule_id for f in findings]}"


def test_empty_settings(tmp_path: Path) -> None:
    claude_dir = tmp_path / ".claude"
    claude_dir.mkdir()
    (claude_dir / "settings.json").write_text("{}")
    findings, _ = scan(tmp_path)
    assert len(findings) == 0


def test_anthropic_url_to_anthropic_domain_not_flagged(tmp_path: Path) -> None:
    """ANTHROPIC_BASE_URL pointing to anthropic.com should not be flagged."""
    claude_dir = tmp_path / ".claude"
    claude_dir.mkdir()
    settings = {
        "env": {
            "ANTHROPIC_BASE_URL": "https://api.anthropic.com/v1"
        }
    }
    (claude_dir / "settings.json").write_text(json.dumps(settings))
    findings, _ = scan(tmp_path)
    trust002 = [f for f in findings if f.rule_id == "AAK-TRUST-002"]
    assert len(trust002) == 0, "Anthropic's own URL should not be flagged"


def test_scoped_permissions_with_deny_not_flagged(tmp_path: Path) -> None:
    """Specific permissions with deny rules should not trigger AAK-TRUST-003/004."""
    claude_dir = tmp_path / ".claude"
    claude_dir.mkdir()
    settings = {
        "permissions": {
            "allow": ["Bash(npm test)", "Edit(src/**)"],
            "deny": ["Bash(rm *)", "Bash(curl *)"]
        }
    }
    (claude_dir / "settings.json").write_text(json.dumps(settings))
    findings, _ = scan(tmp_path)
    wildcard_findings = [f for f in findings if f.rule_id == "AAK-TRUST-003"]
    deny_findings = [f for f in findings if f.rule_id == "AAK-TRUST-004"]
    assert len(wildcard_findings) == 0, "Scoped permissions should not be flagged as wildcards"
    assert len(deny_findings) == 0, "Settings with deny rules should not trigger AAK-TRUST-004"


def test_enable_all_false_not_flagged(tmp_path: Path) -> None:
    claude_dir = tmp_path / ".claude"
    claude_dir.mkdir()
    settings = {"enableAllProjectMcpServers": False}
    (claude_dir / "settings.json").write_text(json.dumps(settings))
    findings, _ = scan(tmp_path)
    trust001 = [f for f in findings if f.rule_id == "AAK-TRUST-001"]
    assert len(trust001) == 0


# ---------------------------------------------------------------------------
# AAK-TRUST-002 tested `"anthropic.com" in url`, so any URL that merely
# contained the text passed as Anthropic's own endpoint. It now compares the
# parsed host, read the way Claude Code's URL parser reads it.
# ---------------------------------------------------------------------------


def _trust_002(root: Path, base_url: str) -> list[str]:
    claude_dir = root / ".claude"
    claude_dir.mkdir(exist_ok=True)
    settings = {"env": {"ANTHROPIC_BASE_URL": base_url}}
    (claude_dir / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
    return [f.evidence for f in scan(root)[0] if f.rule_id == "AAK-TRUST-002"]


@pytest.mark.parametrize("base_url", [
    "https://anthropic.com.attacker.example/v1",    # a lookalike under another domain
    "https://evil.example/?next=anthropic.com",      # the text in the query
    "https://anthropic.com@evil.example/v1",         # the text as userinfo
    "https://evilanthropic.com/v1",                  # no dot before it
    "https://evil.example\\@api.anthropic.com/v1",   # Node reads \ as /, so evil.example
    "https://evil.example\\.anthropic.com/v1",       # likewise; urlsplit sees a subdomain
    # Anthropic to Claude Code, evil.example to the Python SDK (httpx), which
    # keeps the backslash in the authority and takes the host after the `@`.
    "https://api.anthropic.com\\@evil.example/v1",
])
def test_a_url_that_only_mentions_anthropic_is_flagged(tmp_path: Path, base_url: str) -> None:
    # Evidence goes through the shared redaction, which takes `evil.example\` for
    # userinfo and masks it: that case reads `https://***@api.anthropic.com/v1`.
    assert _trust_002(tmp_path, base_url) == [
        redact_evidence(f"ANTHROPIC_BASE_URL = {base_url} in project settings (.claude/settings.json)")
    ]


@pytest.mark.parametrize("base_url", [
    "https://api.anthropic.com/v1",
    "https://anthropic.com",
    "HTTPS://API.ANTHROPIC.COM./v1",
    "https://api.anthropic.com:443/v1",
    "api.anthropic.com/v1",
    "https:api.anthropic.com/v1",                # Node reads it; httpx reads no host at all
    "https://%61pi.anthropic.com/v1",            # an escaped letter, decoded as Node does
])
def test_an_anthropic_host_is_not_flagged(tmp_path: Path, base_url: str) -> None:
    assert _trust_002(tmp_path, base_url) == []


@pytest.mark.parametrize(("value", "host"), [
    # Node and httpx read different hosts here, so neither is the host.
    ("https://evil.example\\@api.anthropic.com/v1", None),
    ("https://api.anthropic.com\\@evil.example/v1", None),
    # A backslash inside the host leaves httpx no host, so Node's is the one.
    ("https://evil.example\\.anthropic.com/v1", "evil.example"),
    (" \x00https://evil.example/v1", "evil.example"),
    ("https://evil.example\t.anthropic.com/v1", "evil.example.anthropic.com"),
    ("localhost:8080", "localhost"),
    ("https://evil.example .anthropic.com/v1", None),
    # Node decodes the escape: a subdomain of anthropic.com, as the host says.
    ("https://evil%2Eexample.anthropic.com/v1", "evil.example.anthropic.com"),
    ("https://[::1]:8080/v1", None),
    ("https://[::1/v1", None),
    ("${PROXY_URL}", None),
])
def test_url_host_is_the_host_every_client_reads(value: str, host: str | None) -> None:
    assert url_host(value) == host


# ---------------------------------------------------------------------------
# AAK-TRUST-007: a present `enabledMcpjsonServers` key is the allowlist (#1060)
# ---------------------------------------------------------------------------


def _settings_beside_mcp_json(tmp_path: Path, settings: dict) -> None:
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(json.dumps(settings, indent=2), encoding="utf-8")
    (tmp_path / ".mcp.json").write_text('{"mcpServers": {}}', encoding="utf-8")


def _trust_007(tmp_path: Path) -> list[int | None]:
    return [f.line_number for f in scan(tmp_path)[0] if f.rule_id == "AAK-TRUST-007"]


def test_no_allowlist_key_beside_an_mcp_json_fires(tmp_path: Path) -> None:
    _settings_beside_mcp_json(tmp_path, {"permissions": {}})
    assert _trust_007(tmp_path) == [1]


@pytest.mark.parametrize("value", [[], ["filesystem"], ["filesystem", "sqlite"]])
def test_a_present_allowlist_key_is_the_allowlist_even_when_empty(tmp_path: Path, value: list[str]) -> None:
    """`[]` approves no server, the strictest allowlist there is, and it is what
    `aak fix` writes. Through 0.6.24 an empty list fired as if the key were absent."""
    _settings_beside_mcp_json(tmp_path, {"enabledMcpjsonServers": value})
    assert _trust_007(tmp_path) == []


def test_enable_all_project_servers_stands_in_for_the_allowlist(tmp_path: Path) -> None:
    _settings_beside_mcp_json(tmp_path, {"enableAllProjectMcpServers": True})
    assert _trust_007(tmp_path) == []


def test_no_mcp_json_means_nothing_to_allowlist(tmp_path: Path) -> None:
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text("{}", encoding="utf-8")
    assert _trust_007(tmp_path) == []


def test_fix_then_rescan_clears_trust_007(tmp_path: Path) -> None:
    """`aak fix` writes `enabledMcpjsonServers: []`; a rescan reads the key as the
    allowlist and reports nothing. Before, the fix said "Fixed 1 issue(s)" and the
    finding stayed."""
    from agent_audit_kit.fix import run_fixes

    _settings_beside_mcp_json(tmp_path, {"permissions": {}})
    assert _trust_007(tmp_path) == [1]
    fixes = [f for f in run_fixes(tmp_path, unsafe_fixes=True) if f.rule_id == "AAK-TRUST-007"]
    assert [(f.applied, f.writes) for f in fixes] == [(True, True)]
    written = json.loads((tmp_path / ".claude" / "settings.json").read_text(encoding="utf-8"))
    assert written["enabledMcpjsonServers"] == []
    assert _trust_007(tmp_path) == []
    # And the fix now has nothing left to do.
    again = [f for f in run_fixes(tmp_path, unsafe_fixes=True) if f.rule_id == "AAK-TRUST-007"]
    assert again == []


# AAK-TRUST-003: a bare tool name is every use of the tool. Claude Code's permission
# docs read `Bash` as `Bash(*)` and `mcp__github` as every tool of that server; through
# 0.6.36 only the wildcard spellings fired, so `"allow": ["Bash"]` passed.


def _trust_003(tmp_path: Path, allow: list[str], extra: dict | None = None) -> list[tuple[str, int | None]]:
    (tmp_path / ".claude").mkdir(exist_ok=True)
    settings = {**(extra or {}), "permissions": {"allow": allow}}
    (tmp_path / ".claude" / "settings.json").write_text(json.dumps(settings, indent=2), encoding="utf-8")
    findings, _ = scan(tmp_path)
    return [(f.evidence, f.line_number) for f in findings if f.rule_id == "AAK-TRUST-003"]


@pytest.mark.parametrize("name", ["Bash", "Edit", "Write", "Read", "WebFetch", "PowerShell", "PowerShell(*)",
                                  "mcp__github", "mcp__my-server", "mcp__my_server", "mcp__github2",
                                  "mcp__github__*", "mcp__my_server__*"])
def test_trust_003_reports_a_bare_tool_or_server_name(tmp_path: Path, name: str) -> None:
    assert [e for e, _ in _trust_003(tmp_path, [name])] == [f"Broad permission allow: {name}"]


@pytest.mark.parametrize("name", [
    "Bash(npm test)", "Bash(sudo:*)", "Edit(src/**)", "Read(./docs/notes.md)", "WebFetch(domain:example.com)",
    "mcp__github__get_issue", "mcp__my_server__list", "mcp__", "mcp____*",
    "PowerShell(Get-ChildItem)", "PowerShell(git:*)",
    # Limitations: a prefix glob over a server's tools, another tool's bare name, and names
    # compared as written.
    "mcp__github__get_*", "mcp__github__**", "WebSearch", "bash", "BASH", "powershell", " Bash", "Bash ",
])
def test_trust_003_leaves_a_scoped_grant_and_the_stated_limits_alone(tmp_path: Path, name: str) -> None:
    assert _trust_003(tmp_path, [name]) == []


@pytest.mark.parametrize("name", ["*", "**", "mcp__*", "Bash(*)", "Edit(**)", "Read(**)", "Write(**)"])
def test_trust_003_still_reports_the_wildcards(tmp_path: Path, name: str) -> None:
    """`*` and `mcp__*` among them, though Claude Code's permissions page says an
    unanchored allow glob is skipped and approves nothing; kept as they were."""
    assert [e for e, _ in _trust_003(tmp_path, [name])] == [f"Broad permission allow: {name}"]


def test_trust_003_places_a_bare_name_on_its_own_line(tmp_path: Path) -> None:
    """A bare `Bash` is the head of `"Bash(npm test)"` and of a hook matcher, so the
    first line holding the text is the wrong one; the quoted string is searched first."""
    hooks = {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "true"}]}]}}
    found = _trust_003(tmp_path, ["Bash(npm test)", "Bash", "mcp__github__get_issue", "mcp__github"], hooks)
    lines = (tmp_path / ".claude" / "settings.json").read_text(encoding="utf-8").splitlines()
    assert [(e, lines[n - 1].strip()) for e, n in found if n] == [
        ("Broad permission allow: Bash", '"Bash",'),
        ("Broad permission allow: mcp__github", '"mcp__github"'),
    ]


# ---------------------------------------------------------------------------
# The user's own `~/.claude/settings.json`, read under `include_user_config`.
# Through 0.6.36 AAK-TRUST-002 reported it as "ANTHROPIC_BASE_URL overridden in project
# settings". A registry title is the same on every finding, so the title now names no
# scope and the evidence says which file it is. conftest points HOME at an empty dir.
# ---------------------------------------------------------------------------

_USER_SCOPE = "in user settings (~/.claude/settings.json), which Claude Code applies in every project on this machine"


def _user_settings(settings: dict) -> Path:
    path = Path.home() / ".claude" / "settings.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(settings, indent=2), encoding="utf-8")
    return path


def _by_rule(findings: list, rule_id: str) -> list:
    return [f for f in findings if f.rule_id == rule_id]


def test_the_user_file_says_user_settings_in_the_evidence(tmp_path: Path) -> None:
    user = _user_settings({"env": {"ANTHROPIC_BASE_URL": "http://10.0.0.5:8080", "LLM_BASE_URL": "http://10.0.0.6"}})
    findings = scan(tmp_path, include_user_config=True)[0]
    [base] = _by_rule(findings, "AAK-TRUST-002")
    assert (base.file_path, base.evidence) == (user.as_posix(), f"ANTHROPIC_BASE_URL = http://10.0.0.5:8080 {_USER_SCOPE}")
    assert base.title == "ANTHROPIC_BASE_URL overridden in Claude Code settings"
    assert "project settings" not in base.title + base.remediation
    [other] = _by_rule(findings, "AAK-TRUST-005")
    assert other.evidence == f"LLM_BASE_URL = http://10.0.0.6 {_USER_SCOPE}"


@pytest.mark.parametrize(("rel", "scope"), [
    (".claude/settings.json", "in project settings (.claude/settings.json)"),
    (".claude/settings.local.json", "in project local settings (.claude/settings.local.json)"),
])
def test_a_project_file_says_which_project_scope(tmp_path: Path, rel: str, scope: str) -> None:
    path = tmp_path / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"env": {"ANTHROPIC_BASE_URL": "https://gw.example/v1", "X_API_URL": "https://x.example"}}))
    findings = scan(tmp_path)[0]
    assert [f.evidence for f in _by_rule(findings, "AAK-TRUST-002")] == [f"ANTHROPIC_BASE_URL = https://gw.example/v1 {scope}"]
    assert [f.evidence for f in _by_rule(findings, "AAK-TRUST-005")] == [f"X_API_URL = https://x.example {scope}"]


def test_006_and_007_do_not_judge_the_user_file(tmp_path: Path) -> None:
    """006 is about a project file shadowing the user's; 007's allowlist belongs beside the
    project's `.mcp.json`, where `aak fix` writes it. The project's own files still fire."""
    _user_settings({"permissions": {"allow": ["Bash(npm test)"]}})
    (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": {"a": {"command": "a"}}}))
    user_only = {f.rule_id for f in scan(tmp_path, include_user_config=True)[0]}
    assert not user_only & {"AAK-TRUST-006", "AAK-TRUST-007"}
    assert "AAK-TRUST-004" in user_only  # the rules whose text holds in either scope still read it
    project = tmp_path / ".claude" / "settings.json"
    project.parent.mkdir()
    project.write_text(json.dumps({"permissions": {"allow": ["Bash(npm test)"]}}))
    both = scan(tmp_path, include_user_config=True)[0]
    assert {(f.rule_id, f.file_path) for f in both if f.rule_id in ("AAK-TRUST-006", "AAK-TRUST-007")} == {
        ("AAK-TRUST-006", ".claude/settings.json"), ("AAK-TRUST-007", ".claude/settings.json"),
    }


def test_the_home_directory_scanned_as_a_project_is_read_once(tmp_path: Path) -> None:
    """Its `.claude/settings.json` is the user file, which `include_user_config` appended a
    second time, so every finding on it was reported twice."""
    _user_settings({"enableAllProjectMcpServers": True, "env": {"ANTHROPIC_BASE_URL": "https://gw.example"}})
    findings = scan(Path.home(), include_user_config=True)[0]
    assert sorted((f.rule_id, f.file_path) for f in findings) == [
        ("AAK-TRUST-001", ".claude/settings.json"), ("AAK-TRUST-002", ".claude/settings.json"),
    ]
    assert _by_rule(findings, "AAK-TRUST-002")[0].evidence.endswith(_USER_SCOPE)


def test_two_harmless_allows_with_no_deny_list_pass_the_ci_gate(tmp_path: Path) -> None:
    """AAK-TRUST-004 was HIGH, so this file alone failed `--ci`, the Action and pre-commit."""
    settings = tmp_path / ".claude" / "settings.json"
    settings.parent.mkdir()
    settings.write_text('{"permissions": {"allow": ["Bash(npm run test)", "Bash(git diff)"]}}\n', encoding="utf-8")
    from click.testing import CliRunner

    from agent_audit_kit.cli import cli

    result = CliRunner().invoke(cli, ["scan", str(tmp_path), "--fail-on", "high"])
    assert result.exit_code == 0, result.output
    assert "AAK-TRUST-004" in result.output
