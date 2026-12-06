"""`aak integrate`: what it writes per host, how it merges, and how it gives a project back.

Every test runs the command on a temporary project. "The tree" is every file's bytes
and every directory under the project, so "nothing was written" and "given back as it
was" are checked byte for byte, directories included.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from click.testing import CliRunner, Result

from agent_audit_kit import __version__
from agent_audit_kit.cli import cli
from agent_audit_kit.commands._help import COMMAND_SECTIONS
from agent_audit_kit.gate.hosts import UNVERIFIED
from agent_audit_kit.integrate import plan as plan_module
from agent_audit_kit.integrate.hosts import HOOK_HOSTS, HOSTS, SERVER_NAME, HookOptions, mcp_entry, render_hooks
from agent_audit_kit.integrate.manifest import MANIFEST_PATH
from agent_audit_kit.integrate.skills import AGENT_SOURCES, agent_file, skill_files
from agent_audit_kit.integrate.writers import MD_BEGIN, TOML_BEGIN
from agent_audit_kit.scanners._helpers import loads_toml

ALL = "mcp,hooks,skills,instructions,agent"
REPO = Path(__file__).resolve().parent.parent


def run(*args: str) -> Result:
    return CliRunner().invoke(cli, ["integrate", *args])


def tree(root: Path) -> dict[str, bytes | None]:
    """Every file's bytes and every directory (None) below `root`, by POSIX path."""
    out: dict[str, bytes | None] = {}
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        out[rel] = None if path.is_dir() and not path.is_symlink() else path.read_bytes()
    return out


@pytest.fixture()
def project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    root.mkdir()
    return root


def _data(root: Path, rel: str) -> dict:
    text = (root / rel).read_text(encoding="utf-8")
    return loads_toml(text, None) if rel.endswith(".toml") else json.loads(text)


# ---- A fresh write, per host --------------------------------------------------------------------


@pytest.mark.parametrize("host", sorted(HOSTS))
def test_a_fresh_project_gets_every_component(project: Path, host: str) -> None:
    result = run(host, str(project), "--with", ALL, "--experimental-hooks")
    assert result.exit_code == 0, result.output
    spec = HOSTS[host]
    servers = _data(project, spec.mcp.path)[spec.mcp.servers_key]
    assert servers == {SERVER_NAME: mcp_entry(host, __version__)}
    if spec.hooks_path is not None:
        hooks = _data(project, spec.hooks_path)
        rendered = render_hooks(host, HookOptions(__version__))
        assert {k: hooks[k] for k in rendered} == rendered
    for name, content in skill_files(__version__).items():
        assert (project / spec.skills_dir / name).read_text(encoding="utf-8") == content
    assert MD_BEGIN in (project / spec.instructions.path).read_text(encoding="utf-8")
    if spec.agent is not None:
        assert (project / spec.agent).read_text(encoding="utf-8") == agent_file(host)[1]
    else:
        assert "no auditor agent" in result.output
    assert (project / MANIFEST_PATH).is_file()


def test_an_own_hook_file_holds_exactly_the_rendered_hooks(project: Path) -> None:
    assert run("copilot", str(project), "--with", "hooks", "--experimental-hooks").exit_code == 0
    text = (project / HOSTS["copilot"].hooks_path).read_text(encoding="utf-8")  # type: ignore[operator]
    assert text == json.dumps(render_hooks("copilot", HookOptions(__version__)), indent=2) + "\n"


def test_grok_build_is_cursor(project: Path) -> None:
    assert run("grok-build", str(project)).exit_code == 0
    assert SERVER_NAME in _data(project, ".cursor/mcp.json")["mcpServers"]


def test_an_unknown_host_or_component_is_a_usage_error(project: Path) -> None:
    assert run("windsurf", str(project)).exit_code == 2
    assert run("claude", str(project), "--with", "plugin").exit_code == 2
    assert tree(project) == {}


# ---- Merging into what is there -----------------------------------------------------------------


OTHER_SERVERS = (
    '{\n    "$schema": "x",\n    "mcpServers": {\n        "zeta": {"command": "npx", "args": ["-y", "zeta@1.0.0"]},\n'
    '        "alpha": {"command": "node", "args": ["a.js"]}\n    },\n    "note": "kept"\n}\n'
)


def test_a_merge_keeps_every_other_byte_and_the_key_order(project: Path) -> None:
    (project / ".mcp.json").write_text(OTHER_SERVERS, encoding="utf-8")
    assert run("claude", str(project), "--with", "mcp").exit_code == 0
    text = (project / ".mcp.json").read_text(encoding="utf-8")
    data = json.loads(text)
    assert list(data) == ["$schema", "mcpServers", "note"]
    assert list(data["mcpServers"]) == ["zeta", "alpha", SERVER_NAME]
    assert text.startswith(OTHER_SERVERS.split("\n    },")[0])
    assert '\n        "agent-audit-kit": {\n            "command": "uvx",' in text  # the file's own 4-space indent


def test_a_merge_into_existing_hooks_appends_to_each_event(project: Path) -> None:
    own = {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "./mine.sh"}]}]},
           "permissions": {"deny": ["Read(./.env)"]}}
    (project / ".claude").mkdir()
    (project / ".claude" / "settings.json").write_text(json.dumps(own, indent=2) + "\n", encoding="utf-8")
    assert run("claude", str(project), "--with", "hooks").exit_code == 0
    data = _data(project, ".claude/settings.json")
    rendered = render_hooks("claude", HookOptions(__version__))["hooks"]
    assert data["permissions"] == own["permissions"]
    assert data["hooks"]["PreToolUse"] == own["hooks"]["PreToolUse"] + rendered["PreToolUse"]
    assert data["hooks"]["SessionStart"] == rendered["SessionStart"]


def test_a_single_line_object_stays_on_one_line(project: Path) -> None:
    (project / ".cursor").mkdir()
    (project / ".cursor" / "mcp.json").write_text('{"mcpServers": {"a": {"command": "x"}}}', encoding="utf-8")
    assert run("cursor", str(project), "--with", "mcp").exit_code == 0
    text = (project / ".cursor" / "mcp.json").read_text(encoding="utf-8")
    assert "\n" not in text and json.loads(text)["mcpServers"][SERVER_NAME] == mcp_entry("cursor", __version__)


def test_a_server_of_that_name_the_user_wrote_is_never_replaced(project: Path) -> None:
    mine = {"mcpServers": {SERVER_NAME: {"command": "agent-audit-kit", "args": ["mcp", "serve"]}}}
    (project / ".mcp.json").write_text(json.dumps(mine), encoding="utf-8")
    before = tree(project)
    result = run("claude", str(project))
    assert result.exit_code == 2 and "already sets /mcpServers/agent-audit-kit" in result.output
    assert tree(project) == before


def test_jsonc_with_comments_is_refused_and_the_entry_printed(project: Path) -> None:
    (project / ".vscode").mkdir()
    (project / ".vscode" / "mcp.json").write_text('{\n  // mine\n  "servers": {},\n}\n', encoding="utf-8")
    before = tree(project)
    result = run("copilot", str(project), "--with", "mcp")
    assert result.exit_code == 2
    assert "has comments or trailing commas" in result.output and '"type": "stdio"' in result.output
    assert tree(project) == before


def test_jsonc_that_already_has_the_entry_is_left_alone(project: Path) -> None:
    entry = json.dumps(mcp_entry("copilot", __version__))
    (project / ".vscode").mkdir()
    (project / ".vscode" / "mcp.json").write_text(f'{{\n  // mine\n  "servers": {{"{SERVER_NAME}": {entry}}}\n}}\n',
                                                  encoding="utf-8")
    before = tree(project)
    result = run("copilot", str(project), "--with", "mcp")
    assert result.exit_code == 0 and "did not write it" in result.output
    assert tree(project) == before


@pytest.mark.parametrize("content", ["{not json", "[1, 2]", '{"mcpServers": []}'])
def test_a_config_that_does_not_parse_or_fit_is_left_untouched(project: Path, content: str) -> None:
    (project / ".mcp.json").write_text(content, encoding="utf-8")
    before = tree(project)
    result = run("claude", str(project), "--with", "mcp,hooks,skills,instructions")
    assert result.exit_code == 2 and ".mcp.json" in result.output and "nothing was written" in result.output
    assert tree(project) == before  # the hooks, skills and pointer were not written either


# ---- Codex's TOML -------------------------------------------------------------------------------


CODEX = '# mine\nmodel = "o4"\n\n[mcp_servers.other]\ncommand = "node"\nargs = ["s.js"]\n'


def test_codex_gets_a_managed_block_that_reads_as_one_more_server(project: Path) -> None:
    (project / ".codex").mkdir()
    (project / ".codex" / "config.toml").write_text(CODEX, encoding="utf-8")
    assert run("codex", str(project), "--with", "mcp").exit_code == 0
    text = (project / ".codex" / "config.toml").read_text(encoding="utf-8")
    assert text.startswith(CODEX + "\n" + TOML_BEGIN)
    data = loads_toml(text, None)
    assert data["mcp_servers"] == {"other": {"command": "node", "args": ["s.js"]},
                                   SERVER_NAME: mcp_entry("codex", __version__)}


@pytest.mark.parametrize("content", ['mcp_servers = { other = { command = "x" } }\n',
                                     f'[mcp_servers.{SERVER_NAME}]\ncommand = "agent-audit-kit"\n'])
def test_codex_refuses_an_inline_table_or_a_server_of_its_own(project: Path, content: str) -> None:
    (project / ".codex").mkdir()
    (project / ".codex" / "config.toml").write_text(content, encoding="utf-8")
    before = tree(project)
    assert run("codex", str(project), "--with", "mcp").exit_code == 2
    assert tree(project) == before


def test_a_new_pin_replaces_the_block_and_every_entry(project: Path) -> None:
    (project / ".codex").mkdir()
    (project / ".codex" / "config.toml").write_text(CODEX, encoding="utf-8")
    assert run("codex", str(project), "--with", ALL, "--experimental-hooks", "--pin", "1.2.3").exit_code == 0
    assert run("codex", str(project), "--with", ALL, "--experimental-hooks", "--pin", "1.2.4").exit_code == 0
    text = (project / ".codex" / "config.toml").read_text(encoding="utf-8")
    assert text.count(TOML_BEGIN) == 1 and "agent-audit-kit==1.2.4" in text and "1.2.3" not in text
    assert "1.2.3" not in (project / ".codex" / "hooks.json").read_text(encoding="utf-8")
    skill = (project / ".agents/skills/aak-audit-project/SKILL.md").read_text(encoding="utf-8")
    assert "agent-audit-kit==1.2.4" in skill and 'aak-version: "1.2.4"' in skill


# ---- Re-runs, dry runs and uninstall --------------------------------------------------------------


def _seed(root: Path) -> None:
    (root / ".mcp.json").write_text(OTHER_SERVERS, encoding="utf-8")
    (root / "CLAUDE.md").write_text("# Project\n\nBuild with make.\n", encoding="utf-8")
    (root / ".gemini").mkdir()
    (root / ".gemini" / "settings.json").write_text('{\n  "theme": "dark"\n}\n', encoding="utf-8")


EVERY_HOST = ",".join(sorted(HOSTS))


@pytest.mark.parametrize("seeded", [False, True])
def test_a_rerun_writes_the_same_bytes(project: Path, seeded: bool) -> None:
    if seeded:
        _seed(project)
    assert run(EVERY_HOST, str(project), "--with", ALL, "--experimental-hooks").exit_code == 0
    once = tree(project)
    result = run(EVERY_HOST, str(project), "--with", ALL, "--experimental-hooks")
    assert result.exit_code == 0 and "nothing to do" in result.output
    assert tree(project) == once


def test_a_dry_run_writes_nothing_and_prints_the_diffs(project: Path) -> None:
    _seed(project)
    before = tree(project)
    result = run("claude,gemini", str(project), "--with", ALL, "--experimental-hooks", "--dry-run")
    assert result.exit_code == 0 and "dry run: nothing was written" in result.output
    assert '+        "agent-audit-kit": {' in result.output and "+++ b/.gemini/settings.json" in result.output
    assert tree(project) == before


@pytest.mark.parametrize("seeded", [False, True])
def test_uninstall_gives_the_project_back_byte_for_byte(project: Path, seeded: bool) -> None:
    if seeded:
        _seed(project)
    before = tree(project)
    assert run(EVERY_HOST, str(project), "--with", ALL, "--experimental-hooks").exit_code == 0
    assert tree(project) != before
    result = run(EVERY_HOST, str(project), "--uninstall")
    assert result.exit_code == 0, result.output
    assert tree(project) == before


def test_uninstall_of_one_host_leaves_what_another_still_uses(project: Path) -> None:
    assert run("codex,opencode", str(project), "--with", "mcp,skills,instructions").exit_code == 0
    assert run("codex", str(project), "--uninstall").exit_code == 0
    assert not (project / ".codex").exists()
    assert MD_BEGIN in (project / "AGENTS.md").read_text(encoding="utf-8")
    assert (project / ".agents/skills/aak-audit-project/SKILL.md").is_file()
    assert run("opencode", str(project), "--uninstall").exit_code == 0
    assert tree(project) == {}


def test_what_the_user_added_beside_aaks_entries_stays_on_uninstall(project: Path) -> None:
    assert run("claude", str(project)).exit_code == 0  # creates .mcp.json and .claude/settings.json
    servers = json.loads((project / ".mcp.json").read_text(encoding="utf-8"))
    servers["mcpServers"]["mine"] = {"command": "node", "args": ["m.js"]}
    (project / ".mcp.json").write_text(json.dumps(servers, indent=2) + "\n", encoding="utf-8")
    settings = json.loads((project / ".claude" / "settings.json").read_text(encoding="utf-8"))
    mine = {"matcher": "Read", "hooks": [{"type": "command", "command": "./mine.sh"}]}
    settings["hooks"]["PreToolUse"].append(mine)
    (project / ".claude" / "settings.json").write_text(json.dumps(settings, indent=2) + "\n", encoding="utf-8")
    result = run("claude", str(project), "--uninstall")
    assert result.exit_code == 0, result.output
    assert _data(project, ".mcp.json") == {"mcpServers": {"mine": {"command": "node", "args": ["m.js"]}}}
    assert _data(project, ".claude/settings.json") == {"hooks": {"PreToolUse": [mine]}}
    assert not (project / MANIFEST_PATH).exists()


def test_an_edited_entry_is_refused_on_uninstall(project: Path) -> None:
    _seed(project)
    assert run("claude", str(project), "--with", "mcp,instructions").exit_code == 0
    data = json.loads((project / ".mcp.json").read_text(encoding="utf-8"))
    data["mcpServers"][SERVER_NAME]["env"] = {"X": "1"}
    (project / ".mcp.json").write_text(json.dumps(data), encoding="utf-8")
    before = tree(project)
    result = run("claude", str(project), "--uninstall")
    assert result.exit_code == 2 and "changed since aak integrate wrote it" in result.output
    assert tree(project) == before


def test_uninstall_with_nothing_recorded_does_nothing(project: Path) -> None:
    _seed(project)
    before = tree(project)
    result = run("claude", str(project), "--uninstall")
    assert result.exit_code == 0 and "nothing to do" in result.output
    assert tree(project) == before


def test_a_manifest_that_cannot_be_read_is_refused(project: Path) -> None:
    (project / ".agent-audit-kit").mkdir()
    for content in ("{", json.dumps({"schemaVersion": "integrations-v1", "entries": [
            {"host": "claude", "component": "mcp", "path": "../outside.json", "kind": "file",
             "pointer": "", "sha256": "0"}]})):
        (project / MANIFEST_PATH).write_text(content, encoding="utf-8")
        before = tree(project)
        result = run("claude", str(project), "--uninstall")
        assert result.exit_code == 2 and MANIFEST_PATH in result.output
        assert tree(project) == before


# ---- Links, FIFOs and the user's own files --------------------------------------------------------


def test_a_symlinked_config_is_refused(tmp_path: Path, project: Path) -> None:
    outside = tmp_path / "outside.json"
    outside.write_text('{"mcpServers": {}}', encoding="utf-8")
    (project / ".mcp.json").symlink_to(outside)
    result = run("claude", str(project), "--with", "mcp")
    assert result.exit_code == 2 and ".mcp.json is a symlink" in result.output
    assert outside.read_text(encoding="utf-8") == '{"mcpServers": {}}'
    assert not (project / MANIFEST_PATH).exists()


def test_a_link_swapped_in_after_the_read_is_refused_at_the_write(
    tmp_path: Path, project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")
    (project / ".mcp.json").write_text("{}", encoding="utf-8")
    real_read = plan_module._read

    def read_then_swap(root: Path, rel: str) -> str | None:
        text = real_read(root, rel)
        if rel == ".mcp.json":
            (root / rel).unlink()
            (root / rel).symlink_to(outside)
        return text

    monkeypatch.setattr(plan_module, "_read", read_then_swap)
    result = run("claude", str(project), "--with", "mcp")
    assert result.exit_code == 2 and "symlink" in result.output
    assert outside.read_text(encoding="utf-8") == "{}"
    assert not (project / MANIFEST_PATH).exists()


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs on this OS")
def test_a_fifo_is_refused_without_blocking(project: Path) -> None:
    os.mkfifo(project / ".mcp.json")
    result = run("claude", str(project), "--with", "mcp")
    assert result.exit_code == 2 and "not a regular file" in result.output


def test_the_home_directory_is_written_only_with_the_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    home = Path.home()
    result = run("gemini", str(home), "--with", "mcp")
    assert result.exit_code == 2 and "user's own configuration" in result.output
    assert "+++ b/.gemini/settings.json" in result.output  # the diff comes first
    assert not (home / ".gemini" / "settings.json").exists()
    result = run("gemini", str(home), "--with", "mcp", "--allow-user-config")
    assert result.exit_code == 0 and (home / ".gemini" / "settings.json").is_file()


def test_a_project_inside_a_user_config_folder_is_written_only_with_the_flag() -> None:
    codex_home = Path.home() / ".codex"
    codex_home.mkdir()
    result = run("codex", str(codex_home), "--with", "instructions")
    assert result.exit_code == 2 and "AGENTS.md is a user's own configuration" in result.output
    assert not (codex_home / "AGENTS.md").exists()


# ---- Hosts whose hooks are not verified, and the options -----------------------------------------


@pytest.mark.parametrize("host", sorted(UNVERIFIED))
def test_unverified_hooks_need_the_flag_when_named(project: Path, host: str) -> None:
    result = run(host, str(project), "--with", "hooks")
    assert result.exit_code == 2 and "UNVERIFIED" in result.output
    assert tree(project) == {}


@pytest.mark.parametrize("host", sorted(UNVERIFIED))
def test_by_default_an_unverified_host_gets_the_mcp_entry_and_says_why_not_the_hooks(project: Path, host: str) -> None:
    result = run(host, str(project))
    assert result.exit_code == 0 and "UNVERIFIED" in result.output and "not written" in result.output
    spec = HOSTS[host]
    assert (project / spec.mcp.path).is_file()
    if spec.hooks_path == spec.mcp.path:
        assert "hooks" not in _data(project, spec.hooks_path)
    else:
        assert not (project / spec.hooks_path).exists()  # type: ignore[operator]


def test_claude_gets_hooks_by_default_and_opencode_says_it_has_none(project: Path) -> None:
    result = run("claude,opencode", str(project))
    assert result.exit_code == 0 and "OpenCode, which has no JSON hook file" in result.output
    assert (project / ".claude" / "settings.json").is_file() and (project / "opencode.json").is_file()


def test_the_hook_options_and_the_pin_reach_every_command(project: Path) -> None:
    args = ("--with", "mcp,hooks", "--experimental-hooks", "--pin", "9.8.7", "--fail-on", "critical",
            "--on-failure", "allow")
    assert run("claude,cursor", str(project), *args).exit_code == 0
    claude = (project / ".claude" / "settings.json").read_text(encoding="utf-8")
    assert '"onFailure": "continue"' in claude and '"onFailure": "block"' not in claude
    assert "agent-audit-kit==9.8.7 hook claude pre-tool-use --fail-on critical --on-failure allow" in claude
    assert '"failClosed": false' in (project / ".cursor" / "hooks.json").read_text(encoding="utf-8")
    assert "agent-audit-kit==9.8.7" in (project / ".mcp.json").read_text(encoding="utf-8")


@pytest.mark.parametrize("pin", ['1.0"; rm', "../1", ""])
def test_a_pin_that_is_not_a_version_is_refused(project: Path, pin: str) -> None:
    assert run("claude", str(project), "--pin", pin).exit_code == 2
    assert tree(project) == {}


# ---- Where the paths come from ------------------------------------------------------------------


def test_every_path_written_is_one_aak_reads_as_that_kind() -> None:
    from agent_audit_kit import filekinds

    for host, spec in HOSTS.items():
        assert filekinds.classify(spec.mcp.path).kind in ("mcp-config", "agent-settings", "codex-config"), host
        # Antigravity's hook file has no surface row yet (`hosts._ANTIGRAVITY_HOOKS`), as in `aak hook`.
        if spec.hooks_path is not None and spec.client is not None:
            assert filekinds.classify(spec.hooks_path).kind in ("hooks", "agent-settings"), host
        assert filekinds.classify(f"{spec.skills_dir}/aak-audit-project/SKILL.md").kind == "skill", host
        assert filekinds.classify(spec.instructions.path).kind == "instruction", host
        if spec.agent is not None:
            assert filekinds.classify(spec.agent).kind == "instruction", host


def test_the_hook_hosts_are_the_gates() -> None:
    from agent_audit_kit.gate import hosts as gate_hosts

    assert set(HOOK_HOSTS) == set(gate_hosts.HOSTS)
    assert set(HOSTS) - set(HOOK_HOSTS) == {"opencode"}


def test_the_plugin_renders_hooks_only_for_hosts_that_have_them() -> None:
    """`HOSTS` holds OpenCode, which has no hooks; the plugin's hook files name hook hosts only."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("gen_plugin_files", REPO / "scripts" / "gen_plugin_files.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert set(module.HOOK_FILES) <= set(HOOK_HOSTS)


# ---- The auditor agent --------------------------------------------------------------------------


def test_the_agent_names_the_project_servers_tools_not_the_plugins(project: Path) -> None:
    assert run("claude,copilot", str(project), "--with", "mcp,agent").exit_code == 0
    claude = (project / ".claude" / "agents" / "aak-auditor.md").read_text(encoding="utf-8")
    assert "tools: Read, Grep, Glob, mcp__agent-audit-kit__*\n" in claude and "mcp__plugin_" not in claude
    copilot = (project / ".github" / "agents" / "aak-auditor.agent.md").read_text(encoding="utf-8")
    assert '"agent-audit-kit/*"' in copilot
    for text in (claude, copilot):
        assert "same plugin" not in text and "this project's MCP config starts" in text
    assert set(AGENT_SOURCES) == {host for host, s in HOSTS.items() if s.agent is not None}


def test_the_agent_without_the_server_says_what_it_lacks(project: Path) -> None:
    result = run("claude", str(project), "--with", "agent")
    assert result.exit_code == 0 and "add --with mcp" in result.output
    assert run("claude", str(project), "--uninstall").exit_code == 0
    assert tree(project) == {}


def test_an_agent_of_that_name_the_user_wrote_is_never_replaced(project: Path) -> None:
    (project / ".claude" / "agents").mkdir(parents=True)
    (project / ".claude" / "agents" / "aak-auditor.md").write_text("---\nname: aak-auditor\n---\nMine.\n",
                                                                   encoding="utf-8")
    before = tree(project)
    result = run("claude", str(project), "--with", "agent")
    assert result.exit_code == 2 and "aak-auditor.md is already there" in result.output
    assert tree(project) == before


# ---- The MCP allowlist note ---------------------------------------------------------------------


def test_a_new_claude_settings_file_beside_servers_gets_one_allowlist_note(project: Path) -> None:
    first = run("claude", str(project))
    assert first.exit_code == 0 and first.output.count("names no MCP server allowlist") == 1
    assert "enabledMcpjsonServers" not in (project / ".claude" / "settings.json").read_text(encoding="utf-8")
    assert "allowlist" not in run("claude", str(project), "--with", "hooks").output  # the file was there


def test_existing_claude_settings_get_no_allowlist_note(project: Path) -> None:
    (project / ".claude").mkdir()
    (project / ".claude" / "settings.json").write_text("{}\n", encoding="utf-8")
    assert "allowlist" not in run("claude", str(project)).output


def test_integrate_is_listed_in_your_assistant() -> None:
    assert "integrate" in dict(COMMAND_SECTIONS)["In your assistant"]
