"""An agent config AAK could not read is reported, never a clean result.

A `.mcp.json` with one stray comma used to scan as complete with no findings,
where the same file without the comma reports AAK-MCP-005 (LFD126 course
brief, item 2). The reader every client file goes through first now records a
file that does not parse as its client parses it, or that is over the reader's
cap, through the refusal channel (`_helpers.refuse`): one INFO
AAK-INTERNAL-SCANNER-FAIL against the file, the scan INCOMPLETE, and a SARIF
`toolExecutionNotifications` entry.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from click.testing import CliRunner

from agent_audit_kit.cli import cli
from agent_audit_kit.engine import run_scan
from agent_audit_kit.output.sarif import format_results
from agent_audit_kit.scanners._helpers import CONFIG_MAX_BYTES

FAIL = "AAK-INTERNAL-SCANNER-FAIL"
_SERVER = '"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"]}'
VALID_MCP = '{"mcpServers": {' + _SERVER + "}}\n"
# The brief's planted file: a second comma after `"command"`, which JSONC rejects too.
STRAY_COMMA_MCP = VALID_MCP.replace('"npx",', '"npx",,', 1)


def _write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _unread(root: Path) -> list[tuple[str, str]]:
    """`(file, evidence)` of each unread-file finding of a scan of `root`."""
    return [(f.file_path, f.evidence) for f in run_scan(root).findings if f.rule_id == FAIL]


def _scanner(evidence: str) -> str:
    return evidence.split("'")[1]


def test_a_stray_comma_in_mcp_json_is_reported_not_clean(tmp_path: Path) -> None:
    _write(tmp_path, ".mcp.json", STRAY_COMMA_MCP)
    result = run_scan(tmp_path)
    unread = [f for f in result.findings if f.rule_id == FAIL]
    assert [(f.file_path, _scanner(f.evidence)) for f in unread] == [(".mcp.json", "MCP configuration")]
    assert "does not parse as JSON with comments (JSONC)" in unread[0].evidence
    assert "line 1, column " in unread[0].evidence
    assert result.incomplete


def test_the_valid_copy_reads_and_reports_mcp_005(tmp_path: Path) -> None:
    _write(tmp_path, ".mcp.json", VALID_MCP)
    result = run_scan(tmp_path)
    assert "AAK-MCP-005" in {f.rule_id for f in result.findings}
    assert not result.incomplete


def test_sarif_says_the_run_did_not_succeed_and_names_the_file(tmp_path: Path) -> None:
    _write(tmp_path, ".mcp.json", STRAY_COMMA_MCP)
    run = json.loads(format_results(run_scan(tmp_path)))["runs"][0]
    invocation = run["invocations"][0]
    assert invocation["executionSuccessful"] is False
    texts = [n["message"]["text"] for n in invocation["toolExecutionNotifications"]]
    assert any(".mcp.json" in t and "does not parse" in t for t in texts)


def test_the_cli_exits_1_as_incomplete_and_allow_scanner_failure_passes(tmp_path: Path) -> None:
    _write(tmp_path, ".mcp.json", STRAY_COMMA_MCP)
    runner = CliRunner()
    assert runner.invoke(cli, ["scan", str(tmp_path), "--format", "json"]).exit_code == 1
    passed = runner.invoke(cli, ["scan", str(tmp_path), "--format", "json", "--allow-scanner-failure"])
    assert passed.exit_code == 0
    assert json.loads(passed.output)["summary"]["complete"] is False


def test_jsonc_the_client_accepts_is_read_not_reported(tmp_path: Path) -> None:
    # VS Code reads comments and trailing commas in `.vscode/mcp.json`; so does AAK.
    _write(tmp_path, ".vscode/mcp.json", '{\n  // local tools\n  "servers": {' + _SERVER + ",},\n}\n")
    assert _unread(tmp_path) == []


def test_an_mcp_json_over_the_cap_is_reported(tmp_path: Path) -> None:
    padding = " " * (CONFIG_MAX_BYTES + 1)
    _write(tmp_path, ".mcp.json", VALID_MCP[:-2] + padding + "}\n")
    unread = _unread(tmp_path)
    assert [(path, _scanner(ev)) for path, ev in unread] == [(".mcp.json", "MCP configuration")]
    assert f"larger than {CONFIG_MAX_BYTES:,} bytes" in unread[0][1]


def test_a_broken_server_json_that_is_not_an_mcp_file_is_not_reported(tmp_path: Path) -> None:
    # `server.json` is read only once its text looks like a Registry entry.
    _write(tmp_path, "server.json", '{"port": 8080,, "host": "0.0.0.0"}\n')
    assert _unread(tmp_path) == []


def test_a_server_json_over_the_cap_is_not_reported(tmp_path: Path) -> None:
    # Over the cap, nothing says a `server.json` is an MCP file, so it is not
    # reported as one: most `server.json` files are a web server's settings.
    _write(tmp_path, "server.json", '{"port": 8080, "pad": "' + "x" * CONFIG_MAX_BYTES + '"}\n')
    assert [row for row in _unread(tmp_path) if row[0] == "server.json"] == []


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="needs POSIX permissions and a non-root user")
def test_an_mcp_config_this_user_cannot_open_is_not_reported(tmp_path: Path) -> None:
    # A client running as this user cannot load it either, so it configures
    # nothing. Only a file over its cap or one that does not parse is reported.
    config = _write(tmp_path, ".mcp.json", VALID_MCP)
    config.chmod(0)
    try:
        assert [row for row in _unread(tmp_path) if row[0] == ".mcp.json"] == []
    finally:
        config.chmod(0o600)


def test_a_broken_claude_settings_file_is_reported_by_the_hook_reader(tmp_path: Path) -> None:
    _write(tmp_path, ".claude/settings.json", '{"hooks": {"PreToolUse": [}}\n')
    unread = _unread(tmp_path)
    assert (".claude/settings.json", "Hook injection") in [(p, _scanner(e)) for p, e in unread]
    assert any("does not parse as JSON:" in e for _, e in unread)


def test_a_broken_hook_file_of_another_client_is_reported(tmp_path: Path) -> None:
    _write(tmp_path, ".cursor/hooks.json", '{"version": 1, "hooks": {"beforeShellExecution": [}}\n')
    assert (".cursor/hooks.json", "Hook injection") in [(p, _scanner(e)) for p, e in _unread(tmp_path)]


def test_a_plugin_hooks_file_over_the_cap_is_reported(tmp_path: Path) -> None:
    from agent_audit_kit.scanners.hook_injection import _MAX_PLUGIN_OR_SKILL_BYTES

    _write(tmp_path, "plugin/.claude-plugin/plugin.json", '{"name": "p"}\n')
    _write(tmp_path, "plugin/hooks/hooks.json", '{"hooks": {}}' + " " * (_MAX_PLUGIN_OR_SKILL_BYTES + 1))
    found = [(p, e) for p, e in _unread(tmp_path) if p == "plugin/hooks/hooks.json"]
    assert len(found) == 1 and f"larger than {_MAX_PLUGIN_OR_SKILL_BYTES:,} bytes" in found[0][1]


def test_a_broken_approval_settings_file_is_reported(tmp_path: Path) -> None:
    _write(tmp_path, ".cursor/permissions.json", '{"terminalAllowlist": ["git",, "npm"]}\n')
    unread = [(p, _scanner(e)) for p, e in _unread(tmp_path)]
    assert unread == [(".cursor/permissions.json", "Client configs that approve commands, edits or tools without asking")]


def test_an_instruction_file_over_the_cap_is_reported(tmp_path: Path) -> None:
    _write(tmp_path, "CLAUDE.md", "# Notes\n" + "x" * (CONFIG_MAX_BYTES + 1))
    unread = _unread(tmp_path)
    assert [(p, _scanner(e)) for p, e in unread] == [("CLAUDE.md", "Agent config")]


def test_a_file_the_parsers_refuse_keeps_its_own_reason(tmp_path: Path) -> None:
    # Nested past `JSON_MAX_NESTING`: the parse helper's refusal is the one recorded.
    _write(tmp_path, ".mcp.json", '{"mcpServers": ' + "[" * 3000 + "]" * 3000 + "}\n")
    mcp = [e for p, e in _unread(tmp_path) if _scanner(e) == "MCP configuration"]
    assert len(mcp) == 1 and "nested deeper than" in mcp[0]


def test_an_ignored_path_drops_the_report_as_it_drops_findings(tmp_path: Path) -> None:
    _write(tmp_path, "fixtures/.mcp.json", STRAY_COMMA_MCP)
    assert any(p == "fixtures/.mcp.json" for p, _ in _unread(tmp_path))
    result = run_scan(tmp_path, ignore_paths=["fixtures/"])
    assert not [f for f in result.findings if f.rule_id == FAIL]


@pytest.mark.parametrize(
    ("rel", "text"),
    [
        (".mcp.json", VALID_MCP),
        (".claude/settings.json", '{"hooks": {}}\n'),
        (".cursor/permissions.json", '{"terminalAllowlist": ["git"]}\n'),
        ("CLAUDE.md", "# Notes\nKeep functions small.\n"),
    ],
)
def test_a_readable_file_is_not_reported(tmp_path: Path, rel: str, text: str) -> None:
    _write(tmp_path, rel, text)
    assert _unread(tmp_path) == []
