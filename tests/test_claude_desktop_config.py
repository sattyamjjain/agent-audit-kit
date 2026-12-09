"""Claude Desktop's `claude_desktop_config.json` gets the checks `.mcp.json` gets.

The file has no "mcp" in its name, so the `*mcp*.json` glob of the AAK-MCP-001
to -010 reader missed it: a project committing one got none of those rules, while
six other readers each appended the name to their own list by hand. It is now one
of `discovery.MCP_SERVER_CONFIGS`, read once by every root reader.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from click.testing import CliRunner

from agent_audit_kit.cli import cli
from agent_audit_kit.engine import run_scan

NAME = "claude_desktop_config.json"


def _rule_ids(tmp_path: Path, servers: dict) -> Counter[str]:
    (tmp_path / NAME).write_text(json.dumps({"mcpServers": servers}, indent=2))
    result = run_scan(project_root=tmp_path)
    assert all(f.file_path == NAME for f in result.findings)
    return Counter(f.rule_id for f in result.findings)


def test_a_cleartext_server_without_auth_is_reported_once_by_each_rule(tmp_path: Path) -> None:
    found = _rule_ids(tmp_path, {"remote": {"url": "http://api.example.com/mcp"}})
    assert found["AAK-MCP-001"] == 1
    assert found["AAK-TRANSPORT-001"] == 1


def test_a_shell_launch_and_a_fetcher_are_reported_once(tmp_path: Path) -> None:
    found = _rule_ids(tmp_path, {
        "shell": {"command": "node server.js | tee log"},
        "fetch": {"command": "npx", "args": ["-y", "some-mcp-server"]},
    })
    assert found["AAK-MCP-002"] == 1
    assert found["AAK-MCP-005"] == 1
    # The unpinned launch is AAK-SUPPLY-001's, read once now that the name is on
    # the shared list and off the hand-spelled tuples; AAK-MCP-007 stands down for it.
    assert found["AAK-SUPPLY-001"] == 1
    assert found["AAK-MCP-007"] == 0


def test_a_pinned_cve_package_is_reported_once(tmp_path: Path) -> None:
    """The pin table read `*MCP_SERVER_CONFIGS` and the name again; with the name
    on the list it would read the file twice had the extra entry stayed."""
    found = _rule_ids(tmp_path, {"searxng": {"command": "bunx", "args": ["mcp-searxng"]}})
    assert found["AAK-MCP-SEARXNG-CVE-2026-58483-001"] == 1


def test_a_clean_config_gets_no_mcp_finding(tmp_path: Path) -> None:
    found = _rule_ids(tmp_path, {"local": {"command": "/usr/local/bin/my-server", "args": ["--stdio"]}})
    assert not [rule for rule in found if rule.startswith(("AAK-MCP-0", "AAK-TRANSPORT-", "AAK-SUPPLY-"))]


def test_discover_lists_claude_desktop_with_its_servers(tmp_path: Path) -> None:
    (tmp_path / NAME).write_text(json.dumps({"mcpServers": {"a": {"command": "x"}, "b": {"command": "y"}}}))
    result = CliRunner().invoke(cli, ["discover", str(tmp_path), "--format", "json"])
    assert result.exit_code == 0, result.output
    desktop = [c for c in json.loads(result.output)["clients"] if c["name"] == "Claude Desktop"]
    assert [
        (s["path"], s["scope"], s["scanned"], [server["name"] for server in s["mcpServers"]], s["hookCount"])
        for client in desktop for s in client["surfaces"]
    ] == [((tmp_path.resolve() / NAME).as_posix(), "project", True, ["a", "b"], 0)]
