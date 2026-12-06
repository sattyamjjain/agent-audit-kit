"""The Docker MCP Catalog draft (`integrations/docker-mcp/`) matches the server it describes."""

from __future__ import annotations

import json
from pathlib import Path

import yaml
from click.testing import CliRunner

from agent_audit_kit.cli import cli
from agent_audit_kit.commands.mcp import docker_tools
from agent_audit_kit.mcp_server.tools import enabled_tools

DRAFT = Path(__file__).resolve().parent.parent / "integrations" / "docker-mcp"


def test_tools_json_is_what_aak_mcp_tools_docker_json_prints() -> None:
    result = CliRunner().invoke(cli, ["mcp", "tools", "--docker-json"])
    assert result.exit_code == 0
    assert (DRAFT / "tools.json").read_text(encoding="utf-8") == result.output


def test_every_read_only_tool_and_argument_is_described() -> None:
    listed = docker_tools()
    assert [t["name"] for t in listed] == [t.name for t in enabled_tools(False)]
    for tool in listed:
        assert tool["description"]
        for argument in tool["arguments"]:
            assert argument["desc"] and argument["type"] in ("string", "integer", "boolean"), (tool["name"], argument)


def test_the_server_yaml_runs_mcp_serve_on_a_read_only_mount() -> None:
    draft = yaml.safe_load((DRAFT / "server.yaml").read_text(encoding="utf-8"))
    assert draft["name"] == "agent-audit-kit" and draft["type"] == "server"
    title = draft["about"]["title"]
    assert "MCP" not in title and "Server" not in title
    assert draft["run"]["command"] == ["mcp", "serve", "--root", "/project"]
    assert all(v.endswith(":/project:ro") for v in draft["run"]["volumes"])
    assert json.dumps(draft)  # plain data, no YAML-only types
