"""The ``mcp`` group: ``aak mcp serve`` runs AgentAuditKit as a local MCP server over
stdio, and ``aak mcp tools`` prints the tools it lists, as `tools/list` returns them or
in the Docker MCP Catalog's `tools.json` shape. The server itself is
`agent_audit_kit.mcp_server`; docs/mcp-server.md is the user's page.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import click

__all__ = ["docker_tools", "mcp_cmd"]


@click.group("mcp")
def mcp_cmd() -> None:
    """Run AgentAuditKit as a local, offline, read-only MCP server for your assistant."""


@mcp_cmd.command("serve")
@click.option(
    "--root", type=click.Path(exists=True, file_okay=False), default=None,
    help="The project root the tools read. Default: CLAUDE_PROJECT_DIR when set, else the working directory.",
)
@click.option(
    "--allow-write", is_flag=True, default=False,
    help="Also offer aak_apply_fix and aak_pin_write, which write inside the root.",
)
@click.option(
    "--allow-user-config", is_flag=True, default=False,
    help="Let aak_scan_project read the agent configs in your home directory when asked to.",
)
@click.option(
    "--allow-outside-root", is_flag=True, default=False,
    help="Let a tool's path argument leave the root.",
)
@click.option(
    "--max-result-bytes", type=click.IntRange(4096, 16 * 1024 * 1024), default=262_144, show_default=True,
    help="The largest tool result, in bytes of JSON; findings past it are counted, not listed.",
)
@click.option(
    "--log-level", type=click.Choice(["debug", "info", "warning", "error"]), default="warning",
    show_default=True, help="What the server logs on stderr.",
)
def mcp_serve_cmd(
    root: str | None,
    allow_write: bool,
    allow_user_config: bool,
    allow_outside_root: bool,
    max_result_bytes: int,
    log_level: str,
) -> None:
    """Answer MCP requests on stdin and stdout until stdin closes (offline, read-only by default)."""
    from agent_audit_kit.mcp_server import default_root, plugin_without_project, serve

    sys.exit(serve(
        Path(root) if root else default_root(),
        allow_write=allow_write,
        allow_user_config=allow_user_config,
        allow_outside_root=allow_outside_root,
        max_result_bytes=max_result_bytes,
        log_level=log_level,
        no_project=not root and plugin_without_project(),
    ))


def docker_tools(allow_write: bool = False) -> list[dict[str, Any]]:
    """The tools in the Docker MCP Catalog's `tools.json` shape: name, description, and
    each argument's name, type and description."""
    from agent_audit_kit.mcp_server.tools import enabled_tools

    out = []
    for spec in enabled_tools(allow_write):
        arguments = []
        for name, prop in spec.input_schema.get("properties", {}).items():
            kind = prop.get("type", "string")
            arguments.append({"name": name, "type": kind if isinstance(kind, str) else kind[0],
                              "desc": prop.get("description", "")})
        out.append({"name": spec.name, "description": spec.description, "arguments": arguments})
    return out


@mcp_cmd.command("tools")
@click.option(
    "--protocol-version", default="2025-11-25", show_default=True, metavar="VERSION",
    help="Show the list as this protocol version sees it (2026-07-28, 2025-11-25, 2025-06-18, 2025-03-26, "
         "2024-11-05).",
)
@click.option("--allow-write", is_flag=True, default=False, help="Include the two tools --allow-write adds.")
@click.option("--docker-json", is_flag=True, default=False,
              help="Print the Docker MCP Catalog's tools.json shape instead.")
def mcp_tools_cmd(protocol_version: str, allow_write: bool, docker_json: bool) -> None:
    """Print the tools `aak mcp serve` lists, without starting it."""
    from agent_audit_kit.commands._common import EXIT_ERROR
    from agent_audit_kit.mcp_server.protocol import SUPPORTED, Server
    from agent_audit_kit.mcp_server.tools import ToolContext

    if docker_json:
        click.echo(json.dumps(docker_tools(allow_write), indent=2, ensure_ascii=False))
        return
    if protocol_version not in SUPPORTED:
        click.echo(f"Error: --protocol-version must be one of {', '.join(SUPPORTED)}.", err=True)
        sys.exit(EXIT_ERROR)
    server = Server(ToolContext(root=Path.cwd().resolve(), allow_write=allow_write))
    tools = [server.tool_definition(spec, protocol_version) for spec in server.tools]
    click.echo(json.dumps({"tools": tools}, indent=2, ensure_ascii=False))
