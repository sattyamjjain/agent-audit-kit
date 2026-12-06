"""The ``discover`` command: which agent clients a project or this machine configures.

Moved out of ``cli.py`` (issue #701's split) when the per-client surface table
(``agent_audit_kit/surfaces.py``) gave it ``--list-surfaces``, so the options the
machine-wide inventory and live enumeration add later do not push ``cli.py`` past
the 1,300 lines ``tests/test_cli_scan_extraction.py`` holds it under. ``cli``
registers it with ``add_command``.
"""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

import click

from agent_audit_kit import __version__, surfaces

__all__ = ["discover_cmd", "surfaces_payload"]

#: The `schemaVersion` of `discover --list-surfaces --format json`.
SURFACES_SCHEMA = "surfaces-v1"


@click.command("discover")
@click.version_option(version=__version__)
@click.argument(
    "path",
    required=False,
    type=click.Path(exists=True, file_okay=False, resolve_path=True),
)
@click.option("--verbose", "-v", is_flag=True, default=False)
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["console", "json"]),
    default="console",
    help="Output format. JSON emits a stable schema for programmatic use.",
)
@click.option(
    "--list-surfaces",
    is_flag=True,
    default=False,
    help=(
        "Print the per-client surface table instead: every file each agent client "
        "loads, in a project, the user's home or machine-wide, which scanners read "
        "it, and why the rest are not read yet. Reads no file; PATH is not used."
    ),
)
@click.option(
    "--all-os",
    is_flag=True,
    default=False,
    help="With --list-surfaces, list the rows of macOS, Linux and Windows, not only this OS's.",
)
def discover_cmd(path: str | None, verbose: bool, output_format: str, list_surfaces: bool, all_os: bool) -> None:
    """Discover AI agent configurations.

    Without PATH, lists the home-directory configs on this machine. With
    PATH, also checks that project for each platform's own config files
    (.mcp.json, .cursor/mcp.json, .vscode/mcp.json, ...).
    """
    if all_os and not list_surfaces:
        raise click.UsageError("--all-os only applies with --list-surfaces")
    if list_surfaces:
        oses = sorted(surfaces.ALL_OS) if all_os else [surfaces.current_os()]
        if output_format == "json":
            click.echo(json.dumps(surfaces_payload(oses), indent=2))
        else:
            _print_surfaces(oses)
        return

    from agent_audit_kit.discovery import discover_agents

    # Project-level configs (discovery.AGENT_CONFIGS) are only read under a
    # project root. Until PATH existed the command never passed one, so the
    # per-platform list was reachable from tests alone and `discover` saw
    # nothing but the home directory.
    agents = discover_agents(project_root=Path(path) if path else None, verbose=verbose)

    if output_format == "json":
        # Stable schema: {"count": int, "agents": [{...DiscoveredAgent}]}
        payload = {
            "count": len(agents),
            "agents": [asdict(a) for a in agents],
        }
        click.echo(json.dumps(payload, indent=2, default=str))
        return

    if not agents:
        click.echo("No AI agent configurations found.")
        return
    click.echo(f"\nDiscovered {len(agents)} agent configuration(s):\n")
    for agent in agents:
        click.echo(f"  {agent.name}")
        for cf in agent.config_files:
            click.echo(f"    {cf}")
        for nf in agent.not_scanned_files:
            click.echo(f"    {nf} (found; AAK does not read it as {agent.name} config yet)")
        if agent.mcp_server_count:
            click.echo(f"    MCP servers: {agent.mcp_server_count}")
        click.echo()


def _rows_for(client: surfaces.Client, oses: list[str]) -> list[surfaces.Surface]:
    return [s for s in client.surfaces if s.os.intersection(oses)]


def _row_payload(surface: surfaces.Surface) -> dict[str, Any]:
    return {
        "kind": surface.kind,
        "scope": surface.scope,
        "pattern": surface.pattern,
        "os": sorted(surface.os),
        "dialect": surface.dialect,
        "readers": list(surface.readers),
        "not_read_reason": surface.not_read_reason,
        "loaded": surface.loaded,
        "status": surface.status,
        "source": surface.source,
        "source_url": surface.source_url,
        "discover": surface.discover,
        "note": surface.note,
    }


def surfaces_payload(oses: list[str]) -> dict[str, Any]:
    """The table as `--list-surfaces --format json` prints it, for the OSes given."""
    clients = []
    for client in surfaces.CLIENTS:
        found = _rows_for(client, oses)
        if found:
            clients.append({
                "id": client.id,
                "name": client.name,
                "status": client.status,
                "surfaces": [_row_payload(s) for s in found],
            })
    return {"schemaVersion": SURFACES_SCHEMA, "os": list(oses), "clients": clients}


def _print_surfaces(oses: list[str]) -> None:
    where = "macOS, Linux and Windows" if len(oses) > 1 else {"darwin": "macOS", "linux": "Linux", "win32": "Windows"}[oses[0]]
    click.echo(f"\nAgent surfaces AAK knows for {where}" + ("" if len(oses) > 1 else " (--all-os for every OS)") + ".")
    click.echo("A row a scanner reads names it; the rest say why they are not read yet.\n")
    total = read = 0
    for client in surfaces.CLIENTS:
        found = _rows_for(client, oses)
        if not found:
            continue
        click.echo(f"  {client.name}" + (f" ({client.status})" if client.status not in ("active", "format") else ""))
        for s in found:
            total += 1
            read += bool(s.readers)
            what = f"read by {', '.join(s.readers)}" if s.readers else s.not_read_reason
            systems = "" if s.os == surfaces.ALL_OS or len(oses) == 1 else f" [{', '.join(sorted(s.os))}]"
            click.echo(f"    {s.scope:<8} {s.kind:<13} {s.pattern}{systems}")
            click.echo(f"    {'':<8} {'':<13} {what}")
        click.echo()
    click.echo(f"{total} surfaces: {read} read, {total - read} not read yet.")
