"""The ``discover`` command: which agent clients a project or this machine configures.

Moved out of ``cli.py`` (issue #701's split) when the per-client surface table
(``agent_audit_kit/surfaces.py``) gave it ``--list-surfaces``, so the options the
machine-wide inventory and live enumeration add later do not push ``cli.py`` past
the 1,300 lines ``tests/test_cli_scan_extraction.py`` holds it under. ``cli``
registers it with ``add_command``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

import click

from agent_audit_kit import __version__, surfaces

if TYPE_CHECKING:  # `discovery` imports the scanner helpers; the command loads it when run
    from agent_audit_kit.discovery import FoundSurface, Inventory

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
    help=(
        "Output format. json writes the versioned discover-v1 inventory "
        "(schema/discover-v1.schema.json); its count and agents keys are deprecated."
    ),
)
@click.option(
    "--redact-identity",
    is_flag=True,
    default=False,
    help=(
        "In the JSON, replace the host and user names with salted hashes and write paths "
        "under the home directory as ~/..., for an inventory shared outside this machine."
    ),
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
def discover_cmd(
    path: str | None, verbose: bool, output_format: str, redact_identity: bool, list_surfaces: bool, all_os: bool,
) -> None:
    """Discover AI agent configurations.

    Without PATH, lists every agent client config on this machine: each client's
    user configs and the machine-wide ones the surface table names for this OS
    (aak discover --list-surfaces). With PATH, also that project's own config
    files (.mcp.json, .cursor/mcp.json, .vscode/mcp.json, ...). Reads local files
    only and always exits 0.
    """
    if all_os and not list_surfaces:
        raise click.UsageError("--all-os only applies with --list-surfaces")
    if redact_identity and output_format != "json":
        raise click.UsageError("--redact-identity only applies with --format json")
    if list_surfaces:
        oses = sorted(surfaces.ALL_OS) if all_os else [surfaces.current_os()]
        if output_format == "json":
            click.echo(json.dumps(surfaces_payload(oses), indent=2))
        else:
            _print_surfaces(oses)
        return

    from agent_audit_kit.discovery import discover_agents, inventory, inventory_payload

    # Project-level configs (discovery.AGENT_CONFIGS) are only read under a
    # project root. Until PATH existed the command never passed one, so the
    # per-platform list was reachable from tests alone and `discover` saw
    # nothing but the home directory.
    project_root = Path(path) if path else None
    inv = inventory(project_root)

    if output_format == "json":
        # `count` and `agents` keep the meaning they had before discover-v1, from
        # `discover_agents`; they are deprecated and leave in a later minor release.
        legacy = discover_agents(project_root=project_root, verbose=verbose)
        payload = inventory_payload(inv, version=__version__, redact_identity=redact_identity, legacy=legacy)
        click.echo(json.dumps(payload, indent=2))
        return
    _print_inventory(inv)


_OS_NAMES = {"darwin": "macOS", "linux": "Linux", "win32": "Windows"}


def _print_inventory(inv: Inventory) -> None:
    """The console report: each client, then each file found, with what it holds."""
    by_client: dict[str, list[FoundSurface]] = {}
    for found in inv.surfaces:
        by_client.setdefault(found.client_id, []).append(found)
    names = {client.id: client.name for client in surfaces.CLIENTS}
    if not by_client:
        click.echo("No AI agent configurations found.")
    else:
        click.echo(f"\nDiscovered {len(by_client)} agent client(s) with {len(inv.surfaces)} config file(s):\n")
    for client_id, found_files in by_client.items():
        name = names.get(client_id, client_id)
        click.echo(f"  {name}")
        for found in found_files:
            shown = str(Path(found.path))  # the platform's own spelling, as before discover-v1
            if not found.scanned:
                click.echo(f"    {shown} (found; AAK does not read it as {name} config yet)")
                continue
            click.echo(f"    {shown}")
            click.echo(f"      {_describe(found)}")
        click.echo()
    clients = len({s.client for s in surfaces.rows(os_name=inv.os_name)})
    where = _OS_NAMES.get(inv.os_name, inv.os_name)
    click.echo(f"Scanned for {clients} clients on {where}; see `aak discover --list-surfaces`.")


def _describe(found: FoundSurface) -> str:
    """One line on what a found file is and holds."""
    parts = [f"{'/'.join(found.kinds)}, {found.scope}"]
    if found.parse == "error":
        parts.append("could not be parsed")
    elif found.parse == "refused":
        parts.append("refused by the capped readers")
    if found.mcp_servers:
        parts.append(f"{len(found.mcp_servers)} MCP server(s)")
    if found.hook_count:
        parts.append(f"{found.hook_count} hook(s)")
    return "; ".join(parts)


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
