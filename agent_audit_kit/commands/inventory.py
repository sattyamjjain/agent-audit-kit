"""`aak inventory`: fleet helpers over the machine inventories `aak discover` writes.

`merge` joins many machines' discover-v1 inventories, with the `aak scan
--machine` reports the MDM scripts under deploy/mdm/ write beside them, into one
table: fleet-v1 JSON, CSV, or one self-contained HTML page
(`agent_audit_kit/fleet.py`, `output/fleet_report.py`). It is a group, so later
fleet helpers join it, and it sits in the "Org and fleet" section of `aak --help`.
It reads only the files named, opens no connection and runs nothing an input names.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import click

from agent_audit_kit._output_file import write_output
from agent_audit_kit import __version__
from agent_audit_kit.commands._common import EXIT_ERROR

__all__ = ["FORMAT_SUFFIXES", "inventory_cmd"]

#: The format `--output`'s file name implies when `--format` is not given.
FORMAT_SUFFIXES = {".json": "json", ".csv": "csv", ".html": "html", ".htm": "html"}


@click.group("inventory")
@click.version_option(version=__version__)
def inventory_cmd() -> None:
    """Merge many machines' agent inventories into one fleet table."""


def _format(output_format: str | None, output_file: str | None) -> str:
    if output_format:
        return output_format
    if output_file is None:
        return "json"
    suffix = Path(output_file).suffix.lower()
    if suffix not in FORMAT_SUFFIXES:
        raise click.UsageError(
            f"cannot tell the format from {output_file!r}; pass --format json, csv or html"
        )
    return FORMAT_SUFFIXES[suffix]


@inventory_cmd.command("merge")
@click.argument("inputs", metavar="PATH...", nargs=-1, required=True, type=click.Path(exists=True))
@click.option("--output", "-o", "output_file", type=click.Path(dir_okay=False), default=None,
              help="Write the table here, as given; stdout without it.")
@click.option("--format", "output_format", type=click.Choice(["json", "csv", "html"]), default=None,
              help="fleet-v1 JSON (schema/fleet-v1.schema.json), CSV or one self-contained HTML page. "
                   "Default: from the --output name (.json, .csv, .html), else json.")
@click.option("--redact-identity", is_flag=True, default=False,
              help="Replace host and user names with the salted hashes `aak discover --redact-identity` "
                   "writes, and paths under each user's home with ~/..., for a table shared outside the fleet.")
def merge_cmd(inputs: tuple[str, ...], output_file: str | None, output_format: str | None,
              redact_identity: bool) -> None:
    """Merge discover-v1 inventories into one table, one row per host, user, client and MCP server.

    Each PATH is an inventory (`aak discover --format json`) or a directory holding
    one as inventory.json and, optionally, that user's `aak scan --machine --format
    json` report as scan.json, whose findings become each file's counts. The newest
    inventory per host and user is kept. Any input that is not one of those shapes
    stops the merge with exit 2 before anything is written.
    """
    from agent_audit_kit.discovery import _generated_at
    from agent_audit_kit.fleet import FleetInputError, dumps, load_input, merge

    fmt = _format(output_format, output_file)
    try:
        loaded = [load_input(Path(p)) for p in inputs]
    except FleetInputError as exc:
        click.echo(f"aak inventory merge: {exc}", err=True)
        sys.exit(EXIT_ERROR)
    doc = merge(loaded, version=__version__, generated_at=_generated_at(os.environ), redact=redact_identity)
    if fmt == "json":
        text = dumps(doc)
    else:
        from agent_audit_kit.output import fleet_report

        text = fleet_report.to_csv(doc) if fmt == "csv" else fleet_report.to_html(doc)
    if output_file is None:
        click.echo(text, nl=False)
        return
    try:
        write_output(Path(output_file), text.encode("utf-8"), None)
    except OSError as exc:
        click.echo(f"aak inventory merge: cannot write {output_file}: {exc.strerror or exc}", err=True)
        sys.exit(EXIT_ERROR)
    s = doc["summary"]
    click.echo(f"Wrote {output_file}: {s['hosts']} host(s), {s['rows']} row(s), {s['critical']} critical.", err=True)
