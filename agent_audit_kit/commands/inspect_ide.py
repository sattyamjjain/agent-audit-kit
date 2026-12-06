"""The ``inspect-ide`` command: editor-shaped diagnostics, and the language server.

`aak inspect-ide PATH` prints LSP diagnostics for a file (checked as `aak check-file`
checks it) or a directory (scanned as `aak scan` scans it). `--serve` runs the stdio
language server an editor starts (`agent_audit_kit.ide.lsp_diag`); docs/editors.md
says how to wire one by hand.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import click

from agent_audit_kit import __version__
from agent_audit_kit.commands._common import EXIT_ERROR

__all__ = ["inspect_ide_cmd"]


def _text(diags: list[dict[str, Any]]) -> str:
    from agent_audit_kit.ide.lsp_diag import uri_to_path

    if not diags:
        return "No findings."
    out = []
    for d in diags:
        uri = str(d.get("uri", ""))
        shown = uri_to_path(uri) or uri
        line = int(d["range"]["start"]["line"]) + 1
        # The message starts with `[RULE-ID]`, so the code is not printed again.
        out.append(f"{shown}:{line} {d.get('message', '')}")
    return "\n".join(out)


@click.command("inspect-ide")
@click.version_option(version=__version__)
@click.argument(
    "path", default=".",
    type=click.Path(exists=True, file_okay=True, dir_okay=True, resolve_path=True),
)
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["lsp", "json", "text"]),
    default="text",
    help="Output format. 'lsp' emits a single LSP-shape diagnostics array.",
)
@click.option(
    "--serve",
    is_flag=True,
    default=False,
    help="Run the language server on stdin and stdout: each open file is checked as aak check-file "
         "checks it, as you type. A buffer is checked up to 2,000,000 bytes, a message read up to 8 MiB.",
)
def inspect_ide_cmd(path: str, fmt: str, serve: bool) -> None:
    """Run AAK and emit IDE-shaped diagnostics (LSP / JSON / text)."""
    if serve:
        from agent_audit_kit.ide.lsp_diag import serve_stdio

        code = serve_stdio(Path(path))
        if code:
            sys.exit(code)
        return

    from agent_audit_kit.ide.lsp_diag import diagnostics_for

    try:
        diags = diagnostics_for(Path(path))
    except Exception as exc:  # noqa: BLE001 — a malformed config or an unreadable file exits 2, as for check-file
        click.echo(f"Error: {exc}", err=True)
        sys.exit(EXIT_ERROR)
    if fmt in ("lsp", "json"):
        click.echo(json.dumps(diags, indent=2))
    else:
        click.echo(_text(diags))
