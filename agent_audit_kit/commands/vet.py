"""The ``vet`` command: judge a package, a launch command or a downloaded directory
against the offline feeds before it is installed (`agent_audit_kit.vet`).

Exit codes: 0 when nothing reaches `--fail-on` (ok, or warn under the default
`high`), 1 when something does (block, under the default), 2 for a usage or read
error.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import click

from agent_audit_kit.commands._common import EXIT_ERROR, EXIT_FINDINGS, SEVERITY_MAP

__all__ = ["vet_cmd"]

_FAIL_ON = ("critical", "high", "medium", "none")


def _console(result: object) -> str:
    from agent_audit_kit.vet import VetResult

    assert isinstance(result, VetResult)
    lines = [f"Verdict: {result.verdict.upper()}"]
    for reason in result.reasons:
        subject = " ".join(p for p in (reason.ecosystem, reason.package, reason.version) if p) or reason.file
        lines.append(f"  {reason.rule_id} [{reason.severity.value.upper()}] {subject}: {reason.title}")
        lines.append(f"    {reason.detail}")
    lines.extend(f"Note: {note}" for note in result.notes)
    return "\n".join(lines)


@click.command("vet")
@click.argument("directory", required=False, type=click.Path(file_okay=False))
@click.option("--command", "command_text", default=None, metavar="TEXT",
              help="A launch or install command line to judge (npx, uvx, pip install, docker run, ...). Never run.")
@click.option("--package", "package_spec", default=None, metavar="SPEC",
              help="One package: npm:name@1.2.3 or pypi:name==1.2.3.")
@click.option("--format", "output_format", type=click.Choice(["console", "compact", "json"]), default="console",
              help="console for reading, compact for one line of JSON, json for indented JSON.")
@click.option("--fail-on", type=click.Choice(_FAIL_ON), default="high", show_default=True,
              help="Exit 1 when a reason is at or above this severity.")
@click.option("--max-feed-age", type=click.IntRange(min=0), default=None, metavar="DAYS",
              help="Call the malicious-release and advisory feeds stale past DAYS days, as aak scan does.")
def vet_cmd(
    directory: str | None,
    command_text: str | None,
    package_spec: str | None,
    output_format: str,
    fail_on: str,
    max_feed_age: int | None,
) -> None:
    """Check a package, a launch command or a downloaded skill or server directory before installing it.

    Give exactly one of DIRECTORY, --command and --package. Everything is read
    offline against the malicious-release and advisory feeds; nothing is run.
    """
    from agent_audit_kit import vet

    given = [v for v in (directory, command_text, package_spec) if v is not None]
    if len(given) != 1:
        click.echo("Error: give exactly one of DIRECTORY, --command and --package.", err=True)
        sys.exit(EXIT_ERROR)
    try:
        if command_text is not None:
            result = vet.vet_command(command_text, max_feed_age_days=max_feed_age)
        elif package_spec is not None:
            result = vet.vet_package(package_spec, max_feed_age_days=max_feed_age)
        else:
            result = vet.vet_dir(Path(str(directory)), max_feed_age_days=max_feed_age)
    except vet.VetError as exc:
        click.echo(f"Error: {exc}", err=True)
        sys.exit(EXIT_ERROR)
    if output_format == "json":
        click.echo(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
    elif output_format == "compact":
        click.echo(json.dumps(result.to_dict(), ensure_ascii=False, separators=(",", ":")))
    else:
        click.echo(_console(result))
    worst = result.worst()
    if fail_on != "none" and worst is not None and worst >= SEVERITY_MAP[fail_on]:
        sys.exit(EXIT_FINDINGS)
