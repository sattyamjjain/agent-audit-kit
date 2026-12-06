"""The ``fix`` command: apply, or with ``--dry-run`` list, the automatic fixes.

Moved out of ``cli.py``, which keeps it registered. Every recipe and every write is
``fix.py``'s (`fix_findings`, `_write_inside_project`); this module only chooses
the findings and prints. `--rule` and `--file` narrow the recipes run, and
`--diff` prints the unified diff each planned write would make, the plumbing the
MCP server's `aak_suggest_fix` shares (`fix.planned_diffs`).
"""

from __future__ import annotations

import sys
from pathlib import Path

import click

from agent_audit_kit import __version__
from agent_audit_kit.commands._common import EXIT_ERROR

__all__ = ["fix_cmd"]


def _relative(project_root: Path, value: str) -> str:
    """`--file` as a POSIX path below the project root: given relative to the root,
    or absolute inside it."""
    candidate = Path(value)
    if candidate.is_absolute():
        try:
            return candidate.resolve().relative_to(project_root.resolve()).as_posix()
        except ValueError:
            raise click.BadParameter(f"{value} is not inside {project_root}", param_hint="--file") from None
    return candidate.as_posix()  # pathlib drops a leading `./`


@click.command("fix")
@click.version_option(version=__version__)
@click.argument("path", default=".", type=click.Path(exists=True, file_okay=False, resolve_path=True))
@click.option("--dry-run", is_flag=True, default=False, help="Preview fixes without applying.")
@click.option(
    "--cve",
    "cve_only",
    is_flag=True,
    default=False,
    help="Only run CVE-targeted fixes (safe subset: dependency version bumps for known CVEs).",
)
@click.option(
    "--diff", "show_diff", is_flag=True, default=False,
    help="With --dry-run, print the unified diff of each file a fix would change (credential values masked).",
)
@click.option(
    "--rule", "rule_ids", multiple=True, metavar="ID",
    help="Only run the fix for this rule id; repeat for more.",
)
@click.option(
    "--file", "files", multiple=True, metavar="PATH",
    help="Only fix findings in this file, relative to PATH or absolute inside it; repeat for more.",
)
def fix_cmd(
    path: str,
    dry_run: bool,
    cve_only: bool,
    show_diff: bool,
    rule_ids: tuple[str, ...],
    files: tuple[str, ...],
) -> None:
    """Auto-fix known security issues."""
    from agent_audit_kit.engine import run_scan
    from agent_audit_kit.fix import fix_findings, planned_diffs
    from agent_audit_kit.rules.builtin import RULES

    if show_diff and not dry_run:
        click.echo("Error: --diff needs --dry-run (a diff is printed for fixes that are not applied).", err=True)
        sys.exit(EXIT_ERROR)
    wanted_rules = [r.strip().upper() for r in rule_ids]
    unknown = [r for r in wanted_rules if r not in RULES]
    if unknown:
        click.echo(f"Error: no rule {', '.join(unknown)}; `aak rule list --fixable` lists the rules aak fix applies.",
                   err=True)
        sys.exit(EXIT_ERROR)
    project_root = Path(path)
    wanted_files = [_relative(project_root, f) for f in files] if files else None
    result = run_scan(project_root=project_root)
    plan = fix_findings(
        project_root, result.findings, dry_run=dry_run, rule_ids=wanted_rules or None, files=wanted_files,
        cve_only=cve_only,
    )
    fixes = plan.actions
    if not fixes:
        scope = "CVE-targeted " if cve_only else ""
        click.echo(f"No {scope}auto-fixable issues found.")
        return
    label = "Would fix" if dry_run else "Fixed"
    scope_label = " (CVE mode)" if cve_only else ""
    click.echo(f"{label}{scope_label} {len(fixes)} issue(s):")
    for fix in fixes:
        click.echo(f"  {fix.rule_id}: {fix.description}")
    if show_diff:
        for text in planned_diffs(project_root, plan.writes).values():
            click.echo(text, nl=False)
