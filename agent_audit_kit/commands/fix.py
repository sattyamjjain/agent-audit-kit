"""The ``fix`` command: apply, or with ``--dry-run`` list, the automatic fixes.

Moved out of ``cli.py``, which keeps it registered. Every recipe and every write is
``fix.py``'s (`fix_findings`, `_write_inside_project`) through the recipe table in
``autofix``; this module only chooses the findings and prints. `--rule` and `--file`
narrow the recipes run, and `--diff` prints the unified diff each planned write
would make, the plumbing the MCP server's `aak_suggest_fix` shares
(`fix.planned_diffs`).

Only safe fixes (ones that cannot change what runs) are applied unless
`--unsafe-fixes` is given; the summary says how many unsafe fixes were left out and
how to apply them. `--format json` prints each fix with its safety and diff.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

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


def _shown(project_root: Path, file_path: str) -> str:
    """A fix's file as a POSIX path below the root (recipes record the path they wrote)."""
    path = Path(file_path)
    if not path.is_absolute():
        return path.as_posix()
    try:
        return path.relative_to(project_root).as_posix()
    except ValueError:
        return path.as_posix()


def _status(fix: Any, dry_run: bool) -> str:
    if fix.skipped:
        return "skipped"
    if not fix.writes:
        return "unchanged"
    return "planned" if dry_run else "applied"


def _json_report(project_root: Path, plan: Any, dry_run: bool, unsafe_fixes: bool) -> str:
    from agent_audit_kit.fix import action_diff

    rows = [
        {
            "ruleId": fix.rule_id,
            "file": _shown(project_root, fix.file_path),
            "safety": fix.safety,
            "status": _status(fix, dry_run),
            "description": fix.description,
            "diff": action_diff(project_root, fix),
        }
        for fix in [*plan.actions, *plan.skipped]
    ]
    return json.dumps({
        "schema": "fix-v1",
        "dryRun": dry_run,
        "unsafeFixes": unsafe_fixes,
        "skippedUnsafe": len(plan.skipped),
        "fixes": rows,
    }, indent=2)


def _skipped_note(count: int, dry_run: bool) -> str:
    preview = "" if dry_run else " (add --dry-run --diff to see them first)"
    return (f"Skipped {count} unsafe fix(es): each can change what runs. "
            f"`aak fix --unsafe-fixes` applies them{preview}:")


@click.command("fix")
@click.version_option(version=__version__)
@click.argument("path", default=".", type=click.Path(exists=True, file_okay=False, resolve_path=True))
@click.option("--dry-run", is_flag=True, default=False, help="Preview fixes without applying.")
@click.option(
    "--cve",
    "cve_only",
    is_flag=True,
    default=False,
    help="Only run CVE-targeted fixes (dependency version bumps for known CVEs).",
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
@click.option(
    "--unsafe-fixes", is_flag=True, default=False,
    help="Also apply fixes that can change what runs (docs/fix.md lists each recipe's safety).",
)
@click.option(
    "--format", "output_format", type=click.Choice(["text", "json"]), default="text", show_default=True,
    help="json prints each fix with its safety, status and diff.",
)
@click.option(
    "--include-user-config", is_flag=True, default=False,
    help="Let the npx/uvx pin recipes take a version from this machine's npx and uv caches; "
         "nothing outside PATH is written.",
)
def fix_cmd(
    path: str,
    dry_run: bool,
    cve_only: bool,
    show_diff: bool,
    rule_ids: tuple[str, ...],
    files: tuple[str, ...],
    unsafe_fixes: bool,
    output_format: str,
    include_user_config: bool,
) -> None:
    """Auto-fix known security issues (safe fixes only unless --unsafe-fixes)."""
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
        cve_only=cve_only, unsafe_fixes=unsafe_fixes, include_user_config=include_user_config,
    )
    if output_format == "json":
        click.echo(_json_report(project_root, plan, dry_run, unsafe_fixes))
        return
    fixes = plan.actions
    scope = "CVE-targeted " if cve_only else ""
    if not fixes and not plan.skipped:
        click.echo(f"No {scope}auto-fixable issues found.")
        return
    if fixes:
        label = "Would fix" if dry_run else "Fixed"
        scope_label = " (CVE mode)" if cve_only else ""
        click.echo(f"{label}{scope_label} {len(fixes)} issue(s):")
        for fix in fixes:
            tag = " [unsafe]" if fix.safety != "safe" else ""
            click.echo(f"  {fix.rule_id}: {fix.description}{tag}")
        if show_diff:
            for text in planned_diffs(project_root, plan.writes).values():
                click.echo(text, nl=False)
    else:
        click.echo(f"No safe {scope}auto-fixable issues found.")
    if plan.skipped:
        click.echo(_skipped_note(len(plan.skipped), dry_run))
        for fix in plan.skipped:
            click.echo(f"  {fix.rule_id}: {fix.description}")
