"""The ``rule`` group: explain, list and lint the rule registry, and check custom rules, offline.

`aak rule` had only `lint`, so a finding's rule could be explained only by
opening its web page. `show` prints the rule from the registry (what it
detects, how to fix and suppress it, its limitations, references and help page)
and `list` filters the registry. Neither opens a connection; the shared text is
`rules.explain`, which the rule pages print too. `show` also explains a custom
rule (`CUSTOM-...`) from the rule files `--custom-rules` names, or else those the
current folder's `.agent-audit-kit.yml` lists.

`validate` and `test` check custom rule files (`agent_audit_kit.custom_rules`):
`validate` reads each file and lists each rule's first problem as `path:line: message`;
`test` runs each file's rules over the annotated samples in the `X.test/` folder
beside it (`custom_rules.testing`).

Moved out of ``cli.py`` with `lint` unchanged; ``cli`` registers the group with
``add_command``.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

import click

from agent_audit_kit.commands._common import EXIT_ERROR, EXIT_FINDINGS
from agent_audit_kit.models import Category, Severity
from agent_audit_kit.rules.explain import MODES

__all__ = ["rule_cmd"]


def _width() -> int:
    return shutil.get_terminal_size((100, 24)).columns


class _DefinitionOrder(click.Group):
    """Lists its commands in the order this module defines them: show, list, lint, validate, test."""

    def list_commands(self, ctx: click.Context) -> list[str]:
        return list(self.commands)


@click.group("rule", cls=_DefinitionOrder)
def rule_cmd() -> None:
    """Explain, list and lint the rules, and validate and test custom rules (offline)."""


def _custom_files(paths: tuple[str, ...]) -> list[tuple[Path, str]]:
    """The rule files PATH arguments name, else those `custom-rules` lists in the
    current folder's `.agent-audit-kit.yml`; exits 2 when a PATH names nothing."""
    from agent_audit_kit.commands._common import _load_config
    from agent_audit_kit.custom_rules.loader import configured_entries, rule_files

    import yaml

    if paths:
        entries, base = list(paths), Path.cwd()
    else:
        try:
            entries, base = configured_entries(_load_config(None, Path.cwd())), Path.cwd()
        except (ValueError, OSError, yaml.YAMLError) as exc:
            click.echo(f"Error: .agent-audit-kit.yml: {exc}", err=True)
            sys.exit(EXIT_ERROR)
    found: list[tuple[Path, str]] = []
    for entry in entries:
        try:
            files = rule_files(entry, base)
        except FileNotFoundError:
            click.echo(f"Error: {entry}: no such file or folder", err=True)
            sys.exit(EXIT_ERROR)
        found.extend((p, p.as_posix() if Path(entry).is_absolute() else os.path.relpath(p, base)) for p in files)
    return found


def _custom_rule(rule_id: str, paths: tuple[str, ...]) -> Any:
    """The custom rule `rule_id` from those files, or None."""
    from agent_audit_kit.custom_rules import RuleFileError, load_rule_file

    for path, shown in _custom_files(paths):
        try:
            rules = load_rule_file(path, shown)
        except RuleFileError:
            continue
        for rule in rules:
            if rule.rule_id == rule_id:
                return rule
    return None


@rule_cmd.command("show")
@click.argument("rule_id")
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["text", "json", "markdown"]),
    default="text",
    help="text for the terminal, json for scripts (the `export-rules` entry plus helpUri, detection, "
         "gating, inlineSuppressible and retired), markdown to paste into an issue.",
)
@click.option(
    "--custom-rules", "custom_rules", multiple=True, default=(), metavar="PATH",
    help="For a CUSTOM- id: the rule file, folder or glob that defines it (repeatable); without it, the files "
         "`custom-rules` lists in this folder's .agent-audit-kit.yml.",
)
def rule_show_cmd(rule_id: str, output_format: str, custom_rules: tuple[str, ...]) -> None:
    """Explain a rule offline: what it detects, how to fix and suppress it, its limits."""
    from agent_audit_kit.rules import explain, lookup
    from agent_audit_kit.rules.builtin import CUSTOM_RULE_PREFIX, RETIRED_RULE_IDS, RULES

    wanted = rule_id.strip().upper()
    rule: Any = RULES.get(wanted)
    custom = _custom_rule(wanted, custom_rules) if rule is None and wanted.startswith(CUSTOM_RULE_PREFIX) else None
    shown: Any = rule if rule is not None else (custom.to_rule_definition() if custom is not None else None)
    if shown is not None:
        with lookup.active([custom] if custom is not None else []):
            if output_format == "json":
                click.echo(json.dumps(explain.rule_to_dict(shown), indent=2, sort_keys=True))
            elif output_format == "markdown":
                click.echo(explain.render_markdown(shown), nl=False)
            else:
                click.echo(explain.render_text(shown, _width()))
        return
    retired = RETIRED_RULE_IDS.get(wanted)
    if retired is not None:
        if output_format == "json":
            click.echo(json.dumps(explain.retired_to_dict(wanted, retired), indent=2, sort_keys=True))
        elif output_format == "markdown":
            click.echo(explain.render_retired_markdown(wanted, retired), nl=False)
        else:
            click.echo(explain.render_retired_text(wanted, retired, _width()))
        return
    suggestions = explain.close_matches(wanted, [*RULES, *RETIRED_RULE_IDS])
    message = f"No rule {rule_id!r}."
    if suggestions:
        message += " Did you mean: " + ", ".join(suggestions) + "?"
    click.echo(message + " `aak rule list --search TEXT` finds rules by text.", err=True)
    sys.exit(EXIT_ERROR)


@rule_cmd.command("list")
@click.option(
    "--category", "categories", multiple=True, default=(),
    type=click.Choice([c.value for c in Category], case_sensitive=False),
    help="Only rules in this category; repeat for more.",
)
@click.option(
    "--severity", "severities", multiple=True, default=(),
    type=click.Choice([s.value for s in Severity], case_sensitive=False),
    help="Only rules of this severity; repeat for more.",
)
@click.option(
    "--owasp", "owasp_ids", multiple=True, default=(), metavar="ID",
    help="Only rules mapped to this OWASP id: ASI03 (Agentic), AST05 (Agentic Skills), MCP07 or "
         "MCP07:2025 (MCP), in any case; repeat for more.",
)
@click.option("--cve", default=None, metavar="CVE", help="Only rules that name this CVE id.")
@click.option(
    "--mode", type=click.Choice(list(MODES)), default=None,
    help="static: rules a default scan can report; opt-in: rules only an opt-in flag, command or "
         "variable reports (`--llm-scan`, `aak pin`, ...).",
)
@click.option("--fixable", is_flag=True, default=False, help="Only rules `aak fix` can apply.")
@click.option(
    "--search", default=None, metavar="TEXT",
    help="Only rules whose id, title or description contains TEXT, in any case.",
)
@click.option(
    "--format", "output_format", type=click.Choice(["table", "json", "ids"]), default="table",
    help="table for reading, ids for one id per line (join them with commas for `aak scan --rules`), json for the "
         "`aak rule show --format json` object of each rule.",
)
def rule_list_cmd(
    categories: tuple[str, ...],
    severities: tuple[str, ...],
    owasp_ids: tuple[str, ...],
    cve: str | None,
    mode: str | None,
    fixable: bool,
    search: str | None,
    output_format: str,
) -> None:
    """List the rules, filtered by category, severity, OWASP id, CVE, detection mode or text.

    A filter given twice keeps rules that match either value; different filters
    must all match. Finding nothing is not an error.
    """
    from agent_audit_kit.rules import explain
    from agent_audit_kit.rules.builtin import RULES

    try:
        owasp = [explain.normalize_owasp(v) for v in owasp_ids]
    except ValueError as exc:
        click.echo(
            f"--owasp {exc.args[0]!r} is not an OWASP id AAK maps. Valid ids: "
            + ", ".join(explain.owasp_ids()),
            err=True,
        )
        sys.exit(EXIT_ERROR)
    rules = explain.filter_rules(
        RULES.values(), categories=categories, severities=severities, owasp=owasp,
        cve=cve, mode=mode, fixable=fixable, search=search,
    )
    if output_format == "json":
        click.echo(json.dumps([explain.rule_to_dict(r) for r in rules], indent=2, sort_keys=True))
    elif output_format == "ids":
        for r in rules:
            click.echo(r.rule_id)
    else:
        _echo_table(rules)
        click.echo(f"{len(rules)} of {len(RULES)} rules. aak rule show <ID> explains one.", err=True)


#: The ID column's width; the few longer ids push their own row over.
_ID_COLUMN = 40
#: A title is never cut shorter than this, however wide the other columns are.
_MIN_TITLE = 20


def _echo_table(rules: list[Any]) -> None:
    """`ID  SEV  CATEGORY  TITLE`, each title cut to what the terminal has left."""
    if not rules:
        return
    id_w = min(max(len(r.rule_id) for r in rules), _ID_COLUMN)
    cat_w = max(len(r.category.value) for r in rules)
    sev_w = len("CRITICAL")
    width = _width()
    click.echo(f"{'ID':<{id_w}}  {'SEV':<{sev_w}}  {'CATEGORY':<{cat_w}}  TITLE")
    for r in rules:
        head = f"{r.rule_id:<{id_w}}  {r.severity.value.upper():<{sev_w}}  {r.category.value:<{cat_w}}  "
        room = max(width - len(head), _MIN_TITLE)
        title = r.title if len(r.title) <= room else r.title[: room - 3].rstrip() + "..."
        click.echo(head + title)


@rule_cmd.command("lint")
@click.option("--ci", is_flag=True, default=False, help="Exit 1 on any violation.")
@click.option("--rule", "rule_filter", default=None, help="Lint only this rule_id.")
@click.option("--incident", "incident_filter", default=None,
              help="Lint only rules carrying this incident reference "
                   "(e.g. OX-MCP-2026-05-01, DEADBUGZ-2026-09).")
def rule_lint_cmd(ci: bool, rule_filter: str | None, incident_filter: str | None) -> None:
    """Validate the RuleDefinition registry against AAK metadata invariants."""
    from agent_audit_kit.rule_lint import rules_for_incident, run_lint

    if incident_filter:
        covered = rules_for_incident(incident_filter)
        if not covered:
            click.echo(
                f"rule lint: no rule carries incident {incident_filter!r}.", err=True
            )
            if ci:
                sys.exit(EXIT_FINDINGS)
            return
        click.echo(f"incident {incident_filter}: {len(covered)} rule(s) — {', '.join(covered)}")

    violations = run_lint(rule_filter=rule_filter, incident_filter=incident_filter)
    if not violations:
        click.echo("rule lint: clean.")
        return
    for v in violations:
        click.echo(f"  {v['rule_id']}: {v['message']}", err=True)
    click.echo(f"rule lint: {len(violations)} violation(s).", err=True)
    if ci:
        sys.exit(EXIT_FINDINGS)


@rule_cmd.command("validate")
@click.argument("paths", nargs=-1, metavar="[PATH]...")
def rule_validate_cmd(paths: tuple[str, ...]) -> None:
    """Check custom rule files and name each rule's first problem as path:line: message.

    PATH is a rule file, a folder of them or a glob; without one, the files
    `custom-rules` lists in this folder's .agent-audit-kit.yml. Exits 2 when a
    file is invalid or a PATH names nothing.
    """
    from agent_audit_kit.custom_rules import RuleFileError, load_rule_file

    files = _custom_files(paths)
    if not files:
        click.echo("rule validate: no rule files; pass PATH or list them under custom-rules in "
                   ".agent-audit-kit.yml.", err=True)
        sys.exit(EXIT_ERROR)
    invalid = 0
    for path, shown in files:
        try:
            rules = load_rule_file(path, shown)
        except RuleFileError as exc:
            invalid += 1
            for line in exc.lines():
                click.echo(line, err=True)
            continue
        click.echo(f"{shown}: {len(rules)} rule(s) valid")
    if invalid:
        click.echo(f"rule validate: {invalid} of {len(files)} file(s) invalid.", err=True)
        sys.exit(EXIT_ERROR)


@rule_cmd.command("test")
@click.argument("paths", nargs=-1, metavar="[PATH]...")
@click.option(
    "--format", "output_format", type=click.Choice(["console", "json"]), default="console",
    help="console for reading, json (schemaVersion rule-test-v1) for scripts.",
)
@click.option("--strict", is_flag=True, default=False,
              help="Also fail a rule that no ruleid: or no ok: annotation tests, or that has no X.test/ folder.")
def rule_test_cmd(paths: tuple[str, ...], output_format: str, strict: bool) -> None:
    """Run custom rules over the annotated samples in the X.test/ folder beside each X.yml.

    PATH is a rule file, a folder of them or a glob; without one, the files
    `custom-rules` lists in this folder's .agent-audit-kit.yml. Exits 0 when every
    rule passes, 1 when one fails, 2 when a rule file is invalid.
    """
    from agent_audit_kit.custom_rules.testing import run_tests

    files = _custom_files(paths)
    if not files:
        click.echo("rule test: no rule files; pass PATH or list them under custom-rules in "
                   ".agent-audit-kit.yml.", err=True)
        sys.exit(EXIT_ERROR)
    report = run_tests(files, strict=strict)
    if output_format == "json":
        click.echo(json.dumps(report.as_dict(), indent=2, sort_keys=True))
    else:
        for file_report in report.files:
            click.echo(file_report.file)
            for line in file_report.error:
                click.echo(f"  INVALID {line}")
            for note in file_report.notes:
                click.echo(f"  note: {note}")
            for result in file_report.rules:
                state = "PASS" if result.passed else "FAIL"
                click.echo(f"  {state} {result.rule_id} ({result.expected} ruleid, {result.ok} ok)")
                for failure in result.failures:
                    click.echo(f"    {failure}")
                for todo in result.todo:
                    click.echo(f"    todo: {todo}")
        click.echo(
            f"{report.total} rule(s): {report.total - report.failed} passed, {report.failed} failed"
            + (f"; {report.invalid} invalid file(s)" if report.invalid else ""),
            err=True,
        )
    if report.exit_code:
        sys.exit(report.exit_code)
