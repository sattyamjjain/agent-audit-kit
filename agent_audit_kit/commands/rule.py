"""The ``rule`` group: explain, list and lint the rule registry, offline.

`aak rule` had only `lint`, so a finding's rule could be explained only by
opening its web page. `show` prints the rule from the registry (what it
detects, how to fix and suppress it, its limitations, references and help page)
and `list` filters the registry. Neither reads a file or opens a connection;
the shared text is `rules.explain`, which the rule pages print too.

Moved out of ``cli.py`` with `lint` unchanged; ``cli`` registers the group with
``add_command``.
"""

from __future__ import annotations

import json
import shutil
import sys
from typing import Any

import click

from agent_audit_kit.commands._common import EXIT_ERROR, EXIT_FINDINGS
from agent_audit_kit.models import Category, Severity
from agent_audit_kit.rules.explain import MODES

__all__ = ["rule_cmd"]


def _width() -> int:
    return shutil.get_terminal_size((100, 24)).columns


class _DefinitionOrder(click.Group):
    """Lists its commands in the order this module defines them: show, list, lint."""

    def list_commands(self, ctx: click.Context) -> list[str]:
        return list(self.commands)


@click.group("rule", cls=_DefinitionOrder)
def rule_cmd() -> None:
    """Explain, list and lint the rules (offline)."""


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
def rule_show_cmd(rule_id: str, output_format: str) -> None:
    """Explain a rule offline: what it detects, how to fix and suppress it, its limits."""
    from agent_audit_kit.rules import explain
    from agent_audit_kit.rules.builtin import RETIRED_RULE_IDS, RULES

    wanted = rule_id.strip().upper()
    rule = RULES.get(wanted)
    if rule is not None:
        if output_format == "json":
            click.echo(json.dumps(explain.rule_to_dict(rule), indent=2, sort_keys=True))
        elif output_format == "markdown":
            click.echo(explain.render_markdown(rule), nl=False)
        else:
            click.echo(explain.render_text(rule, _width()))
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
